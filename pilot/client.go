package pilot

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

type Status struct {
	Phase           string
	Path            string
	Owner           string // Only set when a second ingress reaches the original exit.
	EntryPreflights int    // Demand-triggered preparation of a designated ingress.
	PublicPath      bool   // False for local fixtures, including USB loopback.
	Protocol        string
	Network         int64
	Recoveries      int
	HandoverMS      int64
	ControlBytes    int64  // Inner checks only. Excludes TLS, QUIC and network headers.
	Queued          int    // Pending packets at the last state transition.
	QueueDrops      int    // Cumulative overflow during this session.
	WriteErrors     int    // Aggregate failed writes with no payload metadata.
	StaleACKs       int    // Same-flow replies predating the pending TCP payload.
	DetectionMS     int64  // First unanswered request to the last confirmed loss.
	Failure         string // Redacted stage only. No addresses, queries or key material.
	Migrations      int
	WakeReason      string // Aggregate protocol class only, never packet contents.
}

type timings struct {
	stagger, attempt, commit, retry, idle time.Duration
	constrained                           func(int64) bool
	history                               *routeHistory
}

var defaults = timings{stagger: 300 * time.Millisecond, attempt: 5 * time.Second,
	commit: 1500 * time.Millisecond, retry: time.Second, idle: 60 * time.Second}

func (d Dialer) timings() timings {
	t := defaults
	t.constrained = d.Constrained
	t.history = d.history
	return t
}

// Use the first-hop estimate only during setup. Actual authenticated RTT
// samples take over once connected. Unknown estimates use the normal limits.
func (t timings) on(network int64) timings {
	if t.constrained != nil && t.constrained(network) {
		t.stagger, t.attempt, t.commit = 1200*time.Millisecond, 12*time.Second, 3500*time.Millisecond
	}
	return t
}

// The first inner TCP flight can exceed 100 packets when a radio fails.
// Bound the temporary payload to 240 KiB and discard stale traffic even
// when no subsequent packet or connection arrives.
const (
	queuedLifetime = 4 * time.Second
	queuedLimit    = 192
)

type outcome struct {
	generation int
	comparison bool
	candidate  *candidate
	stage      string
	path       *quic.Path
	target     int64
}
type frame struct {
	from   *candidate
	packet []byte
	err    error
}
type update struct {
	directory *Directory
	networks  [2]int64
	park      bool
	ack       chan error
}

// Client has exactly one route owner. Network callbacks and transport readers
// submit events; they cannot independently replace the active connection.
type Client struct {
	tun         io.ReadWriteCloser
	open        openLink
	report      func(Status)
	ctx         context.Context
	cancel      context.CancelFunc
	done        chan struct{}
	changes     chan update
	in          chan frame
	spare       chan []byte
	results     chan outcome
	overhead    atomic.Int64
	entryStarts atomic.Int64
	entryProof  atomic.Pointer[entrySetup]
	started     time.Time
	lastDemand  atomic.Int64
	t           timings
	once        sync.Once
}

func Start(tun io.ReadWriteCloser, dialer Dialer, d Directory, report func(Status)) (*Client, error) {
	return start(tun, dialer.Open, d, report, dialer.timings())
}

func start(tun io.ReadWriteCloser, open openLink, d Directory, report func(Status), t timings) (*Client, error) {
	if err := d.validate(time.Now()); err != nil {
		return nil, err
	}
	if tun == nil || open == nil || report == nil {
		return nil, errors.New("missing client dependency")
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &Client{tun: tun, open: limitHandshakes(open), report: report, ctx: ctx, cancel: cancel, t: t, started: time.Now(),
		done: make(chan struct{}), changes: make(chan update), in: make(chan frame, 128),
		spare: make(chan []byte, 16), results: make(chan outcome)}
	go c.read(tun, nil)
	go c.run(d)
	return c, nil
}

func (c *Client) change(u update) error {
	u.ack = make(chan error, 1)
	select {
	case c.changes <- u:
	case <-c.done:
		return netClosed
	}
	select {
	case err := <-u.ack:
		return err
	case <-c.done:
		return netClosed
	}
}

var netClosed = errors.New("client stopped")

// Networks is passive. Zero means absent. Never request another radio.
func (c *Client) Networks(preferred, spare int64) error {
	if preferred == 0 || preferred == spare {
		spare = 0
	}
	return c.change(update{networks: [2]int64{preferred, spare}})
}

// Configure accepts only already-verified snapshots. A stale delivery can
// never undo a revocation. Empty signed directories explicitly revoke all.
func (c *Client) Configure(d Directory) error { return c.change(update{directory: &d}) }

// Park releases a borrowed radio only when the actor confirms no new demand.
// The TUN and its exclusive routes stay installed.
func (c *Client) Park() error { return c.change(update{park: true}) }

func (c *Client) shutdown() {
	c.once.Do(func() {
		c.cancel()
		_ = c.tun.Close()
	})
}

func (c *Client) Close() error {
	c.shutdown()
	<-c.done
	return nil
}
func (c *Client) ControlBytes() int64 { return c.overhead.Load() }

// Activity is recorded only for inner packets. Handshakes and health checks
// must never keep the metered fallback radio awake by themselves.
func (c *Client) DemandAge() time.Duration {
	t := c.lastDemand.Load()
	if t == 0 {
		return time.Since(c.started)
	}
	return time.Since(c.started) - time.Duration(t)
}

// Buffers stay with one client. Readers never wait for the cache and the
// event loop never waits for a reader. A burst can outgrow the cache.
func (c *Client) recycle(b []byte) {
	if cap(b) != MTU+1 {
		return
	}
	b = b[:cap(b)]
	clear(b)
	select {
	case c.spare <- b:
	default:
	}
}

func (c *Client) read(r io.Reader, from *candidate) {
	for {
		var b []byte
		select {
		case b = <-c.spare:
		default:
			b = make([]byte, MTU+1)
		}
		n, err := r.Read(b)
		if n == 0 && err == nil {
			c.recycle(b)
			continue
		}
		select {
		case c.in <- frame{from, b[:n], err}:
		case <-c.ctx.Done():
			return
		}
		if err != nil {
			return
		}
	}
}

func retainedPath(d Directory, p Path) (Path, bool) {
	if p.via != nil {
		owner := p
		owner.via = nil
		pair, ok := continuityPath(d, owner, owner.ID+"/"+p.via.ID)
		return pair, ok && p.Equal(pair)
	}
	for _, q := range d.Paths {
		if p.Equal(q) {
			return q, true
		}
		// During the one-way upgrade from a signed literal to a named
		// pool, the existing socket has already proved this exact identity.
		if p.Host == "" && q.Host != "" && p.Protocol == q.Protocol &&
			p.Address.Port() == q.Port && p.gatewayID() == q.gatewayID() {
			if leaf, err := p.leaf(); err == nil && leaf.DNSNames[0] == q.Host {
				return q, true
			}
		}
	}
	return Path{}, false
}

func (c *Client) run(d Directory) {
	defer close(c.done)
	defer c.shutdown()
	var active, draining, interrupted *candidate
	var retire *time.Timer
	var stopInterrupt func() bool
	var drainUntil time.Time
	var drainTimer *time.Timer
	var networks [2]int64
	preferred := make(map[int64]Path)
	rememberDirect := func(route Route) {
		// A derived entry is not itself a direct path in the directory.
		// Keep the last verified direct route for this radio instead.
		if route.Path.via == nil {
			preferred[route.Network] = route.Path
		}
	}
	cooling := make(cooldown)
	var racing context.CancelFunc
	var addRadio chan []Route
	var early *preflight
	var preflightAfter time.Time
	var generation, failures, misses, flaps int
	var previous *Route
	var status Status
	var pending [][]byte
	var token []byte
	var response responseTime
	var probeSent time.Time
	var retry, health, started, activity, queueDeadline, offlineUntil time.Time
	var requested, connected, sampled time.Time
	var preserveUntil, directAfter, lastPayload time.Time
	var offer entryOffers
	var lastDirect string
	var large, measuring, migrating, revalidating bool
	var demand quality
	var downloads downloadWindow
	var flight, unanswered tcpFlight
	var bench comparison
	var compareAfter time.Time
	var compared comparisonCursor
	var resolver dnsWindow
	expiry := time.NewTimer(time.Until(d.Expires))
	defer expiry.Stop()
	var everOnline, dormant bool
	usable := func() bool {
		return active != nil && (active.route.Network == networks[0] || active.route.Network == networks[1])
	}
	expireQueue := func(now time.Time) {
		if len(pending) > 0 && !now.Before(queueDeadline) {
			status.QueueDrops += len(pending)
			pending = nil
		}
	}
	hold := func(packet []byte) {
		now := time.Now()
		expireQueue(now)
		if len(pending) == 0 {
			queueDeadline = now.Add(queuedLifetime)
			if networks[0] == 0 && offlineUntil.Before(queueDeadline) {
				queueDeadline = offlineUntil
			}
		}
		if len(pending) == queuedLimit {
			status.QueueDrops++
			return
		}
		// Held payloads outlive the current receive buffer.
		pending = append(pending, bytes.Clone(packet))
	}
	emit := func(phase string) {
		if phase != "connecting" {
			c.entryProof.Store(nil)
		}
		status.Phase = phase
		status.Path, status.Owner, status.Protocol, status.Network = "", "", "", 0
		status.PublicPath = false
		if active != nil {
			status.Path, status.Protocol, status.Network = active.route.Path.ID, active.route.Path.Protocol, active.route.Network
			status.PublicPath = active.route.Path.Public()
			if entry := active.route.Path.via; entry != nil {
				status.Owner, status.Path = status.Path, entry.ID
				status.Protocol = entry.Protocol
				status.PublicPath = status.PublicPath && entry.Public()
			}
		}
		status.ControlBytes = c.overhead.Load()
		status.EntryPreflights = int(c.entryStarts.Load())
		status.Queued = len(pending)
		c.report(status)
		status.WakeReason = ""
	}
	stopRace := func() {
		addRadio = nil
		early.stop()
		early = nil
		if racing != nil {
			racing()
			racing = nil
		}
		generation++
		retry = time.Time{}
	}
	finishDrain := func() {
		if draining != nil {
			old := draining
			draining = nil
			drainTimer.Stop()
			go old.close()
		}
	}
	discardInterrupted := func() {
		if interrupted != nil {
			retire.Stop()
			go interrupted.close()
			interrupted = nil
		}
	}
	suspend := func() {
		if active != nil {
			resolver.suspend(time.Now())
		}
		health = time.Time{}
		token = nil
		misses = 0
		requested = time.Time{}
		measuring = false
		large = false
		migrating = false
		revalidating = false
		demand = quality{}
		downloads = downloadWindow{}
		compared = comparisonCursor{}
		lastPayload = time.Time{}
		flight = tcpFlight{}
		unanswered = tcpFlight{}
		bench = comparison{}
	}
	detach := func() *candidate {
		finishDrain()
		discardInterrupted()
		if stopInterrupt != nil {
			stopInterrupt()
			stopInterrupt = nil
		}
		suspend()
		old := active
		active = nil
		return old
	}
	drop := func() {
		if old := detach(); old != nil {
			go old.close()
		}
	}
	// No application writes during a radio gap. Only a new physical
	// network can reclaim this connection, within the original timeout.
	interrupt := func() {
		interrupted = detach()
		retire = time.AfterFunc(2500*time.Millisecond, interrupted.close)
	}
	park := func() {
		stopRace()
		drop()
		dormant = true
		resolver = dnsWindow{}
		pending = nil
		previous = nil
		offer = entryOffers{}
		preserveUntil = time.Time{}
		started = time.Time{}
		failures, flaps = 0, 0
		if networks[0] == 0 {
			emit("offline")
		} else {
			emit("idle")
		}
	}
	defer func() {
		stopRace()
		finishDrain()
		discardInterrupted()
		if active != nil {
			active.close()
		}
	}()
	begin := func(claim *preflight) {
		stopRace()
		dormant = false
		if !time.Now().Before(d.Expires) || len(d.Paths) == 0 {
			claim.stop()
			drop()
			resolver = dnsWindow{}
			pending = nil
			emit("revoked")
			return
		}
		if networks[0] == 0 {
			claim.stop()
			if interrupted == nil {
				drop()
			}
			emit("offline")
			return
		}
		if started.IsZero() {
			started = time.Now()
		}
		choices := c.t.history.routes(d, networks, previous, preferred, active)
		live := usable()
		if !live {
			// Emergency recovery avoids failed paths. A later elective
			// return already has its own delay and a working safety net.
			cooling.rank(choices, networks, time.Now())
		}
		if active != nil {
			claim.stop()
			claim = nil
			// While the old network remains usable, an optional handoff
			// must preserve the hub that owns the application's TCP state.
			// With the old network gone, any verified exit can restore service.
			n := 0
			for _, r := range choices {
				if r.Network != active.route.Network &&
					(!live || active.route.Path.gatewayID() == r.Path.gatewayID()) {
					choices[n] = r
					n++
				}
			}
			choices = choices[:n]
			if len(choices) == 0 {
				started = time.Time{}
				emit("online")
				return
			}
			emit("handover")
		} else {
			// Publish only while the failed route is being replaced. Keep
			// the evidence through activation, which can take one more RTT.
			var setup *entrySetup
			if claim != nil {
				setup = claim.entry
			}
			c.entryProof.Store(setup)
			emit("connecting")
		}
		var preferUntil time.Time
		source := active
		if source == nil && interrupted != nil && interrupted.route.Network != networks[0] {
			source = interrupted
		}
		probe := source.mobility()
		now := time.Now()
		if !live {
			cooling.recoverEntry(choices, previous, preferred, now)
		}
		if live && len(choices) > 0 && c.t.on(choices[0].Network).attempt == defaults.attempt {
			// A voluntary handoff may use a second entry while keeping the
			// same exit. QUIC migration gets the first attempt.
			choices = cooling.planHandover(choices, d, active.route.Path, offers(active.conn), now)
		}
		if !live && cooling.spreadRecovery(choices, previous, now) {
			if !everOnline {
				// A cold activation failure is not evidence of ownership.
				// Another hub may still hold this device's pre-update lease.
				choices[0], choices[1] = choices[1], choices[0]
			} else {
				// Only promotion can wait for an existing TCP owner.
				preferUntil = preserveUntil
				if offer.tls != "" && c.t.on(choices[0].Network).attempt == defaults.attempt {
					choices = cooling.withContinuity(choices, d, previous, offer, preferUntil, now, probe != nil)
				}
			}
		}
		// When leaving an entry on a working radio, give the previously
		// verified direct path on the destination radio a short first try.
		// With the old radio gone, migrate the existing QUIC stream now.
		directFirst := live && probe != nil && active.route.Path.via != nil &&
			len(choices) > 0 && choices[0].Network == networks[0] &&
			choices[0].Path.Equal(preferred[networks[0]]) && c.t.on(networks[0]).attempt == defaults.attempt
		ctx, cancel := context.WithCancel(c.ctx)
		racing = cancel
		if !everOnline && active == nil && previous == nil {
			// A Wi-Fi dial can outlive Android's cellular grace period.
			// A new radio may join this race once. Removal still cancels it.
			addRadio = make(chan []Route, 1)
		}
		go func(gen int, target int64, extra <-chan []Route) {
			// RFC 9000 migration only applies to a new local network on the
			// same authenticated gateway. It cannot change the exit server.
			if probe != nil {
				stagger := c.t.on(target).stagger
				if directFirst {
					check, stop := context.WithTimeout(ctx, 3*stagger)
					direct, err := prepare(check, choices[0], c.open, &c.overhead)
					stop()
					if err == nil {
						select {
						case c.results <- outcome{generation: gen, candidate: direct}:
						case <-ctx.Done():
							direct.close()
						}
						return
					}
					if ctx.Err() != nil {
						return
					}
					// Prefer a different port or protocol if migration fails.
					choices = append(choices[1:], choices[0])
				}
				var join func() *preflight
				if claim == nil {
					join = c.migrationEntry(ctx, choices, target, preferUntil, stagger)
				}
				probeCtx, stop := context.WithTimeout(ctx, 2*stagger)
				path, err := probe.probe(probeCtx, target)
				stop()
				if join != nil {
					claim = join()
				}
				if err == nil {
					claim.stop()
					select {
					case c.results <- outcome{generation: gen, path: path, target: target}:
					case <-ctx.Done():
						_ = path.Close()
					}
					return
				}
				if ctx.Err() != nil {
					claim.stop()
					return
				}
			}
			winner, err := raceNetworks(ctx, choices, c.open, c.t, &c.overhead, claim, preferUntil, extra)
			stage := ""
			if err != nil {
				stage = "unavailable"
				var problem *attemptError
				if errors.As(err, &problem) {
					stage = problem.stage
				}
			}
			select {
			case c.results <- outcome{generation: gen, candidate: winner, stage: stage}:
			case <-ctx.Done():
				if winner != nil {
					winner.close()
				}
			}
		}(generation, networks[0], addRadio)
	}
	backoff := func() {
		limit := min(60*time.Second, c.t.retry<<min(failures, 6))
		// A burst of immediate refusals can otherwise use up the entire
		// initial window in one sleep. Keep normal backoff for admission
		// errors, established sessions and longer outages.
		if !everOnline && status.Failure == "transport" && time.Since(c.started) < 20*time.Second {
			limit = min(limit, 4*time.Second)
		}
		failures++
		retry = time.Now().Add(limit/2 + rand.N(limit/2))
		emit("waiting")
	}
	failRoute := func(silent bool) {
		preserveUntil = flight.continuityDeadline(requested, time.Time{}, resolver.due)
		offer = entryOffers{}
		status.DetectionMS = 0
		if !requested.IsZero() {
			status.DetectionMS = time.Since(requested).Milliseconds()
		}
		if active != nil {
			r := active.route
			previous = &r
			offer = offers(active.conn)
			cooling.failed(r, time.Now())
			if usable() && !migrating && time.Since(connected) < 10*time.Second {
				c.t.history.record(r, 0, false)
			}
		}
		if time.Since(connected) < 10*time.Second {
			flaps++
		} else {
			flaps = 0
		}
		if !requested.IsZero() {
			started = requested
		}
		claim := early
		early = nil
		// A borrowed radio is often announced just after both Wi-Fi probes
		// timed out. Keep that QUIC connection read-only for a bounded
		// migration attempt. It can neither flush packets nor validate the
		// failed route. Hard errors and failed migrations get no such grace.
		if silent && !migrating && !bench.armed && active.mobility() != nil && !requested.IsZero() {
			interrupt()
		} else {
			drop()
		}
		stopRace()
		if flaps > 2 {
			claim.stop()
			failures = max(failures, flaps-3)
			backoff()
		} else {
			begin(claim)
		}
	}
	fail := func() { failRoute(false) }
	send := func(b []byte) bool {
		if err := active.conn.Write(b); err != nil {
			status.WriteErrors++
			return false
		}
		activity = time.Now()
		resolver.request(b, activity)
		if expectsReply(b) {
			repeated := flight.repeated(b)
			if health.IsZero() {
				requested = activity
				health = activity.Add(response.quiet())
				unanswered = flight
			}
			// Share the existing full-size probe budget and demand timer.
			// No new timer or probe is armed by receiving a download alone.
			if len(b) >= 900 {
				large = true
			}
			if active.route.Path.Protocol == Masque && token == nil && racing == nil &&
				activity.Sub(sampled) > 30*time.Second && downloads.expect(b, activity) {
				large = true
			}
			if repeated && token == nil && racing == nil && !bench.armed &&
				activity.Sub(requested) >= 150*time.Millisecond && response <= responseTime(150*time.Millisecond) &&
				c.t.on(active.route.Network).attempt == defaults.attempt {
				health = activity
			}
			if b[9] == 6 && demand.observe(activity, len(b), 0) && token == nil && racing == nil && activity.After(compareAfter) {
				bench.armed = true
				measuring = true
				large = true
				health = activity
			}
		}
		return true
	}
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	ready := make(chan struct{})
	close(ready)
	emit("offline")
	var consumed []byte
	for {
		// All writes for this frame have returned, including on continue.
		if consumed != nil {
			c.recycle(consumed)
			consumed = nil
		}
		next := retry
		if next.IsZero() || (!health.IsZero() && health.Before(next)) {
			next = health
		}
		if next.IsZero() || (!resolver.due.IsZero() && resolver.due.Before(next)) {
			next = resolver.due
		}
		if len(pending) > 0 && (next.IsZero() || queueDeadline.Before(next)) {
			next = queueDeadline
		}
		var wake <-chan time.Time
		if !next.IsZero() {
			timer.Reset(time.Until(next))
			wake = timer.C
		}
		// After a missed authenticated probe the next TCP retransmission
		// can be the last one for several seconds. Keep newly arriving
		// packets in order until the final probe succeeds or a route wins.
		// Neither a migration nor a latency comparison implies packet loss.
		holdForProbe := revalidating || (misses >= 2 && !migrating && !bench.armed)
		var flush <-chan struct{}
		if usable() && !holdForProbe && len(pending) > 0 {
			flush = ready
		}
		select {
		case <-c.ctx.Done():
			return
		case <-flush:
			// Give cancellation, revocation and network changes a turn
			// between writes. A slow first write may consume the entire TTL.
			now := time.Now()
			expireQueue(now)
			if len(pending) == 0 || !now.Before(d.Expires) || c.ctx.Err() != nil {
				continue
			}
			packet := pending[0]
			ok := send(packet)
			// Keep TCP sequence numbers on error. An ambiguous application
			// UDP command must never be attempted a second time.
			if ok || packet[9] != 6 {
				pending[0] = nil
				pending = pending[1:]
				if len(pending) == 0 {
					pending = nil
				}
			}
			if !ok && c.ctx.Err() == nil {
				fail()
			}
		case <-expiry.C:
			stopRace()
			drop()
			resolver = dnsWindow{}
			dormant = false
			pending = nil
			emit("revoked")
		case u := <-c.changes:
			if u.park {
				if c.DemandAge() >= c.t.idle && len(d.Paths) > 0 && time.Now().Before(d.Expires) && networks[0] != 0 {
					park()
				}
			} else if u.directory != nil {
				newDir := *u.directory
				if newDir.Region != d.Region || newDir.Revision <= d.Revision || newDir.validate(time.Now()) != nil {
					u.ack <- errors.New("stale or invalid directory")
					continue
				}
				d = newDir
				compared = comparisonCursor{}
				offlineUntil = time.Time{}
				clear(cooling)
				finishDrain()
				expiry.Reset(time.Until(d.Expires))
				stopRace()
				previous = nil
				offer = entryOffers{}
				preserveUntil = time.Time{}
				var retained Path
				var keep bool
				if usable() {
					retained, keep = retainedPath(d, active.route.Path)
				}
				if dormant && len(d.Paths) > 0 {
					emit("idle")
				} else if keep {
					active.route.Path = retained
					rememberDirect(active.route)
					started = time.Time{}
					emit("online")
				} else {
					drop()
					pending = nil
					failures = 0
					begin(nil)
				}
			} else if u.networks != networks {
				last := networks
				wasLost := active != nil && !usable()
				networks = u.networks
				offlineUntil = time.Time{}
				if networks[0] == 0 && everOnline && len(d.Paths) > 0 {
					// Limit work to the brief callback gap between radios.
					// No sockets, periodic retries or queue growth on a long outage.
					offlineUntil = time.Now().Add(queuedLifetime)
				}
				if draining != nil && draining.route.Network != networks[0] && draining.route.Network != networks[1] {
					finishDrain()
				}
				for n := range preferred {
					if n != networks[0] && n != networks[1] {
						delete(preferred, n)
					}
				}
				lost := active != nil && !usable()
				if addRadio != nil && networks[1] != 0 && (last[0] == networks[0] || last[0] == networks[1]) &&
					(last[1] == 0 || last[1] == networks[0] || last[1] == networks[1]) {
					// Only additions and preference changes are safe. No old
					// socket can win after its physical network disappears.
					if last[1] == 0 {
						other := networks[0]
						if other == last[0] {
							other = networks[1]
						}
						addRadio <- c.t.history.routes(d, [2]int64{other}, nil, preferred, nil)
					}
					u.ack <- nil
					continue
				}
				// A zero-network callback between radios must not wake a
				// quiet tunnel. Preserve the initial user-requested dial.
				if (lost || (active == nil && (everOnline || dormant))) && c.DemandAge() >= c.t.idle &&
					len(d.Paths) > 0 && time.Now().Before(d.Expires) {
					park()
				} else if lost || wasLost || active == nil || networks[0] != last[0] {
					stopRace()
					// A radio callback often arrives during recovery. Keep
					// the failed hub as a continuity hint, even after an
					// offline interval, while recent application demand exists.
					if lost {
						lastRoute := active.route
						previous = &lastRoute
						if !wasLost {
							// Capture the authenticated offer before suspend clears
							// the flight. A second callback cannot renew the deadline.
							offer = offers(active.conn)
							if offer.tls != "" {
								preserveUntil = flight.continuityDeadline(requested, lastPayload, resolver.due)
							}
						}
					}
					if c.DemandAge() >= c.t.idle {
						previous = nil
					}
					failures = 0
					flaps = 0
					started = time.Time{}
					// When the old network disappears, the authenticated QUIC
					// session may still migrate before its original socket fails.
					if lost && networks[0] == 0 && active.mobility() != nil && !migrating && !wasLost {
						interrupt()
					} else if lost && (networks[0] == 0 || active.route.Path.carrier().Protocol != Masque) {
						drop()
					} else if lost {
						// Keep the QUIC connection for validation on the new
						// radio, never for writes on the removed network.
						suspend()
					} else if wasLost {
						offer = entryOffers{}
						preserveUntil = time.Time{}
						resolver.resume(time.Now())
					}
					if active != nil && active.route.Network == networks[0] && !migrating {
						emit("online")
					} else if active != nil && active.route.Network == networks[0] {
						started = time.Now()
					} else {
						begin(nil)
					}
				}
			}
			u.ack <- nil
		case result := <-c.results:
			winner := result.candidate
			if result.generation != generation || !time.Now().Before(d.Expires) {
				if winner != nil {
					go winner.close()
				}
				if result.path != nil {
					_ = result.path.Close()
				}
				continue
			}
			stopRace()
			if result.comparison && winner == nil {
				started = time.Time{}
				continue
			}
			if result.path != nil {
				if active == nil {
					if interrupted == nil || !retire.Stop() {
						_ = result.path.Close()
						discardInterrupted()
						begin(nil)
						continue
					}
					active, interrupted = interrupted, nil
					stopInterrupt = context.AfterFunc(c.ctx, active.close)
					revalidating = true
				} else if !usable() {
					revalidating = true
				}
				if paths := active.mobility(); paths == nil || paths.use(result.path) != nil {
					_ = result.path.Close()
					fail()
					continue
				}
				active.route.Network = result.target
				downloads = downloadWindow{}
				compared = comparisonCursor{}
				if !revalidating {
					resolver.resume(time.Now())
				}
				// The new radio has no valid RTT history yet.
				response = responseTime(250 * time.Millisecond)
				migrating = true
				bench = comparison{}
				measuring = true
				token = challenge(Check)
				packet := Control(token, false)
				c.overhead.Add(int64(len(packet)))
				if err := active.conn.Write(packet); err != nil {
					fail()
					continue
				}
				misses = 1
				probeSent = time.Now()
				health = probeSent.Add(response.pulse())
				continue
			}
			if winner == nil {
				status.Failure = result.stage
				if active != nil && active.route.Network != networks[0] && active.route.Network != networks[1] {
					drop()
				}
				if active != nil {
					started = time.Time{}
					emit("online")
				} else {
					backoff()
				}
				continue
			}
			committing := time.Now()
			commit, cancel := context.WithTimeout(c.ctx, c.t.on(winner.route.Network).commit)
			err := winner.command(commit, Activate)
			cancel()
			if err != nil || !time.Now().Before(d.Expires) {
				status.Failure = "activate"
				previous = &winner.route
				cooling.failed(winner.route, time.Now())
				go winner.close()
				// The gateway may have switched before the ACK was lost.
				drop()
				backoff()
				continue
			}
			// A make-before-break switch may leave a reply in the old
			// socket or reader queue while we wait for the activation ACK.
			// Only the same signed exit may finish that traffic.
			var old *candidate
			if active != nil && active.route.Path.gatewayID() == winner.route.Path.gatewayID() &&
				(active.route.Network == networks[0] || active.route.Network == networks[1]) {
				old, active = active, nil
			}
			drop()
			if old != nil {
				draining = old
				drainUntil = time.Now().Add(DrainWindow)
				drainTimer = time.AfterFunc(DrainWindow, old.close)
			}
			active = winner
			resolver.resume(time.Now())
			stopInterrupt = context.AfterFunc(c.ctx, winner.close)
			response = winner.initialRTT(time.Since(committing))
			rememberDirect(active.route)
			c.t.history.record(active.route, winner.setup+time.Since(committing), true)
			go c.read(active.conn, active)
			activity = time.Now()
			connected = activity
			preserveUntil = time.Time{}
			offer = entryOffers{}
			directAfter = active.directReview(activity)
			// Once the early entry actually carries this session, allow another
			// early start from its first direct review. Otherwise a second loss
			// after returning to Wi-Fi can needlessly borrow cellular data.
			// Discarded and failed attempts retain the full minute of cooldown.
			if active.earlyEntry && directAfter.Before(preflightAfter) {
				preflightAfter = directAfter
			}
			lastDirect = ""
			if everOnline {
				status.Recoveries++
			}
			everOnline = true
			status.HandoverMS = time.Since(started).Milliseconds()
			started = time.Time{}
			failures = 0
			previous = nil
			status.Failure = ""
			expireQueue(time.Now())
			emit("online")
		case f := <-c.in:
			consumed = f.packet
			if f.from != nil && f.from != active {
				if f.from == interrupted && f.err != nil {
					discardInterrupted()
				}
				if f.from == draining {
					now := time.Now()
					if f.err != nil || !now.Before(drainUntil) || !now.Before(d.Expires) {
						finishDrain()
					} else if src, dst, ok := IPv4(f.packet); ok && dst == ClientIP && src != ControlIP {
						// Never use a late frame to validate the current route.
						if n, err := c.tun.Write(resolver.answer(f.packet)); err != nil || n != len(f.packet) {
							emit("interface-error")
							return
						}
					}
				}
				continue
			}
			if f.err != nil {
				if f.from == nil {
					emit("interface-error")
					return
				}
				if time.Since(activity) > c.t.idle && racing == nil {
					park()
				} else {
					fail()
				}
				continue
			}
			src, dst, ok := IPv4(f.packet)
			if !ok || !time.Now().Before(d.Expires) {
				continue
			}
			if f.from == nil {
				if src != ClientIP || dst == ControlIP {
					continue
				}
				c.lastDemand.Store(int64(time.Since(c.started)))
				if usable() && !holdForProbe && len(pending) == 0 {
					if !send(f.packet) {
						if f.packet[9] == 6 {
							hold(f.packet)
						}
						fail()
					}
				} else if len(d.Paths) > 0 && (networks[0] != 0 || time.Now().Before(offlineUntil)) {
					if dormant && networks[0] != 0 {
						status.WakeReason = wakeClass(f.packet, dst == DNS[0] || dst == DNS[1])
						begin(nil)
					}
					hold(f.packet)
				}
			} else if dst == ClientIP && usable() {
				if src == ControlIP {
					if token == nil || !bytes.Equal(ControlBody(f.packet, true), token) {
						continue
					}
					c.overhead.Add(int64(len(f.packet)))
					elapsed := time.Since(probeSent)
					if migrating && misses == 1 {
						// The initial migration timeout is a safety margin,
						// not an RTT observation on the new radio.
						response = responseTime(elapsed)
					} else {
						response.sample(elapsed)
					}
					if bench.armed && !migrating && racing == nil {
						again, baseline := bench.sample(time.Now())
						if again {
							token = nil
							misses = 0
							health = time.Now()
							continue
						}
						if baseline > 0 {
							budget := c.t.on(active.route.Network).attempt
							now := time.Now()
							choices := compared.plan(d, active.route, offers(active.conn), cooling, now, budget > defaults.attempt)
							if len(choices) > 0 {
								compareAfter = now.Add(comparisonInterval)
								started = now
								ctx, cancel := context.WithCancel(c.ctx)
								racing = cancel
								go c.compare(ctx, choices, baseline, budget, generation)
							}
						}
					}
					if migrating {
						if revalidating {
							revalidating = false
							resolver.resume(time.Now())
							connected = time.Now()
							failures = 0
							previous = nil
						}
						offer = entryOffers{}
						preserveUntil = time.Time{}
						migrating = false
						rememberDirect(active.route)
						status.Failure = ""
						status.Migrations++
						status.Recoveries++
						status.HandoverMS = time.Since(started).Milliseconds()
						started = time.Time{}
						emit("online")
					}
				} else if n, err := c.tun.Write(resolver.answer(f.packet)); err != nil || n != len(f.packet) {
					emit("interface-error")
					return
				} else {
					received := time.Now()
					c.lastDemand.Store(int64(received.Sub(c.started)))
					if unanswered.staleACK(f.packet) {
						status.StaleACKs++
						continue
					}
					if src != DNS[0] && src != DNS[1] && establishedPayload(f.packet) {
						lastPayload = received
					}
					if f.packet[9] == 6 && demand.observe(received, 0, len(f.packet)) && token == nil && racing == nil && received.After(compareAfter) {
						bench.armed = true
						measuring = true
						large = true
						health = time.Now()
						requested = health
					}
					if migrating || (measuring && len(f.packet) < 900) ||
						(active.route.Path.Protocol == Masque && downloads.waiting(f.packet, received)) {
						continue
					}
					if !directAfter.IsZero() && received.After(directAfter) && active.route.Path.via != nil &&
						active.route.Network == networks[0] && racing == nil && !bench.armed && early == nil &&
						(active.returnBaseline == 0 || received.After(compareAfter)) &&
						c.t.on(networks[0]).attempt == defaults.attempt {
						directAfter = received.Add(90 * time.Second)
						if active.returnBaseline > 0 {
							directAfter = received.Add(comparisonInterval)
							compareAfter = directAfter
						}
						if route, ok := nextDirect(d, active.route, lastDirect); ok {
							lastDirect = route.Path.ID
							started = time.Now()
							ctx, cancel := context.WithCancel(c.ctx)
							racing = cancel
							go c.tryDirect(ctx, route, generation, active.returnBaseline)
						}
					}
				}
				activity = time.Now()
				downloads.pending = false
				flight = tcpFlight{}
				unanswered = tcpFlight{}
				early.stop()
				early = nil
				health = time.Time{}
				misses = 0
				token = nil
				requested = time.Time{}
				large = false
				measuring = false
				bench = comparison{}
			}
		case now := <-wake:
			expireQueue(now)
			if !retry.IsZero() && !now.Before(retry) {
				if c.DemandAge() >= c.t.idle {
					park()
					continue
				}
				begin(nil)
				continue
			}
			if !resolver.due.IsZero() && !now.Before(resolver.due) {
				p, failedSince := resolver.step(now)
				if !usable() {
					continue
				}
				if !failedSince.IsZero() {
					requested = failedSince
					status.Failure = "dns"
					fail()
					continue
				}
				if p == nil {
					continue
				}
				c.overhead.Add(int64(len(p)))
				if err := active.conn.Write(p); err != nil {
					fail()
				}
				continue
			}
			if !usable() || health.IsZero() || now.Before(health) {
				continue
			}
			if misses >= 2 {
				failRoute(true)
				continue
			}
			kind := Pulse
			if misses == 1 || measuring || (large && now.Sub(sampled) > 30*time.Second) {
				kind = Check
				sampled = now
				measuring = true
			}
			token = challenge(kind)
			if bench.armed {
				bench.sent = time.Now()
			}
			packet := Control(token, false)
			c.overhead.Add(int64(len(packet)))
			if err := active.conn.Write(packet); err != nil {
				fail()
				continue
			}
			misses++
			probeSent = time.Now()
			health = probeSent.Add(response.pulse())
			// Only overlap work on an already active network and the same
			// authenticated hub. A slow radio needs its bandwidth for probes.
			if misses == 2 && !migrating && !bench.armed && racing == nil &&
				now.After(preflightAfter) && active.route.Network == networks[0] &&
				c.t.on(networks[0]).attempt == defaults.attempt {
				choices := rankedRoutes(d, networks, &active.route, preferred, nil)
				cooling.rank(choices, networks, now)
				if len(choices) > 0 && !choices[0].Equal(active.route) && choices[0].Network == networks[0] &&
					choices[0].Path.gatewayID() == active.route.Path.gatewayID() {
					preflightAfter = now.Add(time.Minute)
					first := choices[0]
					if flight.length > 0 && flight.flags == 0 && resolver.due.IsZero() &&
						!requested.IsZero() && now.Sub(requested) < queuedLifetime-2*time.Second {
						if route, ok := cooling.recoveryEntry(d, active.route.Path, first.Network, offers(active.conn), now); ok {
							first = route
						}
					}
					early = c.preflight(first)
				}
			}
		}
	}
}

func wakeClass(packet []byte, dns bool) string {
	if dns {
		return "dns"
	}
	switch packet[9] {
	case 6:
		if !expectsReply(packet) {
			return "tcp-control"
		}
		return "tcp"
	case 17:
		return "udp"
	default:
		return "unsupported"
	}
}

// Pure acknowledgements must not start a timer after every completed request.
func expectsReply(b []byte) bool {
	if b[9] != 6 {
		return true
	}
	if len(b) < 40 || b[33]&4 != 0 {
		return false
	}
	header := 20 + int(binary.BigEndian.Uint16(b[32:])>>12)*4
	return b[33]&3 != 0 || len(b) > header
}
