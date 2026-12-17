package pilot

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type Route struct {
	Path    Path
	Network int64
}

// A handshake can succeed repeatedly on a path that stops transferring
// payload. Cool failed *sessions* per Android network, without permanently
// excluding any signed route. The directory bounds the table to maxPaths x 2.
type pathKey struct {
	network int64
	id      string
}

type cooldown map[pathKey]time.Time

// The physical radio carries the entry transport when one is present.
// The inner TLS path still identifies the exit that owns the TCP flows.
func (p Path) carrier() Path {
	if p.via != nil {
		return *p.via
	}
	return p
}

func (c cooldown) failed(r Route, now time.Time) {
	c[pathKey{r.Network, r.Path.carrier().ID}] = now.Add(90 * time.Second)
}

func (c cooldown) rank(choices []Route, networks [2]int64, now time.Time) {
	for key, until := range c {
		if !now.Before(until) || (key.network != networks[0] && key.network != networks[1]) {
			delete(c, key)
		}
	}
	if len(c) == 0 {
		return
	}
	// Try available paths first. If every path has failed, retry the one
	// that has rested longest. A cooling route remains a last resort.
	sort.SliceStable(choices, func(i, j int) bool {
		a, b := choices[i], choices[j]
		return c[pathKey{a.Network, a.Path.ID}].Before(c[pathKey{b.Network, b.Path.ID}])
	})
}

func (r Route) Equal(o Route) bool { return r.Network == o.Network && r.Path.Equal(o.Path) }

// Once the incumbent has actually failed, keep the first recovery slot on
// its hub but do not spend the second one waiting on another port of it.
// An elective handoff never calls this function.
func (c cooldown) spreadRecovery(choices []Route, previous *Route, now time.Time) bool {
	if previous == nil || len(choices) < 2 || choices[0].Path.gatewayID() != previous.Path.gatewayID() {
		return false
	}
	first := choices[0]
	best := -1
	for i := 1; i < len(choices); i++ {
		r := choices[i]
		if r.Network != first.Network || r.Path.gatewayID() == first.Path.gatewayID() ||
			c[pathKey{r.Network, r.Path.ID}].After(now) {
			continue
		}
		if best == -1 || r.Path.Protocol != first.Path.Protocol {
			best = i
			if r.Path.Protocol != first.Path.Protocol {
				break
			}
		}
	}
	if best == -1 {
		return false
	}
	choices[1], choices[best] = choices[best], choices[1]
	return true
}

type openLink func(context.Context, Path, int64) (Link, error)

// A removed radio cancels a whole race. Its socket opens can still be
// unwinding while the replacement starts, so share the limit across races.
func limitHandshakes(open openLink) openLink {
	slots := make(chan struct{}, 2)
	return func(ctx context.Context, p Path, network int64) (Link, error) {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return open(ctx, p, network)
	}
}

type attemptError struct {
	stage string
	err   error
}

func (e *attemptError) Error() string { return e.stage + " check failed" }
func (e *attemptError) Unwrap() error { return e.err }

type candidate struct {
	route             Route
	conn              Link
	closeOnce         sync.Once
	overhead          *atomic.Int64
	probeRTT          time.Duration
	setup             time.Duration
	returnBaseline    time.Duration // Only for a measured improvement via another ingress.
	retriedActivation bool
	earlyEntry        bool // Prepared during the last health check on the failing radio.
}

// A reply to a retransmitted request cannot be attributed to either write.
// Including the retry timer would make the next real outage look like a slow
// link. Keep the unambiguous full-MTU measurement in that case.
func (c *candidate) initialRTT(commit time.Duration) responseTime {
	if c.retriedActivation {
		return responseTime(c.probeRTT)
	}
	return responseTime(max(c.probeRTT, commit))
}

func (c *candidate) close() {
	c.closeOnce.Do(func() { _ = c.conn.Close() })
}

func (c *candidate) writeControl(ctx context.Context, request []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.overhead.Add(int64(len(request)))
	return c.conn.Write(request)
}

func (c *candidate) command(ctx context.Context, kind byte) (result error) {
	body := challenge(kind)
	var retry time.Duration
	if kind == Activate && c.route.Path.Protocol == Masque {
		retry = max(250*time.Millisecond, 2*c.probeRTT+50*time.Millisecond)
		if deadline, ok := ctx.Deadline(); ok {
			retry = min(retry, time.Until(deadline)/2)
		}
	}
	abort := context.AfterFunc(ctx, c.close)
	defer abort()
	request := Control(body, false)
	if err := c.writeControl(ctx, request); err != nil {
		return err
	}
	if retry > 0 {
		// Only a single, idempotent activation can be repeated. Join the
		// timer before returning ownership of the socket to the data plane.
		done := make(chan struct{})
		var writeErr error
		timer := time.AfterFunc(retry, func() {
			defer close(done)
			if writeErr = c.writeControl(ctx, request); writeErr != nil {
				c.close()
			}
		})
		defer func() {
			if !timer.Stop() {
				<-done
				c.retriedActivation = true
				if writeErr != nil {
					result = writeErr
				}
			}
		}()
	}
	return c.controlReply(ctx, body)
}

func (c *candidate) controlReply(ctx context.Context, body []byte) error {
	return c.readReply(ctx, ControlIP, func(reply []byte) bool {
		return bytes.Equal(ControlBody(reply, true), body)
	})
}

func (c *candidate) readReply(ctx context.Context, src netip.Addr, test func([]byte) bool) error {
	var buf [MTU + 1]byte
	for {
		n, err := c.conn.Read(buf[:])
		if err != nil {
			return err
		}
		c.overhead.Add(int64(n))
		from, dst, ok := IPv4(buf[:n])
		if ok && from == src && dst == ClientIP && test(buf[:n]) {
			return ctx.Err()
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}

func (c *candidate) verify(ctx context.Context) error {
	abort := context.AfterFunc(ctx, c.close)
	defer abort()
	body := challenge(Check)
	id := binary.BigEndian.Uint16(challenge(Pulse)[1:3])
	dns := DNSProbePacket(DNS[0], DNSQuestion(id), false)
	started := time.Now()
	if err := c.writeControl(ctx, Control(body, false)); err != nil {
		return &attemptError{"mtu", err}
	}
	// The gateway processes ordered frames serially, even when the inner
	// WebSocket runs through an HTTP/3 entry. A DATAGRAM could overtake
	// Check, so wait for its acknowledgement on that transport.
	ordered := c.route.Path.Protocol == WebSocket
	if ordered {
		if err := c.writeControl(ctx, dns); err != nil {
			return &attemptError{"dns", err}
		}
	}
	if err := c.controlReply(ctx, body); err != nil {
		return &attemptError{"mtu", err}
	}
	c.probeRTT = time.Since(started)
	if !ordered {
		if err := c.writeControl(ctx, dns); err != nil {
			return &attemptError{"dns", err}
		}
	}
	if err := c.readReply(ctx, DNS[0], func(b []byte) bool {
		return ValidDNSAnswer(DNSProbeBody(b, true), id)
	}); err != nil {
		return &attemptError{"dns", err}
	}
	return nil
}

func prepare(ctx context.Context, route Route, open openLink, overhead *atomic.Int64) (*candidate, error) {
	started := time.Now()
	link, err := open(ctx, route.Path, route.Network)
	if err != nil {
		return nil, &attemptError{"transport", err}
	}
	c := &candidate{route: route, conn: link, overhead: overhead}
	if err = c.verify(ctx); err != nil {
		c.close()
		return nil, err
	}
	c.setup = time.Since(started)
	return c, nil
}

// Keep the first-choice route first, but try another failure domain second.
// Cool paths from a failed, still reachable network come after fresh routes.
func routes(d Directory, networks [2]int64, avoid *Route) []Route {
	return rankedRoutes(d, networks, avoid, nil, nil)
}

func rankedRoutes(d Directory, networks [2]int64, avoid *Route, preferred map[int64]Path, active *candidate) []Route {
	return (*routeHistory)(nil).routes(d, networks, avoid, preferred, active)
}

func (h *routeHistory) routes(d Directory, networks [2]int64, avoid *Route, preferred map[int64]Path, active *candidate) []Route {
	var primary, secondary, failed []Route
	for _, network := range networks {
		if network == 0 {
			continue
		}
		var group []Route
		for _, p := range d.Paths {
			r := Route{p, network}
			if avoid != nil && r.Equal(*avoid) {
				failed = append(failed, r)
				continue
			}
			group = append(group, r)
		}
		var anchor *Path
		if active != nil {
			anchor = &active.route.Path
		} else if avoid != nil {
			anchor = &avoid.Path
		}
		known, seen := preferred[network]
		recentFailures := h.order(group, time.Now(), anchor == nil && !seen)
		// Prefer continuity on a shared exit, then the last working path on
		// this network. Neither hint may add a path absent from the directory.
		rank := func(p Path) int {
			score := 0
			if anchor != nil && p.gatewayID() == anchor.gatewayID() {
				score += 2
			}
			if seen && p.Equal(known) {
				score++
			}
			return score
		}
		sort.SliceStable(group, func(i, j int) bool { return rank(group[i].Path) > rank(group[j].Path) })
		if len(group) > 2 {
			// A cold start should not spend both attempts on the same
			// unreachable IP. A live TCP flow gives its gateway priority.
			first := group[0].Path
			secondRank := func(p Path) int {
				score := 0
				if anchor == nil && recentFailures[p.ID] {
					score -= 8
				}
				if p.Host != first.Host || p.Address.Addr() != first.Address.Addr() {
					score++
				}
				if p.Protocol != first.Protocol {
					score += 2
				}
				if anchor != nil && p.gatewayID() == anchor.gatewayID() {
					score += 4
				}
				return score
			}
			best := 1
			for i := 2; i < len(group); i++ {
				if secondRank(group[i].Path) > secondRank(group[best].Path) {
					best = i
				}
			}
			if h != nil && anchor == nil {
				// Move this gateway's alternate transport up without
				// giving the same gateway two early attempts.
				for i := 1; i < best; i++ {
					if group[i].Path.gatewayID() == group[best].Path.gatewayID() {
						group[i], group[best] = group[best], group[i]
						best = i
						break
					}
				}
				next := group[best]
				copy(group[2:best+1], group[1:best])
				group[1] = next
			} else {
				group[1], group[best] = group[best], group[1]
			}
		}
		if network == networks[0] {
			primary = group
		} else {
			secondary = group
		}
	}
	return append(append(primary, secondary...), failed...)
}

var errExhausted = errors.New("no verified route")

// Probe performs the same transport, MTU and DNS checks as the VPN but never
// asks the gateway to change its active route. Used by the enrollment screen.
func Probe(ctx context.Context, d Dialer, dir Directory, network int64) (string, error) {
	if err := dir.validate(time.Now()); err != nil {
		return "", err
	}
	winner, err := race(ctx, routes(dir, [2]int64{network, 0}, nil), d.Open, d.timings(), new(atomic.Int64), nil, time.Time{})
	if err != nil {
		return "", err
	}
	defer winner.close()
	return winner.route.Path.Protocol, nil
}

// Never report raw transport errors, hostnames, addresses or DNS payloads.
func ProbeStage(ctx context.Context, d Dialer, dir Directory, network int64) string {
	if dir.validate(time.Now()) != nil || len(dir.Paths) != 1 {
		return "unavailable"
	}
	// Explicit diagnostics only. A single handshake can succeed even on
	// a path that stops carrying data after the first few packets.
	t := d.timings().on(network)
	limited, cancel := context.WithTimeout(ctx, t.attempt)
	defer cancel()
	c, err := prepare(limited, Route{dir.Paths[0], network}, d.Open, new(atomic.Int64))
	if err == nil {
		defer c.close()
		repeats := 5
		if t.attempt > defaults.attempt {
			repeats = 2
		}
		for range repeats {
			if c.command(limited, Check) != nil {
				return "stalled"
			}
		}
		return "ok"
	}
	var problem *attemptError
	if errors.As(err, &problem) {
		return problem.stage
	}
	return "unavailable"
}

type prepared struct {
	c   *candidate
	err error
}

// A single in-progress handshake may overlap the last unanswered health
// probe. It owns no traffic. The recovery race can claim this attempt once,
// otherwise cancellation closes even an already verified, waiting link.
type preflight struct {
	route  Route
	cancel context.CancelFunc
	result chan prepared
	entry  *entrySetup
}

func (c *Client) preflight(r Route) *preflight {
	return c.preflightUntil(c.ctx, r, time.Time{})
}

func (c *Client) preflightUntil(parent context.Context, r Route, deadline time.Time) *preflight {
	ctx, cancel := context.WithCancel(parent)
	p := &preflight{route: r, cancel: cancel, result: make(chan prepared)}
	if r.Path.via != nil {
		c.entryStarts.Add(1)
		if deadline.IsZero() {
			// Migration backups already have a deadline. They cannot
			// postpone a radio request or shorten the speculative cooldown.
			deadline = time.Now().Add(entrySetupLimit)
			p.entry = &entrySetup{network: r.Network, until: deadline}
			ctx = context.WithValue(ctx, entrySetupKey{}, p.entry)
		}
	}
	go func() {
		limit := c.t.on(r.Network).attempt
		if r.Path.via != nil {
			limit = min(limit, entrySetupLimit)
		}
		if !deadline.IsZero() {
			limit = min(limit, time.Until(deadline))
		}
		attempt, stop := context.WithTimeout(ctx, limit)
		link, err := prepare(attempt, r, c.open, &c.overhead)
		stop()
		if p.entry != nil {
			if link != nil {
				link.earlyEntry = true
			} else {
				p.entry.accepted.Store(false)
			}
		}
		select {
		case p.result <- prepared{link, err}:
		case <-ctx.Done():
			if p.entry != nil {
				p.entry.accepted.Store(false)
			}
			if link != nil {
				link.close()
			}
		}
	}()
	return p
}

// A late replacement radio can arrive with little of the TCP recovery
// budget left. Give migration one stagger alone, then overlap a single
// approved entry with its second stagger. The caller joins the timer
// before changing the route plan or transferring the attempt to race.
func (c *Client) migrationEntry(ctx context.Context, choices []Route, target int64, deadline time.Time, stagger time.Duration) func() *preflight {
	if deadline.IsZero() || len(choices) < 2 || choices[1].Path.via == nil ||
		choices[1].Network != target || choices[0].Network != target ||
		choices[0].Path.gatewayID() != choices[1].Path.gatewayID() ||
		time.Until(deadline) <= stagger {
		return nil
	}
	route := choices[1]
	if choices[0].Path.via != nil {
		route = choices[0]
	}
	done := make(chan struct{})
	var spare *preflight
	timer := time.AfterFunc(stagger, func() {
		defer close(done)
		if ctx.Err() == nil && time.Now().Before(deadline) {
			spare = c.preflightUntil(ctx, route, deadline)
		}
	})
	return func() *preflight {
		if timer.Stop() {
			return nil
		}
		<-done
		return spare
	}
}

func (p *preflight) stop() {
	if p != nil {
		p.cancel()
	}
}

// At most two handshakes run concurrently, only during a recovery or handoff.
// A verified standby may wait briefly for an existing TCP owner. No candidate
// can promote itself or carry application traffic before activation.
func race(ctx context.Context, choices []Route, open openLink, t timings, overhead *atomic.Int64, early *preflight, preferUntil time.Time) (*candidate, error) {
	return raceNetworks(ctx, choices, open, t, overhead, early, preferUntil, nil)
}

func raceNetworks(ctx context.Context, choices []Route, open openLink, t timings, overhead *atomic.Int64, early *preflight, preferUntil time.Time, extra <-chan []Route) (*candidate, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer early.stop()
	if len(choices) == 0 {
		return nil, errExhausted
	}
	if early != nil && early.route.Path.via != nil && len(choices) > 1 && choices[1].Equal(early.route) {
		// Reuse the already started entry only if both signed endpoints
		// are still present in the new plan. It consumes one race slot.
		choices[0], choices[1] = choices[1], choices[0]
	}
	if early != nil && !choices[0].Equal(early.route) {
		early.stop()
		early = nil
	}
	var failure error
	type attemptResult struct {
		prepared
		owner  bool
		slot   int
		route  Route
		short  bool
		sticky bool
	}
	results := make(chan attemptResult)
	active, owners := 0, 0
	var radios [2]int64
	cold := extra != nil
	// On an ordinary cold start, rotate silent endpoints sooner. Give
	// shortened timeouts one full-budget retry after the other choices.
	fast := cold && t.history != nil && len(choices) > 2
	shortened := make(map[pathKey]bool)
	hub := choices[0].Path.gatewayID()
	start := func() {
		slot, next := 0, 0
		if radios[0] != 0 {
			slot = 1
		}
		// During initial setup, give each available radio one slot.
		// Keep the signed path order within each radio. A session with
		// a previous owner still uses its existing continuity policy.
		if cold && active == 1 {
			for i, r := range choices {
				if r.Network != radios[1-slot] {
					next = i
					break
				}
			}
		}
		route := choices[next]
		radios[slot] = route.Network
		owner := !preferUntil.IsZero() && route.Path.gatewayID() == hub
		if owner {
			owners++
		}
		if next == 0 {
			choices = choices[1:]
		} else {
			choices = append(choices[:next], choices[next+1:]...)
		}
		claim := early
		early = nil
		key := pathKey{route.Network, route.Path.ID}
		limit := t.on(route.Network).attempt
		var short, sticky bool
		if fast && claim == nil && limit == defaults.attempt {
			full, recent := t.history.startPolicy(route, time.Now())
			sticky = recent
			short = !full && !shortened[key]
			if short {
				limit = coldAttempt
				shortened[key] = true
			}
		}
		active++
		go func() {
			var result prepared
			retry := false
			if claim != nil {
				select {
				case result = <-claim.result:
				case <-ctx.Done():
					return
				}
			} else {
				if route.Path.via != nil && !preferUntil.IsZero() {
					// Only emergency recovery has an independent exit waiting
					// for this slot. A live handoff can use the normal timeout.
					limit = min(limit, entrySetupLimit, time.Until(preferUntil))
				}
				attempt, stop := context.WithTimeout(ctx, limit)
				result.c, result.err = prepare(attempt, route, open, overhead)
				retry = short && result.err != nil && attempt.Err() == context.DeadlineExceeded
				stop()
			}
			select {
			case results <- attemptResult{result, owner, slot, route, retry, sticky}:
			case <-ctx.Done():
				if result.c != nil {
					result.c.close()
				}
			}
		}()
	}
	stagger := t.on(choices[0].Network).stagger
	if fast && stagger == defaults.stagger {
		stagger = 180 * time.Millisecond
	}
	if early != nil && len(choices) > 1 && choices[0].Path.via != nil && choices[1].Path.via != nil {
		// The early entry already ran during the second migration stagger.
		// Reuse the slot freed by the failed probe without waiting a third.
		stagger = 0
	}
	start()
	timer := time.NewTimer(stagger)
	defer timer.Stop()
	for active > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case joined := <-extra:
			extra = nil
			choices = append(choices, joined...)
			if active < 2 && len(choices) > 0 {
				timer.Stop()
				start()
			}
		case r := <-results:
			active--
			radios[r.slot] = 0
			if r.owner {
				owners--
			}
			if r.c != nil {
				// Compare only an already-running standby on the same
				// radio. Never start another socket for load balancing.
				if fast && active == 1 && radios[1-r.slot] == r.route.Network &&
					!r.sticky && t.on(r.route.Network).attempt == defaults.attempt {
					load := offers(r.c.conn)
					if load.measured && load.load >= 20 {
						timer.Reset(120 * time.Millisecond)
						select {
						case <-ctx.Done():
							r.c.close()
							return nil, ctx.Err()
						case <-timer.C:
							return r.c, nil
						case other := <-results:
							if other.c != nil {
								return lessLoaded(r.c, other.c), nil
							}
							return r.c, nil
						}
					}
				}
				if r.owner || owners == 0 || !time.Now().Before(preferUntil) {
					return r.c, nil
				}
				// Exactly one attempt remains, on the previous hub. Keep
				// the verified fallback passive until that attempt finishes
				// or the original unanswered packet's budget runs out.
				timer.Reset(time.Until(preferUntil))
				select {
				case <-ctx.Done():
					r.c.close()
					return nil, ctx.Err()
				case <-timer.C:
					return r.c, nil
				case other := <-results:
					if other.c == nil {
						return r.c, nil
					}
					r.c.close()
					return other.c, nil
				}
			}
			failure = r.err
			if r.short {
				choices = append(choices, r.route)
			}
			if cold && ctx.Err() == nil && !errors.Is(r.err, context.Canceled) {
				t.history.record(r.route, 0, false)
			}
			if len(choices) > 0 {
				start()
			}
		case <-timer.C:
			if active < 2 && len(choices) > 0 {
				start()
			}
		}
	}
	return nil, errors.Join(errExhausted, failure)
}
