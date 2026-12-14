package pilot

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type capturedTun struct {
	quietTun
	out chan []byte
}

func (t *capturedTun) Write(b []byte) (int, error) {
	t.out <- bytes.Clone(b)
	return len(b), nil
}

// Model one verified transport. The test deliberately delays delivery of a
// final inbound packet until after the replacement has been activated.
type scriptedLink struct {
	in     chan []byte
	sent   chan []byte
	closed chan struct{}
	once   sync.Once
}

func (l *scriptedLink) Read(b []byte) (int, error) {
	select {
	case data := <-l.in:
		return copy(b, data), nil
	case <-l.closed:
		return 0, io.EOF
	}
}

func (l *scriptedLink) Write(b []byte) error {
	if token := ControlBody(b, false); token != nil {
		l.in <- Control(token, true)
	} else if q := DNSProbeBody(b, false); q != nil {
		a := bytes.Clone(q)
		a[2] |= 0x80
		binary.BigEndian.PutUint16(a[6:8], 1)
		a = append(a, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 93, 184, 216, 34)
		l.in <- DNSProbePacket(DNS[0], a, true)
	} else if l.sent != nil {
		l.sent <- bytes.Clone(b)
	}
	return nil
}

func TestBoundedRecoveryBurst(t *testing.T) {
	d := testDirectory(t)
	tun := &quietTun{in: make(chan []byte), closed: make(chan struct{})}
	unblock := make(chan struct{})
	link := &scriptedLink{in: make(chan []byte, 4), sent: make(chan []byte, queuedLimit+5), closed: make(chan struct{})}
	open := func(ctx context.Context, _ Path, _ int64) (Link, error) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-unblock:
			return link, nil
		}
	}
	events := make(chan Status, 16)
	c, err := start(tun, open, d, func(s Status) { events <- s }, defaults)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Networks(1, 0); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(3 * time.Second)
	dst := netip.MustParseAddr("93.184.216.34")
	for i := 0; i < queuedLimit+3; i++ {
		packet := UDP(ClientIP, dst, 4000, 9000, binary.BigEndian.AppendUint16(nil, uint16(i)))
		select {
		case tun.in <- packet:
		case <-deadline:
			t.Fatal("blocked while holding burst")
		}
	}
	// The next read proves the previous packet reached the event queue.
	select {
	case tun.in <- nil:
	case <-deadline:
		t.Fatal("reader did not deliver the end of the burst")
	}
	for len(c.in) != 0 {
		select {
		case <-deadline:
			t.Fatal("client did not consume burst")
		case <-time.After(time.Millisecond):
		}
	}
	close(unblock)
	for {
		select {
		case s := <-events:
			if s.Phase != "online" {
				continue
			}
			if s.Queued != queuedLimit || s.QueueDrops != 3 {
				t.Fatalf("unexpected queue limits: %+v", s)
			}
			for i := range queuedLimit {
				select {
				case b := <-link.sent:
					if body := UDPBody(b, 4000, 9000); len(body) != 2 || int(binary.BigEndian.Uint16(body)) != i {
						t.Fatalf("packet %d lost or reordered", i)
					}
				case <-deadline:
					t.Fatal("burst not flushed")
				}
			}
			return
		case <-deadline:
			t.Fatal("client did not connect")
		}
	}
}

func (l *scriptedLink) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

type slowControlLink struct {
	*scriptedLink
	active bool
	probes chan struct{}
}

type withheldProbes struct {
	*scriptedLink
	active bool
	probes chan []byte
}

func (l *withheldProbes) Write(b []byte) error {
	if body := ControlBody(b, false); body != nil {
		if l.active {
			l.probes <- Control(body, true)
			return nil
		}
		l.active = body[0] == Activate
	}
	return l.scriptedLink.Write(b)
}

func TestLastProbeProtectsTheNextPacket(t *testing.T) {
	for _, action := range []string{"late-reply", "replacement", "offline", "revoke", "close", "constrained", "other-hub"} {
		t.Run(action, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := testDirectory(t)
				spare := d.Paths[0]
				spare.ID, spare.Protocol = "second", WebSocket
				if action == "other-hub" {
					spare.Certificate = testDirectory(t).Paths[0].Certificate
				}
				d.Paths = append(d.Paths, spare)
				tun := &quietTun{in: make(chan []byte), closed: make(chan struct{})}
				makeLink := func() *scriptedLink {
					return &scriptedLink{in: make(chan []byte, 4), sent: make(chan []byte, 4), closed: make(chan struct{})}
				}
				first := &withheldProbes{scriptedLink: makeLink(), probes: make(chan []byte, 3)}
				second := &withheldProbes{scriptedLink: makeLink(), probes: make(chan []byte, 3)}
				var opens atomic.Int32
				open := func(_ context.Context, p Path, n int64) (Link, error) {
					if opens.Add(1) == 1 && p.ID == "first" && n == 1 {
						return first, nil
					}
					if p.ID != "second" || n != 1 {
						return nil, io.ErrUnexpectedEOF
					}
					return second, nil
				}
				events := make(chan Status, 16)
				timing := defaults
				timing.constrained = func(int64) bool { return action == "constrained" }
				c, err := start(tun, open, d, func(s Status) { events <- s }, timing)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				if err := c.Networks(1, 0); err != nil {
					t.Fatal(err)
				}
				packet := func(b byte) []byte {
					return UDP(ClientIP, netip.MustParseAddr("93.184.216.34"), 4010, 9000, []byte{b})
				}
				wait := func(ch <-chan []byte) []byte {
					t.Helper()
					select {
					case b := <-ch:
						return b
					case <-time.After(3 * time.Second):
						t.Fatal("expected data or probe")
						return nil
					}
				}
				tun.in <- packet(0)
				wait(first.sent)
				wait(first.probes)
				synctest.Wait()
				if opens.Load() != 1 {
					t.Fatal("started the spare before missing a probe")
				}
				last := wait(first.probes)
				tun.in <- packet(1)
				synctest.Wait()
				if action == "constrained" || action == "other-hub" {
					if opens.Load() != 1 {
						t.Fatal("speculative dial on a constrained network or an independent exit")
					}
					return
				}
				if opens.Load() != 2 || second.active {
					t.Fatal("the spare must be prepared but inactive during the last probe")
				}
				switch action {
				case "offline":
					err = c.Networks(0, 0)
				case "revoke":
					d.Paths = nil
					d.Revision++
					err = c.Configure(d)
				case "close":
					err = c.Close()
				}
				if err != nil {
					t.Fatal(err)
				}
				assertClosed := func() {
					t.Helper()
					synctest.Wait()
					select {
					case <-second.closed:
					default:
						t.Fatal("unused handshake leaked a socket")
					}
					if second.active || len(second.sent) != 0 {
						t.Fatal("discarded preflight carried traffic")
					}
				}
				if action == "offline" || action == "revoke" || action == "close" {
					assertClosed()
					return
				}
				select {
				case <-first.sent:
					t.Fatal("submitted new application data to a silent path during the last probe")
				case <-second.sent:
					t.Fatal("submitted data to an uncommitted spare")
				case <-time.After(45 * time.Millisecond):
				}
				target := second.scriptedLink
				if action == "late-reply" {
					first.in <- last
					target = first.scriptedLink
				}
				if got := wait(target.sent); !bytes.Equal(got, packet(1)) {
					t.Fatal("wrong packet after liveness decision")
				}
				synctest.Wait()
				if opens.Load() != 2 || second.active != (action == "replacement") {
					t.Fatal("preflight was duplicated or claimed at the wrong time")
				}
				if action == "late-reply" {
					assertClosed()
					wait(first.probes)
					last = wait(first.probes)
					synctest.Wait()
					if opens.Load() != 2 {
						t.Fatal("second speculative dial within one minute")
					}
					first.in <- last
				}
				select {
				case <-first.sent:
					t.Fatal("duplicate on original route")
				case <-second.sent:
					t.Fatal("duplicate on replacement route")
				case <-time.After(50 * time.Millisecond):
				}
			})
		})
	}
}

func TestRecoverSameHubWithVerifiedStandby(t *testing.T) {
	for _, mode := range []string{"short-tcp", "long-tcp", "new-dns", "new-syn", "cancel", "failed-owner"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := testDirectory(t)
				other := testDirectory(t).Paths[0]
				other.ID = "independent"
				other.Address = netip.MustParseAddrPort("192.0.2.2:443")
				owner := d.Paths[0]
				owner.ID, owner.Protocol = "same-hub", WebSocket
				d.Paths = append(d.Paths, owner, other)
				tun := &quietTun{in: make(chan []byte), closed: make(chan struct{})}
				link := func() *scriptedLink {
					return &scriptedLink{in: make(chan []byte, 8), sent: make(chan []byte, 8), closed: make(chan struct{})}
				}
				silent := &withheldProbes{scriptedLink: link(), probes: make(chan []byte, 4)}
				standby := &withheldProbes{scriptedLink: link(), probes: make(chan []byte, 4)}
				resumed := link()
				release := make(chan struct{})
				var checked atomic.Bool
				open := func(ctx context.Context, p Path, _ int64) (Link, error) {
					switch p.ID {
					case owner.ID:
						select {
						case <-ctx.Done():
							return nil, ctx.Err()
						case <-release:
							if mode == "failed-owner" {
								return nil, io.ErrUnexpectedEOF
							}
							return resumed, nil
						}
					case other.ID:
						checked.Store(true)
						return standby, nil
					default:
						return silent, nil
					}
				}
				var latest atomic.Pointer[Status]
				c, err := start(tun, open, d, func(s Status) { latest.Store(&s) }, defaults)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				if err := c.Networks(1, 0); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if latest.Load().Path != "first" {
					t.Fatal("missing initial path")
				}
				data := testSegment(400)
				switch mode {
				case "new-dns":
					data = UDP(ClientIP, DNS[0], 4042, 53, DNSQuestion(42))
				case "new-syn":
					data[33] = 2
				}
				tun.in <- data
				time.Sleep(2600 * time.Millisecond)
				synctest.Wait()
				if !checked.Load() {
					t.Fatal("independent gateway was not checked promptly")
				}
				if mode == "new-dns" || mode == "new-syn" {
					if latest.Load().Path != other.ID {
						t.Fatal("fresh request waited for a prior TCP owner")
					}
					return
				}
				if latest.Load().Phase != "connecting" || len(standby.sent) != 0 {
					t.Fatal("sent traffic to the independent gateway prematurely")
				}
				switch mode {
				case "cancel":
					if err := c.Networks(0, 0); err != nil {
						t.Fatal(err)
					}
				case "short-tcp":
					time.Sleep(1050 * time.Millisecond)
					close(release)
				case "failed-owner":
					close(release)
				case "long-tcp":
					time.Sleep(1450 * time.Millisecond)
				}
				synctest.Wait()
				if mode == "failed-owner" || mode == "long-tcp" {
					if latest.Load().Path != other.ID {
						t.Fatal("standby not used after failure or deadline")
					}
					return
				}
				if mode == "short-tcp" && (latest.Load().Path != owner.ID || latest.Load().Recoveries != 1) {
					t.Fatal("lost the live TCP owner during a short gap")
				}
				select {
				case <-standby.closed:
				default:
					t.Fatal("unused standby retained")
				}
			})
		})
	}
}

func TestPreflightSharesTheTwoAttemptLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := testDirectory(t)
		p := d.Paths[0]
		choices := []Route{{p, 1}, {p, 2}, {p, 3}}
		var active, calls atomic.Int32
		open := func(ctx context.Context, _ Path, _ int64) (Link, error) {
			calls.Add(1)
			active.Add(1)
			defer active.Add(-1)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		c := &Client{ctx: context.Background(), open: open, t: defaults}
		early := c.preflight(choices[0])
		synctest.Wait()
		ctx, cancel := context.WithCancel(c.ctx)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := race(ctx, choices, open, c.t, &c.overhead, early, time.Time{})
			done <- err
		}()
		synctest.Wait()
		if calls.Load() != 1 {
			t.Fatal("handshake duplicated on claim")
		}
		time.Sleep(2 * defaults.stagger)
		synctest.Wait()
		if active.Load() != 2 || calls.Load() != 2 {
			t.Fatalf("want two attempts including the preflight, got %d active in %d calls", active.Load(), calls.Load())
		}
		cancel()
		if err := <-done; err != context.Canceled {
			t.Fatalf("unreported cancellation: %v", err)
		}
		synctest.Wait()
		if active.Load() != 0 || calls.Load() != 2 {
			t.Fatal("a cancelled race retained or started work")
		}
	})
}

type slowPayloadLink struct {
	*scriptedLink
	release chan struct{}
}

func (l *slowPayloadLink) Write(b []byte) error {
	if ControlBody(b, false) != nil || DNSProbeBody(b, false) != nil {
		return l.scriptedLink.Write(b)
	}
	l.sent <- bytes.Clone(b)
	select {
	case <-l.closed:
		return io.ErrClosedPipe
	case <-l.release:
		return nil
	}
}

func TestBlockedRecoveryWrite(t *testing.T) {
	for _, mode := range []string{"close", "expiry", "queue-age"} {
		t.Run(mode, func(t *testing.T) {
			d := testDirectory(t)
			if mode == "expiry" {
				d.Expires = time.Now().Add(650 * time.Millisecond)
			}
			tun := &quietTun{in: make(chan []byte), closed: make(chan struct{})}
			link := &slowPayloadLink{
				scriptedLink: &scriptedLink{in: make(chan []byte, 4), sent: make(chan []byte, 4), closed: make(chan struct{})},
				release:      make(chan struct{}),
			}
			ready := make(chan struct{})
			open := func(ctx context.Context, _ Path, _ int64) (Link, error) {
				select {
				case <-ready:
					return link, nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			events := make(chan Status, 32)
			c, err := start(tun, open, d, func(s Status) { events <- s }, defaults)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			defer link.Close()
			if err := c.Networks(1, 0); err != nil {
				t.Fatal(err)
			}
			for i := range 2 {
				c.in <- frame{packet: UDP(ClientIP, netip.MustParseAddr("93.184.216.34"), 4010, 9000, []byte{byte(i)})}
			}
			deadline := time.After(2 * time.Second)
			for len(c.in) != 0 {
				select {
				case <-deadline:
					t.Fatal("burst not queued")
				case <-time.After(time.Millisecond):
				}
			}
			close(ready)
			select {
			case <-link.sent:
			case <-deadline:
				t.Fatal("first write not started")
			}
			if mode == "close" {
				go c.Close()
				select {
				case <-c.done:
				case <-time.After(500 * time.Millisecond):
					t.Fatal("shutdown blocked by a stalled transport write")
				}
				return
			}
			if mode == "expiry" {
				time.Sleep(time.Until(d.Expires) + 10*time.Millisecond)
			} else {
				time.Sleep(queuedLifetime + 10*time.Millisecond)
			}
			close(link.release)
			select {
			case <-link.sent:
				t.Fatal("stale second packet was transmitted")
			case <-time.After(80 * time.Millisecond):
			}
		})
	}
}

func (l *slowControlLink) Write(b []byte) error {
	body := ControlBody(b, false)
	if len(body) == 0 {
		return l.scriptedLink.Write(b)
	}
	if body[0] == Activate {
		l.active = true
		return l.scriptedLink.Write(b)
	}
	delay := 520 * time.Millisecond
	if l.active {
		delay = 1150 * time.Millisecond
		l.probes <- struct{}{}
	}
	reply := Control(body, true)
	time.AfterFunc(delay, func() {
		select {
		case <-l.closed:
		case l.in <- reply:
		}
	})
	return nil
}

func TestSlowHealthyPathKeepsOneSession(t *testing.T) {
	d := testDirectory(t)
	tun := &quietTun{in: make(chan []byte), closed: make(chan struct{})}
	probes := make(chan struct{}, 8)
	open := func(context.Context, Path, int64) (Link, error) {
		l := &scriptedLink{in: make(chan []byte, 4), closed: make(chan struct{})}
		return &slowControlLink{scriptedLink: l, probes: probes}, nil
	}
	events := make(chan Status, 16)
	c, err := start(tun, open, d, func(s Status) { events <- s }, defaults)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Networks(1, 0); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(6 * time.Second)
	for {
		select {
		case s := <-events:
			if s.Phase != "online" {
				continue
			}
			tun.in <- UDP(ClientIP, netip.MustParseAddr("93.184.216.34"), 54000, 443, []byte("demand"))
			select {
			case <-probes:
			case <-deadline:
				t.Fatal("no liveness probe on demand")
			}
			select {
			case <-probes:
				t.Fatal("premature second probe on a measured slow path")
			case state := <-events:
				t.Fatalf("healthy path was replaced: %+v", state)
			case <-time.After(2 * time.Second):
				return
			}
		case <-deadline:
			t.Fatal("no active path")
		}
	}
}

// An optional handoff may fail while the old network still carries a flow.
// A healthy independent hub cannot pick up that TCP state.
func TestOptionalHandoffKeepsTheWorkingExit(t *testing.T) {
	d := testDirectory(t)
	d.Paths[0].Protocol = WebSocket
	other := testDirectory(t).Paths[0]
	other.ID = "independent"
	other.Address = netip.MustParseAddrPort("192.0.2.2:443")
	d.Paths = append(d.Paths, other)
	tun := &quietTun{in: make(chan []byte), closed: make(chan struct{})}
	open := func(ctx context.Context, p Path, n int64) (Link, error) {
		if n == 2 && p.ID != other.ID {
			return nil, io.ErrUnexpectedEOF
		}
		return &scriptedLink{in: make(chan []byte, 8), closed: make(chan struct{})}, nil
	}
	events := make(chan Status, 32)
	c, err := start(tun, open, d, func(s Status) { events <- s }, defaults)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	check := func(primary, backup, wantNetwork int64, wantPath string) {
		t.Helper()
		if err := c.Networks(primary, backup); err != nil {
			t.Fatal(err)
		}
		deadline := time.After(2 * time.Second)
		for {
			select {
			case s := <-events:
				if s.Phase != "online" {
					continue
				}
				if s.Network != wantNetwork || s.Path != wantPath {
					t.Fatalf("networks (%d, %d) selected %+v", primary, backup, s)
				}
				return
			case <-deadline:
				t.Fatal("handoff did not finish")
			}
		}
	}
	check(1, 0, 1, "first")
	check(2, 1, 1, "first")
	check(2, 0, 2, other.ID)
}

func TestOfflineIntervalRetainsExitPreference(t *testing.T) {
	d := testDirectory(t)
	d.Paths[0].Protocol = WebSocket
	other := testDirectory(t).Paths[0]
	other.ID = "independent"
	other.Address = netip.MustParseAddrPort("192.0.2.2:443")
	tun := &quietTun{in: make(chan []byte), closed: make(chan struct{})}
	open := func(context.Context, Path, int64) (Link, error) {
		return &scriptedLink{in: make(chan []byte, 8), closed: make(chan struct{})}, nil
	}
	events := make(chan Status, 32)
	c, err := start(tun, open, d, func(s Status) { events <- s }, defaults)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	wait := func(phase string, network int64) {
		t.Helper()
		deadline := time.After(2 * time.Second)
		for {
			select {
			case s := <-events:
				if s.Phase != phase {
					continue
				}
				if s.Network != network || (network != 0 && s.Path != "first") {
					t.Fatalf("lost the original hub: %+v", s)
				}
				return
			case <-deadline:
				t.Fatal("missing network transition")
			}
		}
	}
	wait("offline", 0)
	if err := c.Networks(1, 0); err != nil {
		t.Fatal(err)
	}
	wait("online", 1)
	d.Paths = append([]Path{other}, d.Paths...)
	d.Revision++
	if err := c.Configure(d); err != nil {
		t.Fatal(err)
	}
	wait("online", 1)
	if err := c.Networks(0, 0); err != nil {
		t.Fatal(err)
	}
	wait("offline", 0)
	if err := c.Networks(2, 0); err != nil {
		t.Fatal(err)
	}
	wait("online", 2)
}

func TestBoundedDownlinkDrain(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		t.Run(map[bool]string{false: "expiry", true: "revoked"}[revoke], func(t *testing.T) {
			d := testDirectory(t)
			d.Paths[0].Protocol = WebSocket
			d.Paths[0].Address = netip.MustParseAddrPort("9.9.9.9:443")
			tun := &capturedTun{quietTun: quietTun{in: make(chan []byte), closed: make(chan struct{})}, out: make(chan []byte, 8)}
			links := make(chan *scriptedLink, 4)
			open := func(context.Context, Path, int64) (Link, error) {
				l := &scriptedLink{in: make(chan []byte, 8), closed: make(chan struct{})}
				links <- l
				return l, nil
			}
			events := make(chan Status, 32)
			c, err := start(tun, open, d, func(s Status) { events <- s }, defaults)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			wait := func(phase string) Status {
				t.Helper()
				deadline := time.After(2 * time.Second)
				for {
					select {
					case s := <-events:
						if s.Phase == phase {
							return s
						}
					case <-deadline:
						t.Fatalf("no %s transition", phase)
					}
				}
			}
			if err := c.Networks(1, 0); err != nil {
				t.Fatal(err)
			}
			if first := wait("online"); !first.PublicPath {
				t.Fatal("public route marked local")
			}
			previous := <-links
			if err := c.Networks(2, 1); err != nil {
				t.Fatal(err)
			}
			if next := wait("online"); next.Network != 2 {
				t.Fatal("handover did not complete")
			}
			late := UDP(netip.MustParseAddr("93.184.216.34"), ClientIP, 123, 54000, []byte("late"))
			if revoke {
				d.Paths = nil
				d.Revision++
				if err := c.Configure(d); err != nil {
					t.Fatal(err)
				}
				if stale := wait("revoked"); stale.PublicPath || stale.Network != 0 {
					t.Fatal("revocation retained route metadata")
				}
			} else {
				previous.in <- Control(challenge(Pulse), true)
				previous.in <- late
				select {
				case b := <-tun.out:
					if !bytes.Equal(b, late) {
						t.Fatal("a stale control frame reached the interface")
					}
				case <-time.After(time.Second):
					t.Fatal("in-flight packet dropped")
				}
			}
			select {
			case <-previous.closed:
			case <-time.After(DrainWindow + 300*time.Millisecond):
				t.Fatal("draining socket retained")
			}
			previous.in <- late
			select {
			case <-tun.out:
				t.Fatal("a retired path delivered data")
			case <-time.After(30 * time.Millisecond):
			}
		})
	}
}
