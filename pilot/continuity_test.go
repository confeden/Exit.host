package pilot

import (
	"bytes"
	"context"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestContinuityRequiresBothCurrentSignedPaths(t *testing.T) {
	now := time.Now()
	d := Directory{Region: "pilot", Tier: "FREE", Revision: 7, Expires: now.Add(time.Hour)}
	owner := Path{ID: "original", Host: "a.example.org", Protocol: WebSocket, Pin: bytes.Repeat([]byte{1}, 32), Port: 443}
	other := Path{ID: "entry", Host: "b.example.org", Protocol: WebSocket, Pin: bytes.Repeat([]byte{2}, 32), Port: 8443}
	first := owner
	first.Protocol, first.ID = Masque, "quic"
	d.Paths = []Path{first, owner, other}
	const offer = "original/entry"
	for _, invalid := range []string{"", "a", "missing/entry", "entry/original", "original/original", "quic/entry", "original/entry/extra", "original/1.1.1.1:443"} {
		if _, ok := continuityPath(d, first, invalid); ok {
			t.Fatalf("accepted invalid offer %q", invalid)
		}
	}
	p, ok := continuityPath(d, first, offer)
	if !ok || p.via == nil || !p.via.Equal(other) || p.Equal(owner) || p.gatewayID() != first.gatewayID() {
		t.Fatal("lost the original owner or the signed entry")
	}
	if _, ok := continuityPath(d, p, offer); ok {
		t.Fatal("allowed a second hop")
	}
	if _, ok := retainedPath(d, p); !ok {
		t.Fatal("identical pair did not survive a fresh catalog")
	}
	for _, index := range []int{1, 2} {
		for _, change := range []string{"remove", "rotate", "port"} {
			dir := d
			dir.Paths = append([]Path(nil), d.Paths...)
			switch change {
			case "remove":
				dir.Paths = append(dir.Paths[:index], dir.Paths[index+1:]...)
			case "rotate":
				dir.Paths[index].Pin = bytes.Repeat([]byte{9}, 32)
			case "port":
				dir.Paths[index].Port++
			}
			if _, keep := retainedPath(dir, p); keep {
				t.Fatalf("retained changed member %d after %s", index, change)
			}
		}
	}
	d.Paths[1] = p
	if d.validate(now) == nil {
		t.Fatal("admitted a derived route as a signed path")
	}
	d.Paths[1] = owner
	d.Paths[2].Host = ""
	d.Paths[2].Address = netip.MustParseAddrPort("192.0.2.1:443")
	if _, ok := continuityPath(d, first, offer); ok {
		t.Fatal("offered an unlisted literal ingress")
	}
}

func TestEntryTimeoutLeavesAnIndependentStandby(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		owner := Path{ID: "a", Protocol: WebSocket, Pin: bytes.Repeat([]byte{1}, 32)}
		entry := Path{ID: "b", Protocol: WebSocket, Pin: bytes.Repeat([]byte{2}, 32)}
		via := owner
		via.via = &entry
		choices := []Route{{owner, 7}, {via, 7}, {entry, 7}}
		var active, calls, relays atomic.Int32
		standby := &scriptedLink{in: make(chan []byte, 4), closed: make(chan struct{})}
		open := func(ctx context.Context, p Path, network int64) (Link, error) {
			if active.Add(1) > 2 || network != 7 {
				t.Error("exceeded handshake or network budget")
			}
			defer active.Add(-1)
			calls.Add(1)
			if p.via != nil {
				relays.Add(1)
			}
			if p.Equal(entry) {
				return standby, nil
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}
		c := &Client{ctx: t.Context(), t: defaults, open: open}
		start := time.Now()
		early := c.preflight(choices[1])
		time.Sleep(550 * time.Millisecond)
		deadline := start.Add(3 * time.Second)
		got, err := race(c.ctx, choices, open, c.t, &c.overhead, early, deadline)
		if err != nil || !got.route.Path.Equal(entry) || !time.Now().Equal(deadline) {
			t.Fatalf("independent standby missed its deadline: elapsed=%v err=%v", time.Since(start), err)
		}
		got.close()
		synctest.Wait()
		if relays.Load() != 1 || calls.Load() != 3 || active.Load() != 0 {
			t.Fatal("duplicated preflight or retained a failed owner")
		}
	})
}

func TestEntryWaitRequiresProgressOnTheInterruptedNetwork(t *testing.T) {
	for _, mode := range []string{"silent", "slow", "failed", "canceled", "migration"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				entry := Path{ID: "entry", Protocol: WebSocket}
				r := Route{Path{ID: "owner", Protocol: WebSocket, via: &entry}, 7}
				c := &Client{ctx: t.Context(), t: defaults}
				c.open = func(ctx context.Context, _ Path, _ int64) (Link, error) {
					time.Sleep(300 * time.Millisecond)
					if mode != "silent" {
						entryAccepted(ctx)
					}
					if mode == "failed" {
						time.Sleep(400 * time.Millisecond)
						return nil, context.DeadlineExceeded
					}
					<-ctx.Done()
					return nil, ctx.Err()
				}
				var deadline time.Time
				if mode == "migration" {
					deadline = time.Now().Add(2 * time.Second)
				}
				p := c.preflightUntil(c.ctx, r, deadline)
				defer p.stop()
				time.Sleep(550 * time.Millisecond)
				if c.EntryWait(7) != 0 {
					t.Fatal("an unclaimed preflight affected the reserve")
				}
				c.entryProof.Store(p.entry)
				if c.EntryWait(8) != 0 || c.EntryWait(0) != 0 {
					t.Fatal("a different radio inherited entry progress")
				}
				want := 950 * time.Millisecond
				if mode == "silent" || mode == "migration" {
					want = 0
				}
				if got := c.EntryWait(7); got != want {
					t.Fatalf("unexpected evidence after the last probe: %v", got)
				}
				if mode == "canceled" {
					p.stop()
				}
				time.Sleep(650 * time.Millisecond)
				want = 0
				if mode == "slow" {
					want = 300 * time.Millisecond
				}
				if got := c.EntryWait(7); got != want {
					t.Fatalf("unexpected reserve wait: %v", got)
				}
				time.Sleep(301 * time.Millisecond)
				if c.EntryWait(7) != 0 {
					t.Fatal("a delayed timer extended the original attempt")
				}
			})
		})
	}
}

func TestSlowEntryWhileTheOldRadioStillWorks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		owner := Path{ID: "a", Protocol: WebSocket, Pin: bytes.Repeat([]byte{1}, 32)}
		entry := Path{ID: "b", Protocol: WebSocket, Pin: bytes.Repeat([]byte{2}, 32)}
		via := owner
		via.via = &entry
		choices := []Route{{owner, 7}, {via, 7}}
		open := func(ctx context.Context, p Path, network int64) (Link, error) {
			if p.via == nil {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			select {
			case <-time.After(3200 * time.Millisecond):
				return &scriptedLink{in: make(chan []byte, 4), closed: make(chan struct{})}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		start := time.Now()
		got, err := race(t.Context(), choices, open, defaults, new(atomic.Int64), nil, time.Time{})
		if err != nil {
			t.Fatalf("abandoned a viable entry during a voluntary move: %v", err)
		}
		defer got.close()
		if !got.route.Path.Equal(via) || time.Since(start) != defaults.stagger+3200*time.Millisecond {
			t.Fatal("expected the slower handoff through the same exit")
		}
	})
}

// Model the late cellular callback of a failed Wi-Fi QUIC session. The
// direct migration has one spare slot until it times out. The new radio
// may carry only one of the two ways to the original exit.
func TestFailedMigrationUsesBothEntryTransports(t *testing.T) {
	for _, mode := range []string{"h3", "tls", "neither"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := Path{ID: "owner", Protocol: WebSocket, Host: "c.example.org", Pin: bytes.Repeat([]byte{1}, 32), Port: 443}
				b := Path{ID: "entry", Protocol: WebSocket, Host: "d.example.org", Pin: bytes.Repeat([]byte{2}, 32), Port: 8443}
				old, udp := a, b
				old.ID, old.Protocol = "direct", Masque
				udp.ID, udp.Protocol = "entry-udp", Masque
				dir := Directory{Paths: []Path{old, a, b, udp}}
				previous := Route{old, 1}
				hints := entryOffers{tls: "owner/entry", h3: "owner/entry-udp"}
				now := time.Now()
				end := now.Add(1900 * time.Millisecond)
				plan := make(cooldown).withContinuity([]Route{{old, 2}, {b, 2}, {a, 2}}, dir, &previous, hints, end, now, true)
				if len(plan) != 5 || !plan[2].Equal(Route{b, 2}) || !plan[3].Equal(Route{old, 2}) || !plan[4].Equal(Route{a, 2}) {
					t.Fatal("lost the independent fallback or a direct route")
				}
				var live, h3, tls atomic.Int32
				open := func(ctx context.Context, p Path, network int64) (Link, error) {
					if live.Add(1) > 2 || network != 2 {
						t.Error("exceeded handshake or network budget")
					}
					defer live.Add(-1)
					var delay time.Duration
					if p.via != nil {
						if p.via.Protocol == Masque {
							h3.Add(1)
							if mode == "h3" {
								delay = 950 * time.Millisecond
							}
						} else {
							tls.Add(1)
							if mode == "tls" {
								delay = 1150 * time.Millisecond
							}
						}
					} else if p.Equal(b) {
						delay = 50 * time.Millisecond
					}
					if delay == 0 {
						<-ctx.Done()
						return nil, ctx.Err()
					}
					select {
					case <-time.After(delay):
						return &scriptedLink{in: make(chan []byte, 4), closed: make(chan struct{})}, nil
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				c := &Client{ctx: t.Context(), t: defaults, open: open}
				join := c.migrationEntry(c.ctx, plan, 2, end, defaults.stagger)
				if join == nil {
					t.Fatal("expected a bounded backup")
				}
				time.Sleep(2 * defaults.stagger)
				winner, err := race(c.ctx, plan, c.open, c.t, &c.overhead, join(), end)
				if err != nil {
					t.Fatal(err)
				}
				defer winner.close()
				got := winner.route.Path
				if mode == "neither" {
					if !got.Equal(b) || time.Now().After(end) {
						t.Fatal("independent recovery missed the original budget")
					}
				} else if got.via == nil || got.gatewayID() != old.gatewayID() ||
					(got.via.Protocol == Masque) != (mode == "h3") || !time.Now().Before(end) {
					t.Fatalf("lost TCP owner after %v despite a working %s entry", time.Since(now), mode)
				}
				synctest.Wait()
				if h3.Load() != 1 || tls.Load() != 1 || live.Load() != 0 {
					t.Fatalf("want one attempt per entry and none left, got H3=%d TLS=%d live=%d", h3.Load(), tls.Load(), live.Load())
				}
			})
		})
	}
}

func TestLateRadioEntrySharesTheOriginalDeadline(t *testing.T) {
	for _, mode := range []string{"fast", "recovered", "cancel", "blocked", "takeover"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				owner := Path{ID: "a", Protocol: WebSocket, Pin: bytes.Repeat([]byte{1}, 32)}
				entry := Path{ID: "b", Protocol: WebSocket, Pin: bytes.Repeat([]byte{2}, 32)}
				via := owner
				via.via = &entry
				choices := []Route{{owner, 7}, {via, 7}, {entry, 7}}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				start := time.Now()
				deadline := start.Add(1650 * time.Millisecond)
				var calls, running atomic.Int32
				link := &scriptedLink{in: make(chan []byte, 4), closed: make(chan struct{})}
				open := func(ctx context.Context, path Path, network int64) (Link, error) {
					if running.Add(1) > 2 || network != 7 {
						t.Error("exceeded radio or handshake budget")
					}
					defer running.Add(-1)
					if path.via == nil {
						<-ctx.Done()
						return nil, ctx.Err()
					}
					calls.Add(1)
					end, ok := ctx.Deadline()
					if !ok || !end.Equal(deadline) || time.Since(start) != defaults.stagger {
						t.Error("entry began late or acquired a fresh deadline")
					}
					if mode == "blocked" {
						<-ctx.Done()
						return nil, ctx.Err()
					}
					select {
					case <-time.After(1100 * time.Millisecond):
						return link, nil
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				c := &Client{ctx: ctx, open: open, t: defaults}
				if c.migrationEntry(ctx, choices, 7, time.Time{}, defaults.stagger) != nil ||
					c.migrationEntry(ctx, choices[:1], 7, deadline, defaults.stagger) != nil ||
					c.migrationEntry(ctx, choices, 8, deadline, defaults.stagger) != nil ||
					c.migrationEntry(ctx, choices, 7, start.Add(defaults.stagger), defaults.stagger) != nil {
					t.Fatal("scheduled work for a live handoff, missing entry, wrong radio or stale request")
				}
				join := c.migrationEntry(ctx, choices, 7, deadline, defaults.stagger)
				if join == nil {
					t.Fatal("no entry preparation for a delayed replacement radio")
				}
				if mode == "fast" {
					time.Sleep(150 * time.Millisecond)
					if join() != nil {
						t.Fatal("fast migration prepared an unnecessary connection")
					}
					time.Sleep(time.Second)
					if calls.Load() != 0 || c.entryStarts.Load() != 0 {
						t.Fatal("late entry wake after migration")
					}
					return
				}
				time.Sleep(2 * defaults.stagger)
				spare := join()
				if spare == nil || calls.Load() != 1 || c.entryStarts.Load() != 1 {
					t.Fatal("expected one overlapping attempt")
				}
				switch mode {
				case "recovered":
					spare.stop()
				case "cancel":
					cancel()
				case "blocked":
					result := <-spare.result
					spare.stop()
					if result.err == nil || !time.Now().Equal(deadline) {
						t.Fatal("entry outlived the outstanding write")
					}
				case "takeover":
					winner, err := race(ctx, choices, c.open, c.t, &c.overhead, spare, deadline)
					if err != nil || !winner.route.Path.Equal(via) || time.Since(start) != 1400*time.Millisecond {
						t.Fatalf("entry missed the old TCP budget: %v", err)
					}
					if winner.earlyEntry {
						t.Error("a migration backup must not shorten the health-check cooldown")
					}
					winner.close()
				}
				synctest.Wait()
				if calls.Load() != 1 || running.Load() != 0 {
					t.Fatal("leaked or repeated an entry")
				}
			})
		})
	}
}

func TestDualEntryBindsBothOffersToOneApprovedSocket(t *testing.T) {
	now := time.Now()
	owner := Path{ID: "owner", Protocol: WebSocket, Host: "c.example.org", Port: 443, Pin: bytes.Repeat([]byte{1}, 32)}
	entry := Path{ID: "entry", Protocol: WebSocket, Host: "d.example.org", Port: 8443, Pin: bytes.Repeat([]byte{2}, 32)}
	direct, udp := owner, entry
	direct.Protocol, direct.ID = Masque, "quic"
	udp.Protocol, udp.ID = Masque, "alternate"
	d := Directory{Paths: []Path{direct, owner, udp, entry}}
	h := make(http.Header)
	h.Set(ContinuityHeader, "owner/entry")
	h.Set(ContinuityH3Header, "owner/alternate")
	c := make(cooldown)
	plan := func() []Route {
		return c.planHandover([]Route{{direct, 3}, {owner, 3}}, d, owner, readOffers(h), now)
	}
	routes := plan()
	if len(routes) != 4 || !routes[0].Path.Equal(owner) || !routes[1].Path.via.Equal(udp) ||
		!routes[2].Path.via.Equal(entry) || !routes[3].Path.Equal(direct) {
		t.Fatal("lost direct coverage or repeated one transport across the two race slots")
	}
	recovery := func(n int64, probing bool) []Route {
		return c.withContinuity([]Route{{direct, n}, {entry, n}}, d, &Route{direct, 2},
			readOffers(h), now.Add(2*time.Second), now, probing)
	}
	for _, unchanged := range [][]Route{recovery(2, true), recovery(3, false)} {
		if len(unchanged) != 3 || unchanged[0].Path.via != nil || !unchanged[1].Path.via.Equal(entry) ||
			!unchanged[2].Path.Equal(entry) {
			t.Fatal("displaced a direct attempt without a failed cross-network migration")
		}
	}
	for _, current := range []Path{direct, owner} {
		r, ok := c.recoveryEntry(d, current, 3, readOffers(h), now)
		if !ok || r.Path.via.Protocol == current.Protocol {
			t.Fatal("did not vary transport on emergency entry")
		}
	}
	c.failed(routes[1], now)
	if got := recovery(3, true); len(got) != 3 || !got[1].Path.via.Equal(entry) {
		t.Fatal("migration revived an entry on cooldown")
	}
	if got := plan(); len(got) != 3 || !got[1].Path.via.Equal(entry) {
		t.Fatal("repeated a cooling entry over QUIC")
	}
	clear(c)
	for _, change := range []string{"pin", "host", "port", "missing", "ambiguous"} {
		d.Paths[2] = udp
		h.Set(ContinuityH3Header, "owner/alternate")
		switch change {
		case "pin":
			d.Paths[2].Pin = bytes.Repeat([]byte{4}, 32)
		case "host":
			d.Paths[2].Host = "e.example.org"
		case "port":
			d.Paths[2].Port = 444
		case "missing":
			h.Del(ContinuityH3Header)
		case "ambiguous":
			h.Add(ContinuityH3Header, "owner/alternate")
		}
		if got := plan(); len(got) != 3 || !got[1].Path.via.Equal(entry) {
			t.Fatalf("allowed an unapproved H3 offer after %s", change)
		}
	}
	h.Del(ContinuityHeader)
	if len(plan()) != 2 {
		t.Fatal("accepted a secondary offer without the original pair")
	}
}

func TestRadioContinuityExpiresWithOriginalDemand(t *testing.T) {
	now := time.Now()
	old := now.Add(-time.Second)
	none := time.Time{}
	data := tcpFlight{length: 80}
	if until := data.continuityDeadline(old, now, none); !until.Equal(old.Add(queuedLifetime)) {
		t.Fatal("a later response extended the outstanding request deadline")
	}
	if until := (tcpFlight{}).continuityDeadline(none, old, none); !until.Equal(old.Add(queuedLifetime)) {
		t.Fatal("a gap between successful writes lost its original deadline")
	}
	if !data.continuityDeadline(old, now, now).IsZero() ||
		!(tcpFlight{flags: 2}).continuityDeadline(now, old, none).IsZero() ||
		!(tcpFlight{}).continuityDeadline(now, old, none).IsZero() ||
		!(tcpFlight{}).continuityDeadline(none, none, none).IsZero() {
		t.Fatal("delayed pending DNS, a new connection, UDP or idle traffic")
	}
	b := testReply(500)
	if !establishedPayload(b) || establishedPayload(b[:40]) {
		t.Fatal("failed to distinguish application data from an empty acknowledgement")
	}
	for _, flags := range []byte{0, 0x11, 0x12, 0x14} {
		b[33] = flags
		if establishedPayload(b) {
			t.Fatal("control segment created a new continuity preference")
		}
	}
	b[33], b[32] = 0x18, 4<<4
	if establishedPayload(b) {
		t.Fatal("invalid header length")
	}
}

func TestReturnAttemptsRotateOnlyTheCurrentExit(t *testing.T) {
	owner := Path{ID: "tls", Protocol: WebSocket, Pin: bytes.Repeat([]byte{1}, 32)}
	other := Path{ID: "entry", Protocol: WebSocket, Pin: bytes.Repeat([]byte{2}, 32)}
	quic := owner
	quic.Protocol, quic.ID = Masque, "quic"
	via := owner
	via.via = &other
	active := Route{via, 11}
	d := Directory{Paths: []Path{other, quic, owner}}
	last := ""
	for _, id := range []string{"quic", "tls", "quic"} {
		route, ok := nextDirect(d, active, last)
		if !ok || route.Network != 11 || route.Path.ID != id || route.Path.via != nil {
			t.Fatal("repeated a failed datagram path or changed exit")
		}
		last = id
	}
	d.Paths = []Path{other, owner}
	if route, ok := nextDirect(d, active, last); !ok || !route.Path.Equal(owner) {
		t.Fatal("ignored the only remaining direct TLS path")
	}
	d.Paths = []Path{other}
	if _, ok := nextDirect(d, active, last); ok {
		t.Fatal("returned to a removed exit")
	}
}

func TestEntryFailureOnlyReturnsToAProvenDirectPath(t *testing.T) {
	now := time.Now()
	owner := Path{ID: "tls", Protocol: WebSocket, Pin: bytes.Repeat([]byte{1}, 32)}
	other := Path{ID: "entry", Protocol: WebSocket, Pin: bytes.Repeat([]byte{2}, 32)}
	quic := owner
	quic.Protocol, quic.ID = Masque, "quic"
	via := owner
	via.via = &other
	previous := Route{via, 11}
	d := Directory{Paths: []Path{other, quic, owner}}
	for _, mode := range []string{"known", "revoked", "rekeyed", "unavailable", "unknown", "independent", "cooling", "indirect"} {
		t.Run(mode, func(t *testing.T) {
			dir := d
			preferred := map[int64]Path{10: owner, 11: via}
			networks := [2]int64{11, 10}
			history := make(cooldown)
			switch mode {
			case "revoked":
				dir.Paths = d.Paths[:2]
			case "rekeyed":
				rotated := owner
				rotated.Pin = bytes.Repeat([]byte{3}, 32)
				preferred[10] = rotated
			case "unavailable":
				networks[1] = 0
			case "unknown":
				delete(preferred, 10)
			case "independent":
				preferred[10] = other
			case "cooling":
				history.failed(Route{owner, 10}, now)
			case "indirect":
				preferred[10] = via
			}
			choices := rankedRoutes(dir, networks, &previous, preferred, nil)
			first := choices[0]
			history.recoverEntry(choices, &previous, preferred, now)
			if mode == "known" {
				if !choices[0].Equal(Route{owner, 10}) || !choices[1].Equal(first) || len(choices) != 6 {
					t.Fatal("did not preserve the old exit on the working radio")
				}
			} else if !choices[0].Equal(first) {
				t.Fatal("an ineligible historical route displaced the primary")
			}
		})
	}
}

func TestContinuityRetainsIndependentReserveAndDeadline(t *testing.T) {
	now := time.Now()
	const offer = "owner/entry"
	a := Path{ID: "owner", Protocol: WebSocket, Host: "a.example.org", Pin: bytes.Repeat([]byte{1}, 32), Port: 443}
	b := Path{ID: "entry", Protocol: WebSocket, Host: "b.example.org", Pin: bytes.Repeat([]byte{2}, 32), Port: 443}
	d := Directory{Paths: []Path{a, b}}
	old := Route{a, 7}
	reserve := Route{b, 7}
	c := make(cooldown)
	plan := func(until time.Time) []Route {
		return c.withContinuity([]Route{old, reserve}, d, &old, entryOffers{tls: offer}, until, now, false)
	}
	for _, until := range []time.Time{{}, now, now.Add(500 * time.Millisecond)} {
		if got := plan(until); len(got) != 2 || !got[1].Equal(reserve) {
			t.Fatal("extra hop delayed a new connection or an exhausted deadline")
		}
	}
	got := plan(now.Add(2 * time.Second))
	if len(got) != 3 || !got[0].Equal(old) || got[1].Path.via == nil || !got[2].Equal(reserve) {
		t.Fatal("the direct route or independent reserve was lost")
	}
	c.failed(got[1], now)
	if len(plan(now.Add(2*time.Second))) != 2 || !c[pathKey{7, a.ID}].IsZero() {
		t.Fatal("a failed entry penalized the exit or retried immediately")
	}
}
