package pilot

import (
	"bytes"
	"context"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func TestResponseTimeBoundsAndMemory(t *testing.T) {
	r := responseTime(35 * time.Millisecond)
	if r.quiet()+2*r.pulse() != 1950*time.Millisecond {
		t.Fatal("fast paths need two real timeouts")
	}
	r.sample(565 * time.Millisecond)
	if r.quiet() < 2*time.Second || r.pulse() < 1500*time.Millisecond {
		t.Fatal("a recently slow path got a fast deadline")
	}
	r.sample(15 * time.Millisecond)
	if r.pulse() < 1500*time.Millisecond {
		t.Fatal("one fast reply erased the slow baseline")
	}
	for range 50 {
		r.sample(30 * time.Millisecond)
	}
	if r.quiet()+2*r.pulse() != 1950*time.Millisecond {
		t.Fatal("latency estimator did not decay")
	}
	r.sample(4 * time.Second)
	if r.quiet()+2*r.pulse() > 7500*time.Millisecond {
		t.Fatal("unbounded loss detection")
	}
}

func TestConstrainedNetworkOnlyExtendsItsOwnSetup(t *testing.T) {
	d := Dialer{Constrained: func(n int64) bool { return n == 7 }}
	base := d.timings()
	limited, normal := base.on(7), base.on(4)
	if limited.attempt != 12*time.Second || limited.stagger != 1200*time.Millisecond ||
		limited.commit <= normal.commit || normal.attempt != 5*time.Second || normal.stagger != 300*time.Millisecond {
		t.Fatal("a low bandwidth hint affected the wrong route")
	}
	if limited.idle != normal.idle || limited.retry != normal.retry {
		t.Fatal("a slow estimate changed idle or retry policy")
	}
}

func TestDemandOnlyChecks(t *testing.T) {
	var q quality
	base := time.Now()
	samples := 0
	for i := range 40 {
		if q.observe(base.Add(time.Duration(i)*time.Second), 700, 100) {
			samples++
		}
	}
	if samples != 1 {
		t.Fatalf("expected one budgeted check, got %d", samples)
	}
	q = quality{}
	for i := range 100 {
		if q.observe(base.Add(time.Duration(i)*time.Second), 700, 3000) {
			t.Fatal("healthy flow requested a check")
		}
	}
	q = quality{}
	for i := range 100 {
		if q.observe(base.Add(time.Duration(i)*time.Minute), 900, 0) {
			t.Fatal("isolated bursts counted as continued demand")
		}
	}
}

func TestDNSTrackingIsIndependent(t *testing.T) {
	var d dnsWatch
	start := time.Now()
	d.request(UDP(ClientIP, DNS[0], 55000, 53, DNSQuestion(5)), start)
	if d.due.IsZero() {
		t.Fatal("missing deadline")
	}
	p := d.challenge(start.Add(3 * time.Second))
	if len(p) == 0 || !d.probing {
		t.Fatal("missing alternate")
	}
	d.answer(Control(challenge(Pulse), true))
	if d.due.IsZero() {
		t.Fatal("heartbeat masked DNS loss")
	}
	q := DNSQuestion(5)
	q[2] |= 128
	q[3] = 3 // NXDOMAIN indicates a working resolver.
	negative := UDP(DNS[0], ClientIP, 53, 55000, q)
	if !bytes.Equal(d.answer(negative), negative) || !d.due.IsZero() {
		t.Fatal("valid negative answer not passed through")
	}
}

func TestDNSAlternatePreservesOriginalSocket(t *testing.T) {
	for i, server := range DNS {
		var watch dnsWatch
		now := time.Now()
		query := DNSQuestion(519)
		watch.request(UDP(ClientIP, server, 53111, 53, query), now)
		if watch.due.Sub(now) != 1500*time.Millisecond {
			t.Fatal("wrong DNS request deadline")
		}
		alt := DNS[1-i]
		retry := watch.challenge(watch.due)
		if !bytes.Equal(retry, UDP(ClientIP, alt, 53111, 53, query)) {
			t.Fatal("query not replayed through the alternate virtual resolver")
		}
		reply := bytes.Clone(query)
		reply[2] |= 128
		other := bytes.Clone(reply)
		other[13] ^= 1
		watch.answer(UDP(alt, ClientIP, 53, 53111, other))
		watch.answer(UDP(alt, ClientIP, 53, 53112, reply))
		reply[0] ^= 1
		watch.answer(UDP(alt, ClientIP, 53, 53111, reply))
		reply[0] ^= 1
		if watch.due.IsZero() {
			t.Fatal("wrong question, port or transaction ID hid a failure")
		}
		got := watch.answer(UDP(alt, ClientIP, 53, 53111, reply))
		if !bytes.Equal(got, UDP(server, ClientIP, 53, 53111, reply)) || !watch.due.IsZero() || watch.query != nil {
			t.Fatal("alternate answer did not restore original resolver or release query")
		}
		update := bytes.Clone(query)
		update[2] = 5 << 3
		watch.request(UDP(ClientIP, server, 53111, 53, update), now)
		if watch.query != nil {
			t.Fatal("non-query operation scheduled for replay")
		}
	}
}

func TestDNSBurstHasFiniteMemoryAndLifetime(t *testing.T) {
	now := time.Now()
	var d dnsWindow
	for i := range len(d.slots) * 5 {
		d.request(UDP(ClientIP, DNS[0], 53001, 53, DNSQuestion(uint16(i))), now)
	}
	d.suspend(now.Add(time.Second))
	d.resume(now.Add(2 * time.Second))
	for i := range d.slots {
		p, failed := d.step(now.Add(2 * time.Second))
		if !failed.IsZero() || !bytes.Equal(p, UDP(ClientIP, DNS[1], 53001, 53, DNSQuestion(uint16(i)))) {
			t.Fatal("a recent DNS transaction failed to follow the route")
		}
	}
	d.suspend(now.Add(3 * time.Second))
	d.resume(now.Add(3500 * time.Millisecond))
	if !d.due.IsZero() {
		t.Fatal("a second route change scheduled another replay")
	}
	for _, resume := range []bool{false, true} {
		d.request(UDP(ClientIP, DNS[0], 52001, 53, DNSQuestion(6)), now)
		d.suspend(now.Add(time.Second))
		if resume {
			d.resume(now.Add(queuedLifetime))
		} else if p, failed := d.step(now.Add(queuedLifetime)); p != nil || !failed.IsZero() {
			t.Fatal("timed out offline query caused traffic or a handover")
		}
		if !d.due.IsZero() || d.slots[0].query != nil {
			t.Fatal("expired DNS request was retained")
		}
	}
}

func TestOneDNSFailureDoesNotDisplaceAWorkingResolver(t *testing.T) {
	var d dnsWindow
	now := time.Now().Add(-time.Second)
	for id := uint16(1); id <= 2; id++ {
		d.request(UDP(ClientIP, DNS[0], 53001, 53, DNSQuestion(id)), now)
	}
	good := DNSQuestion(2)
	good[2] |= 128
	d.answer(UDP(DNS[0], ClientIP, 53, 53001, good))
	if b, failed := d.step(d.due); b == nil || !failed.IsZero() {
		t.Fatal("missing query did not get its own retry")
	}
	if b, failed := d.step(d.due); b != nil || !failed.IsZero() || !d.due.IsZero() {
		t.Fatal("one failed name incorrectly marked all DNS unavailable")
	}
}

func TestAdaptiveComparisonRequiresRepeatableImprovement(t *testing.T) {
	now := time.Now()
	c := comparison{armed: true, sent: now}
	if again, n := c.sample(now.Add(500 * time.Millisecond)); !again || n != 0 {
		t.Fatal("one slow packet triggered a comparison")
	}
	c.sent = now
	if again, n := c.sample(now.Add(90 * time.Millisecond)); again || n != 0 || c.armed {
		t.Fatal("isolated jitter was not discounted")
	}
	c = comparison{armed: true, sent: now}
	c.sample(now.Add(530 * time.Millisecond))
	c.sent = now
	_, baseline := c.sample(now.Add(470 * time.Millisecond))
	if baseline != 470*time.Millisecond || !faster(baseline, 100*time.Millisecond, 190*time.Millisecond) {
		t.Fatal("missed a clear win")
	}
	if faster(baseline, 20*time.Millisecond, 300*time.Millisecond) || faster(120*time.Millisecond, 10*time.Millisecond, 10*time.Millisecond) {
		t.Fatal("marginal or inconsistent alternative won")
	}
	if !faster(baseline, time.Millisecond, 0) || faster(baseline, -1, 0) {
		t.Fatal("invalid clock-resolution handling")
	}
	dir := testDirectory(t)
	a := dir.Paths[0]
	remote := a
	remote.ID = "other"
	remote.Certificate = []byte("foreign gateway")
	remote.Protocol = WebSocket
	dir.Paths = append(dir.Paths, remote)
	if routes := (cooldown{}).comparisonRoutes(dir, Route{a, 2}, "", now, false); len(routes) != 0 {
		t.Fatal("slow traffic alone changed the exit gateway")
	}
	b := a
	b.ID = "second"
	b.Protocol = WebSocket
	dir.Paths = append(dir.Paths, b)
	routes := (cooldown{}).comparisonRoutes(dir, Route{a, 2}, "", now, false)
	if len(routes) != 1 || routes[0].Network != 2 || !routes[0].Path.Equal(b) {
		t.Fatal("missed same-gateway alternate")
	}
}

func TestComparisonRotatesSignedPortsOnTheActiveNetwork(t *testing.T) {
	now := time.Now()
	path := func(id, protocol string, port uint16) Path {
		return Path{ID: id, Host: "edge.example.org", Protocol: protocol, Port: port, Pin: bytes.Repeat([]byte{1}, 32)}
	}
	active := Route{path("active", Masque, 443), 7}
	d := Directory{Paths: []Path{
		active.Path, path("second-h3", Masque, 8443), path("first-tls", WebSocket, 443),
		path("second-tls", WebSocket, 8443), path("alias", WebSocket, 8443), path("alias-active", Masque, 443),
	}}
	cooling := cooldown{}
	check := func(after string, constrained bool, want ...string) {
		t.Helper()
		var got []string
		for _, route := range cooling.comparisonRoutes(d, active, after, now, constrained) {
			if route.Network != active.Network || route.Path.gatewayID() != active.Path.gatewayID() {
				t.Fatal("comparison left the active exit or radio")
			}
			got = append(got, route.Path.ID)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("after %q constrained %t, got %v, want %v", after, constrained, got, want)
		}
	}
	check("", false, "first-tls", "second-tls")
	check("second-tls", false, "second-h3", "first-tls")
	check("first-tls", false, "second-tls", "second-h3")
	check("removed", true, "first-tls")
	check("first-tls", true, "second-tls")
	cooling[pathKey{8, "second-h3"}] = now.Add(time.Minute)
	cooling[pathKey{7, "first-tls"}] = now.Add(time.Minute)
	check("", false, "second-tls", "second-h3")
	now = now.Add(time.Minute)
	check("", false, "first-tls", "second-tls")
}

func TestComparisonEntryRemainsOnTheApprovedExit(t *testing.T) {
	now := time.Now()
	owner := Path{ID: "owner", Protocol: WebSocket, Host: "c.example.org", Pin: bytes.Repeat([]byte{1}, 32), Port: 443}
	entry := Path{ID: "entry", Protocol: WebSocket, Host: "d.example.org", Pin: bytes.Repeat([]byte{2}, 32), Port: 8443}
	first, second, udp := owner, owner, entry
	first.ID, first.Protocol = "direct", Masque
	second.ID, second.Port = "second", 8443
	udp.ID, udp.Protocol = "entry-udp", Masque
	d := Directory{Paths: []Path{first, owner, second, entry, udp}}
	hints := entryOffers{tls: "owner/entry", h3: "owner/entry-udp"}
	cooling := cooldown{}
	active := Route{first, 7}
	var cursor comparisonCursor
	plan := func(offer entryOffers, constrained bool, want ...string) []Route {
		t.Helper()
		routes := cursor.plan(d, active, offer, cooling, now, constrained)
		var got []string
		for _, route := range routes {
			if route.Network != active.Network || route.Path.gatewayID() != owner.gatewayID() {
				t.Fatal("quality check left its owner or network")
			}
			id := route.Path.ID
			if route.Path.via != nil {
				id += "/" + route.Path.via.ID
			}
			got = append(got, id)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
		return routes
	}
	plan(entryOffers{}, false, "owner", "second")
	plan(entryOffers{tls: "removed/entry", h3: hints.h3}, false, "owner", "second")
	via := plan(hints, false, "owner", "second", hints.tls)[2]
	plan(hints, false, "owner", "second", hints.h3)
	cooling.failed(via, now)
	plan(hints, false, "owner", "second", hints.h3)
	plan(hints, true, "owner")
	active, cursor = via, comparisonCursor{}
	// A direct dial of the owner's TLS socket is distinct from reaching
	// that socket through the entry. No multi-hop comparison is allowed.
	plan(hints, false, "direct", "owner")
}

func TestComparisonEntryRequiresFastDirectReturn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		owner, entry := Path{ID: "owner"}, Path{ID: "entry"}
		via := owner
		via.via = &entry
		now := time.Now()
		direct := Route{owner, 7}
		relay := Route{via, 7}
		ordinary := candidate{route: relay}
		if ordinary.directReview(now).Sub(now) != 20*time.Second {
			t.Fatal("changed the emergency return delay")
		}
		c := &Client{t: defaults, results: make(chan outcome, 1)}
		slow := false
		c.open = func(ctx context.Context, p Path, n int64) (Link, error) {
			link := &scriptedLink{in: make(chan []byte, 4), closed: make(chan struct{})}
			if slow {
				return &slowControlLink{scriptedLink: link}, nil
			}
			return link, nil
		}
		for _, baseline := range []time.Duration{430 * time.Millisecond, 1500 * time.Millisecond} {
			c.compare(t.Context(), []Route{relay}, baseline, defaults.attempt, 1)
			chosen := (<-c.results).candidate
			if chosen == nil {
				t.Fatal("healthy approved entry rejected")
			}
			chosen.close()
			if chosen.directReview(now).Sub(now) != comparisonInterval ||
				chosen.returnBaseline != min(baseline, 500*time.Millisecond) {
				t.Fatal("measured entry did not retain bounded return requirements")
			}
			slow = true
			c.tryDirect(t.Context(), direct, 2, chosen.returnBaseline)
			if (<-c.results).candidate != nil {
				t.Fatal("accepted a still-slow direct route")
			}
			slow = false
			c.tryDirect(t.Context(), direct, 3, chosen.returnBaseline)
			recovered := (<-c.results).candidate
			if recovered == nil || !recovered.route.Equal(direct) || !recovered.directReview(now).IsZero() {
				t.Fatal("missed a healthy direct return or kept its review timer")
			}
			recovered.close()
		}
	})
}

func TestComparisonSharesOneDeadline(t *testing.T) {
	for _, mode := range []string{"fast", "slow", "stall", "both-stall", "third", "all-stall", "single", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				routes := []Route{{Path{ID: "one"}, 7}, {Path{ID: "two"}, 7}}
				budget := 5 * time.Second
				if mode == "single" {
					routes, budget = routes[:1], 12*time.Second
				}
				if mode == "third" || mode == "all-stall" {
					routes = append(routes, Route{Path{ID: "three"}, 7})
				}
				start := time.Now()
				calls := 0
				var rejected *scriptedLink
				c := &Client{results: make(chan outcome, 1)}
				c.open = func(attempt context.Context, path Path, network int64) (Link, error) {
					calls++
					if network != 7 || calls > len(routes) || path.ID != routes[calls-1].Path.ID {
						t.Fatal("unexpected comparison attempt")
					}
					if mode == "cancel" {
						cancel()
					}
					if mode == "both-stall" || mode == "all-stall" || mode == "single" || mode == "cancel" ||
						(calls == 1 && mode == "stall") || (calls < 3 && mode == "third") {
						<-attempt.Done()
						return nil, attempt.Err()
					}
					link := &scriptedLink{in: make(chan []byte, 4), closed: make(chan struct{})}
					if calls == 1 && mode == "slow" {
						rejected = link
						return &slowControlLink{scriptedLink: link}, nil
					}
					if rejected != nil {
						select {
						case <-rejected.closed:
						default:
							t.Fatal("next probe overlapped a rejected connection")
						}
					}
					return link, nil
				}
				c.compare(ctx, routes, 430*time.Millisecond, budget, 19)
				if mode == "cancel" {
					if calls != 1 {
						t.Fatal("canceled comparison opened another connection")
					}
					return
				}
				result := <-c.results
				if !result.comparison || result.generation != 19 {
					t.Fatal("lost comparison generation")
				}
				if mode == "both-stall" || mode == "all-stall" || mode == "single" {
					if result.candidate != nil || calls != len(routes) || time.Since(start) != budget {
						t.Fatal("comparison exceeded its shared deadline or selected a stalled route")
					}
					return
				}
				if result.candidate == nil {
					t.Fatal("no winning comparison")
				}
				defer result.candidate.close()
				want := 2
				if mode == "fast" {
					want = 1
				}
				if mode == "third" {
					want = 3
					if elapsed := time.Since(start); elapsed < 3*time.Second || elapsed > 3400*time.Millisecond {
						t.Fatalf("no fair share for the last route after %v", elapsed)
					}
				}
				if calls != want || !result.candidate.route.Equal(routes[want-1]) ||
					(mode == "stall" && time.Since(start) != budget/2) {
					t.Fatalf("wrong comparison result after %s, calls %d", time.Since(start), calls)
				}
			})
		})
	}
}
