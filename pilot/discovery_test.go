package pilot

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func TestAddressRecoveryIsPinnedAndBudgeted(t *testing.T) {
	now := time.Now()
	ctx := context.Background()
	const name = "a.example.org"
	base := Path{ID: "first", Address: netip.MustParseAddrPort("1.1.1.1:8443"), Certificate: []byte("pinned"), Protocol: Masque}
	d := Dialer{}.WithDiscovery()
	d.book.now = func() time.Time { return now }
	var calls int
	next := netip.MustParseAddr("9.9.9.9")
	d.book.lookup = func(_ context.Context, k lookupKey) (netip.Addr, time.Duration) {
		calls++
		if k.network != 7 || k.name != name || k.v6 {
			t.Fatalf("incorrect resolution scope: %+v", k)
		}
		return next, 120 * time.Second
	}
	first, report := d.book.address(ctx, base, name, 7)
	if !first.Equal(base) || calls != 0 {
		t.Fatal("normal startup depended on DNS")
	}
	report(false)
	switched, report := d.book.address(ctx, base, name, 7)
	want := base
	want.Address = netip.MustParseAddrPort("9.9.9.9:8443")
	if !switched.Equal(want) || calls != 1 {
		t.Fatal("pin, protocol or port changed")
	}
	report(true)
	for range 10 {
		reuse, done := d.book.address(ctx, base, name, 7)
		if !reuse.Equal(want) || calls != 1 {
			t.Fatal("ignored TTL")
		}
		done(true)
	}
	if other, _ := d.book.address(ctx, base, name, 8); !other.Equal(base) {
		t.Fatal("network-specific failure leaked")
	}
	now = now.Add(121 * time.Second)
	next = netip.MustParseAddr("169.254.169.254")
	restored, done := d.book.address(ctx, base, name, 7)
	if !restored.Equal(base) || calls != 2 {
		t.Fatal("private discovery address was accepted")
	}
	done(true)
	now = now.Add(time.Hour)
	if ok, _ := d.book.address(ctx, base, name, 7); !ok.Equal(base) || calls != 2 {
		t.Fatal("unnecessary check on working literal")
	}
}

func TestDNSFailureDoesNotOccupyBothSlots(t *testing.T) {
	d := Dialer{}.WithDiscovery()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := Path{Address: netip.MustParseAddrPort("1.0.0.1:443")}
	reached := make(chan struct{})
	d.book.lookup = func(c context.Context, _ lookupKey) (netip.Addr, time.Duration) {
		close(reached)
		<-c.Done()
		return netip.Addr{}, 0
	}
	_, failed := d.book.address(ctx, p, "b.example.org", 1)
	failed(false)
	done := make(chan struct{})
	go func() { defer close(done); d.book.address(ctx, p, "b.example.org", 1) }()
	select {
	case <-reached:
	case <-time.After(time.Second):
		t.Fatal("no recovery lookup")
	}
	before := time.Now()
	second, _ := d.book.address(ctx, p, "b.example.org", 1)
	if !second.Equal(p) || time.Since(before) > 300*time.Millisecond {
		t.Fatal("DNS stalled the literal fallback")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cancelled lookup leaked")
	}
}

func TestSignedNamesAndPublicAddresses(t *testing.T) {
	for _, bad := range []string{"127.0.0.1", "*.example.org", "x.example.org:443", "example", "-bad.example", "a..b", "x.example/abc", "a.example."} {
		if ValidName(bad) {
			t.Errorf("accepted name %s", bad)
		}
	}
	for _, ip := range []string{"10.0.0.1", "::1", "fc00::1", "::ffff:8.8.8.8", "169.254.169.254", "100.64.1.1", "2001:db8::1", "192.0.2.1", "255.255.255.255", "224.0.0.1", "2606:4700:4700::1111%radio"} {
		if PublicIP(netip.MustParseAddr(ip)) {
			t.Errorf("accepted special address %s", ip)
		}
	}
	for _, ip := range []string{"9.9.9.9", "2606:4700:4700::1111"} {
		if !PublicIP(netip.MustParseAddr(ip)) {
			t.Errorf("rejected global address %s", ip)
		}
	}
}

func TestRankedRoutesSeparateColdFailuresAndPreserveActiveExit(t *testing.T) {
	makePath := func(id, protocol, addr, cert string) Path {
		return Path{ID: id, Protocol: protocol, Address: netip.MustParseAddrPort(addr), Certificate: []byte(cert)}
	}
	a := makePath("a", Masque, "192.0.2.1:443", "a")
	b := makePath("b", WebSocket, "192.0.2.1:443", "a")
	c := makePath("c", WebSocket, "192.0.2.2:443", "c")
	dir := Directory{Paths: []Path{a, b, c}}
	nets := [2]int64{2, 1}
	cold := rankedRoutes(dir, nets, nil, nil, nil)
	if len(cold) != 6 || cold[0].Path.ID != "a" || cold[1].Path.ID != "c" {
		t.Fatalf("cold race repeated address: %+v", cold)
	}
	warm := rankedRoutes(dir, nets, nil, map[int64]Path{2: c}, nil)
	if warm[0].Path.ID != "c" {
		t.Fatal("forgot verified network preference")
	}
	live := rankedRoutes(dir, nets, nil, map[int64]Path{2: c}, &candidate{route: Route{a, 1}})
	if live[0].Path.ID != "a" || live[1].Path.ID != "b" {
		t.Fatal("handover abandoned a live exit")
	}
	failed := rankedRoutes(dir, nets, &Route{a, 2}, map[int64]Path{2: a}, nil)
	if failed[0].Path.ID != "b" || !failed[len(failed)-1].Equal(Route{a, 2}) {
		t.Fatal("failed path was not cooled")
	}
}

func TestRecoveryDiversifiesOnlyAfterFailure(t *testing.T) {
	now := time.Now()
	path := func(id, host, proto string, network int64) Route {
		return Route{Path: Path{ID: id, Host: host, Certificate: []byte(host), Protocol: proto}, Network: network}
	}
	old := path("c1", "c.example.org", Masque, 7)
	first := path("c2", old.Path.Host, WebSocket, 7)
	second := path("c3", old.Path.Host, Masque, 7)
	independent := path("d1", "d.example.org", Masque, 7)
	alternate := path("d2", "d.example.org", WebSocket, 7)
	spare := path("d1", "d.example.org", Masque, 8)
	choices := []Route{first, second, spare, alternate, independent, old}
	c := make(cooldown)
	if c.spreadRecovery(choices, nil, now) || !choices[1].Equal(second) {
		t.Fatal("changed the race without a failed route")
	}
	if !c.spreadRecovery(choices, &old, now) || !choices[0].Equal(first) || !choices[1].Equal(independent) {
		t.Fatal("second attempt did not vary gateway and protocol on the same network")
	}
	c.failed(independent, now)
	if !c.spreadRecovery(choices, &old, now) || !choices[1].Equal(alternate) {
		t.Fatal("selected a cooling path or woke another radio")
	}
	c.failed(alternate, now)
	if c.spreadRecovery(choices, &old, now) || c.spreadRecovery([]Route{independent, first}, &old, now) {
		t.Fatal("promoted a cooling path or changed an already independent first choice")
	}
}

func TestShortLivedSessionsDoNotBounceIndefinitely(t *testing.T) {
	now := time.Now()
	nets := [2]int64{2, 1}
	a, b, fallback := Route{Path: Path{ID: "one"}, Network: 2},
		Route{Path: Path{ID: "two"}, Network: 2}, Route{Path: Path{ID: "three"}, Network: 2}
	other := Route{Path: a.Path, Network: 1}
	history := make(cooldown)
	history.failed(a, now)
	history.failed(b, now.Add(time.Second))
	choices := []Route{b, a, fallback, other}
	history.rank(choices, nets, now.Add(2*time.Second))
	if !choices[0].Equal(fallback) || !choices[1].Equal(other) || !choices[2].Equal(a) || !choices[3].Equal(b) {
		t.Fatal("fresh path, network isolation or retry order lost")
	}
	history.rank(choices, nets, now.Add(2*time.Minute))
	if len(history) != 0 {
		t.Fatal("expired failures still active")
	}
	history.failed(a, now)
	history.rank(choices, [2]int64{3, 0}, now)
	if len(history) != 0 {
		t.Fatal("retained history of a lost network")
	}
}
