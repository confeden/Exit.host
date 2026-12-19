package pilot

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"exit.host/pilot/internal/doh"
	"golang.org/x/net/dns/dnsmessage"
)

func poolFixture(key ed25519.PrivateKey, rev int, name string) []byte {
	return expiringPoolFixture(key, rev, name, time.Now().Add(24*time.Hour))
}

func expiringPoolFixture(key ed25519.PrivateKey, rev int, name string, expires time.Time) []byte {
	pin := sha256.Sum256([]byte(name))
	body := fmt.Sprintf("exit1|FREE|pilot|%d|%d|edge,%s,%s,443,8443", rev, expires.Unix(),
		name, base64.RawURLEncoding.EncodeToString(pin[:]))
	return []byte(body + "|" + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(body))))
}

func poolAnswer(q dnsmessage.Question, records ...[]byte) dnsmessage.Message {
	m := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{q}}
	for _, record := range records {
		i := len(record) / 2
		m.Answers = append(m.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 120},
			Body:   &dnsmessage.TXTResource{TXT: []string{string(record[:i]), string(record[i:])}},
		})
	}
	return m
}

func TestPoolDNSAtomicRecordsAndRevision(t *testing.T) {
	root, key, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	current := poolFixture(key, 1, "first.example.org")
	next := poolFixture(key, 2, "second.example.org")
	foreign := poolFixture(other, 50, "foreign.example.org")
	fork := poolFixture(key, 2, "fork.example.org")
	q := dnsmessage.Question{Name: dnsmessage.MustNewName(PoolName + "."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}
	check := func(m dnsmessage.Message, want []byte) {
		t.Helper()
		wire, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		got, err := selectPool(wire, q, root, "pilot", 1, current, time.Now())
		if !bytes.Equal(got, want) || (err == nil) != (want != nil) {
			t.Fatalf("invalid pool selection: %v", err)
		}
	}
	check(poolAnswer(q, foreign, next, current), next)
	check(poolAnswer(q, current, next, foreign), next)
	check(poolAnswer(q, current), current)
	check(poolAnswer(q, next, fork), nil)
	check(poolAnswer(q, poolFixture(key, 1, "other.example.org")), nil)
	check(poolAnswer(q, next[:40], next[40:]), nil)
	check(poolAnswer(q, foreign), nil)
	check(poolAnswer(q), nil)
	for _, change := range []func(*dnsmessage.Message){
		func(m *dnsmessage.Message) { m.Truncated = true },
		func(m *dnsmessage.Message) { m.Response = false },
		func(m *dnsmessage.Message) { m.ID = 47 },
		func(m *dnsmessage.Message) { m.RCode = dnsmessage.RCodeNameError },
		func(m *dnsmessage.Message) {
			m.Answers[0].Header.Name = dnsmessage.MustNewName("unrelated.example.org.")
		},
		func(m *dnsmessage.Message) { m.Questions[0].Type = dnsmessage.TypeA },
	} {
		m := poolAnswer(q, next)
		change(&m)
		check(m, nil)
	}
}

func TestPoolResolverFallbackAndNoWebsite(t *testing.T) {
	root, key, _ := ed25519.GenerateKey(nil)
	raw := poolFixture(key, 1, "first.example.org")
	current, err := Verify(raw, root, "pilot", 1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	next := poolFixture(key, 2, "next.example.org")
	for _, tc := range []struct {
		first    string
		requests int32
	}{{"valid", 1}, {"negative", 2}, {"corrupt", 2}, {"silent", 2}} {
		t.Run(tc.first, func(t *testing.T) {
			var calls, binds atomic.Int32
			resolve := func(ctx context.Context, i int, wire []byte) ([]byte, error) {
				calls.Add(1)
				var msg dnsmessage.Message
				if msg.Unpack(wire) != nil || len(msg.Questions) != 1 || msg.Questions[0].Name.String() != PoolName+"." ||
					msg.Questions[0].Type != dnsmessage.TypeTXT {
					return nil, errNoPool
				}
				q := msg.Questions[0]
				answer := poolAnswer(q, next)
				if i == 0 {
					switch tc.first {
					case "negative":
						answer.RCode = dnsmessage.RCodeNameError
					case "corrupt":
						answer = poolAnswer(q, []byte("unsigned"))
					case "silent":
						<-ctx.Done()
						return nil, ctx.Err()
					}
				}
				return answer.Pack()
			}
			client := Dialer{Bind: func(int, int64) error { binds.Add(1); return errNoPool }}.WithDiscovery()
			got, err := client.refreshPool(context.Background(), current, raw, root, 7, "", resolve)
			if err != nil || !bytes.Equal(got, next) || calls.Load() != tc.requests || binds.Load() != 0 {
				t.Fatalf("got update=%t calls=%d binds=%d err=%v", bytes.Equal(got, next), calls.Load(), binds.Load(), err)
			}
		})
	}
}

func TestPoolRefreshBudgetAndBootstrapFloor(t *testing.T) {
	root, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	current := poolFixture(key, 3, "current.example.org")
	near := expiringPoolFixture(key, 3, "current.example.org", now.Add(time.Hour))
	stale := expiringPoolFixture(key, 4, "expired.example.org", now.Add(-time.Hour))
	next := poolFixture(key, 4, "new.example.org")
	conflict := poolFixture(key, 3, "other.example.org")
	for _, tc := range []struct {
		name       string
		local, dns []byte
		mirror     bool
	}{
		{"fresh", current, current, false}, {"near-expiry", near, near, true},
		{"unavailable", current, nil, true}, {"conflict", current, conflict, true},
		{"expired", current, stale, true}, {"higher", current, next, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mirrors, lookups atomic.Int32
			d := Dialer{Bind: func(_ int, n int64) error {
				if n != 7 {
					t.Error("wrong mirror network")
				}
				mirrors.Add(1)
				return errMirror // Stop before any packets leave this test.
			}}.WithDiscovery()
			d.book.lookup = func(_ context.Context, k lookupKey) (netip.Addr, time.Duration) {
				if k.name != "current.example.org" || k.network != 7 {
					t.Error("untrusted mirror origin")
				}
				if k.v6 {
					return netip.Addr{}, 0
				}
				return netip.MustParseAddr("9.9.9.9"), time.Minute
			}
			d.book.resolvers[7] = func(_ context.Context, _ int, q []byte) ([]byte, error) {
				lookups.Add(1)
				var msg dnsmessage.Message
				if tc.dns == nil || msg.Unpack(q) != nil || len(msg.Questions) != 1 {
					return nil, errNoPool
				}
				answer := poolAnswer(msg.Questions[0], tc.dns)
				return answer.Pack()
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			got, err := d.RefreshPool(ctx, tc.local, root, "pilot", 3, 7, "edge-wss-443")
			if (err != nil) != tc.mirror || (mirrors.Load() != 0) != tc.mirror || lookups.Load() == 0 {
				t.Fatalf("wrong refresh policy: %d DNS, %d mirrors, %v", lookups.Load(), mirrors.Load(), err)
			}
			if (len(got) > 0) != (tc.name == "higher") {
				t.Fatal("unexpected installed revision")
			}
			before := mirrors.Load()
			boot, err := d.Bootstrap(ctx, root, "pilot", 3, 7)
			if (err == nil) != (tc.name == "higher") || (err == nil && !bytes.Equal(boot, next)) || before != mirrors.Load() {
				t.Fatal("bootstrap used a stale record or a gateway")
			}
		})
	}
}

func TestNamedDiscoveryCacheRotationAndNoPrivateDial(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	root, key, _ := ed25519.GenerateKey(nil)
	raw := poolFixture(key, 2, "a.example.org")
	dir, err := Verify(raw, root, "pilot", 2, now)
	if err != nil {
		t.Fatal(err)
	}
	p := dir.Paths[0]
	ctx := context.Background()
	client := Dialer{}.WithDiscovery()
	client.book.now = func() time.Time { return now }
	ip := netip.MustParseAddr("9.9.9.9")
	calls := 0
	client.book.lookup = func(_ context.Context, k lookupKey) (netip.Addr, time.Duration) {
		calls++
		if k.network != 7 || k.name != p.Host {
			t.Fatal("wrong network or name")
		}
		if k.v6 {
			return netip.Addr{}, 0
		}
		return ip, time.Minute
	}
	dial := func(d Dialer, want netip.Addr, success bool) {
		t.Helper()
		got, report, err := d.destination(ctx, p, p.Host, 7)
		if !want.IsValid() {
			if err == nil {
				t.Fatal("unexpected dial")
			}
			return
		}
		if err != nil || got.Address.Addr() != want || got.Address.Port() != 443 || got.gatewayID() != p.gatewayID() {
			t.Fatalf("bad destination %s %v", got.Address, err)
		}
		report(success)
	}
	dial(client, ip, true)
	dial(client, ip, true)
	if calls != 1 {
		t.Fatal("positive TTL ignored")
	}
	saved, err := client.AddressHints()
	if err != nil {
		t.Fatal(err)
	}
	dial(client, ip, false)
	ip = netip.MustParseAddr("1.1.1.1")
	dial(client, ip, true)
	if calls != 3 {
		t.Fatalf("failed address did not refresh, lookups=%d", calls)
	}
	cold := Dialer{}.WithDiscovery()
	cold.book.now = func() time.Time { return now }
	cold.book.lookup = func(context.Context, lookupKey) (netip.Addr, time.Duration) {
		return netip.MustParseAddr("169.254.169.254"), time.Hour
	}
	dial(cold, netip.Addr{}, false)
	if err := cold.RestoreHints(saved, dir); err != nil {
		t.Fatal(err)
	}
	now = now.Add(10 * time.Minute)
	dial(cold, netip.MustParseAddr("9.9.9.9"), true)
	now = now.Add(8 * 24 * time.Hour)
	dial(cold, netip.Addr{}, false)
	if err := cold.RestoreHints(make([]byte, 4097), dir); err == nil {
		t.Fatal("oversized cache")
	}
	if _, _, err := cold.destination(ctx, p, p.Host, 0); err == nil {
		t.Fatal("unbound dial")
	}
}

func TestPoolCoalescesConcurrentAddressLookups(t *testing.T) {
	client := Dialer{}.WithDiscovery()
	p := Path{Host: "edge.example.org", Port: 443, Pin: make([]byte, 32)}
	wait := make(chan struct{})
	var calls atomic.Int32
	client.book.lookup = func(_ context.Context, k lookupKey) (netip.Addr, time.Duration) {
		calls.Add(1)
		<-wait
		return netip.MustParseAddr("9.9.9.9"), time.Minute
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dest, report, err := client.destination(context.Background(), p, p.Host, 8)
			if err != nil || !PublicIP(dest.Address.Addr()) {
				t.Error("shared lookup failed")
				return
			}
			report(true)
		}()
	}
	close(wait)
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("unexpected lookups: %d", calls.Load())
	}
}

func TestNamedAddressTriesAnotherResolverOnlyForUnusableAnswer(t *testing.T) {
	for _, mode := range []string{"good", "negative", "private", "unrelated", "truncated", "empty"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			resolve := func(_ context.Context, provider int, request []byte) ([]byte, error) {
				calls.Add(1)
				var m dnsmessage.Message
				if m.Unpack(request) != nil || len(m.Questions) != 1 || m.Questions[0].Type != dnsmessage.TypeA {
					return nil, doh.ErrDNS
				}
				m.Response = true
				m.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 120},
					Body:   &dnsmessage.AResource{A: [4]byte{9, 9, 9, 9}},
				}}
				if provider == 0 {
					switch mode {
					case "negative":
						m.RCode = dnsmessage.RCodeNameError
					case "private":
						m.Answers[0].Body = &dnsmessage.AResource{A: [4]byte{10, 0, 0, 1}}
					case "unrelated":
						m.Answers[0].Header.Name = dnsmessage.MustNewName("other.example.org.")
					case "truncated":
						m.Truncated = true
					case "empty":
						m.Answers = nil
					}
				}
				return m.Pack()
			}
			ip, ttl := lookupPublic(context.Background(), lookupKey{network: 42, name: "edge.example.org"}, resolve)
			want := int32(2)
			if mode == "good" {
				want = 1
			}
			if ip.String() != "9.9.9.9" || ttl != 120*time.Second || calls.Load() != want {
				t.Fatalf("ip=%s ttl=%s calls=%d", ip, ttl, calls.Load())
			}
		})
	}
}

func TestDiscoveryResolverScopeAndLimit(t *testing.T) {
	d := Dialer{}.WithDiscovery()
	var calls atomic.Int32
	d.book.resolvers[7] = func(context.Context, int, []byte) ([]byte, error) {
		calls.Add(1)
		return nil, doh.ErrDNS
	}
	_, _ = d.resolver(7)(context.Background(), 0, nil)
	_, _ = d.resolver(8)(context.Background(), 0, nil)
	_, _ = d.resolver(7)(context.Background(), 0, nil)
	if calls.Load() != 2 || len(d.book.resolvers) != 2 {
		t.Fatal("resolver was not reused or escaped its physical network")
	}
	d.resolver(9)
	if len(d.book.resolvers) != 2 || d.book.resolvers[9] == nil {
		t.Fatal("resolver cache grew beyond two networks")
	}
}

func TestCanceledLookupOwnerDoesNotPoisonWaiter(t *testing.T) {
	d := Dialer{}.WithDiscovery()
	p := Path{Host: "edge.example.org", Port: 443, Pin: make([]byte, 32)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{})
	var calls atomic.Int32
	ip := netip.MustParseAddr("9.9.9.9")
	d.book.lookup = func(ctx context.Context, _ lookupKey) (netip.Addr, time.Duration) {
		if calls.Add(1) == 1 {
			close(started)
			<-ctx.Done()
			return netip.Addr{}, 0
		}
		return ip, time.Minute
	}
	result := make(chan bool, 2)
	go func() {
		_, _, err := d.destination(ctx, p, p.Host, 7)
		result <- err != nil
	}()
	<-started
	go func() {
		path, _, err := d.destination(context.Background(), p, p.Host, 7)
		result <- err == nil && path.Address.Addr() == ip
	}()
	cancel()
	for range 2 {
		select {
		case ok := <-result:
			if !ok {
				t.Fatal("wrong dial result after cancellation")
			}
		case <-time.After(time.Second):
			t.Fatal("lookup waiter stalled")
		}
	}
	if calls.Load() != 2 {
		t.Fatal("lookup was not retried exactly once")
	}
}

func TestFailedHintTriesOtherFamilyAndHonorsNegativeTTL(t *testing.T) {
	d := Dialer{}.WithDiscovery()
	p := Path{Host: "edge.example.org", Port: 443, Pin: make([]byte, 32)}
	now := time.Now()
	d.book.now = func() time.Time { return now }
	ip := netip.MustParseAddr("9.9.9.9")
	v6 := netip.MustParseAddr("2606:4700:4700::1111")
	d.book.hints[p.hintKey()] = addressHint{ip, now.Add(-time.Hour).Unix()}
	calls := 0
	d.book.lookup = func(_ context.Context, k lookupKey) (netip.Addr, time.Duration) {
		calls++
		if k.v6 {
			return v6, time.Minute
		}
		return netip.Addr{}, 0
	}
	for i, want := range []netip.Addr{ip, v6, v6} {
		got, report, err := d.destination(context.Background(), p, p.Host, 7)
		if err != nil || got.Address.Addr() != want {
			t.Fatal("unexpected fallback address", i, err)
		}
		report(i != 0)
	}
	if calls != 2 {
		t.Fatal("failed hint caused repeated DNS work")
	}
}

// A transient failure on the previously working family followed by a silent
// alternate must not send every remaining transport to the silent address.
func TestNamedAddressRecoversAfterBothFamiliesFail(t *testing.T) {
	for _, v6First := range []bool{false, true} {
		t.Run(fmt.Sprint("v6First=", v6First), func(t *testing.T) {
			now := time.Now()
			d := Dialer{}.WithDiscovery()
			d.book.now = func() time.Time { return now }
			p := Path{Host: "edge.example.org", Port: 443, Pin: make([]byte, 32)}
			v4, v6 := netip.MustParseAddr("9.9.9.9"), netip.MustParseAddr("2606:4700:4700::1111")
			first, second := v4, v6
			if v6First {
				first, second = v6, v4
			}
			d.book.hints[p.hintKey()] = addressHint{first, now.Unix()}
			calls := 0
			d.book.lookup = func(_ context.Context, k lookupKey) (netip.Addr, time.Duration) {
				calls++
				if k.v6 {
					return v6, time.Minute
				}
				return v4, time.Minute
			}
			for i, want := range []netip.Addr{first, second, first, second, first, first} {
				now = now.Add(2 * time.Second)
				got, report, err := d.destination(t.Context(), p, p.Host, 7)
				if err != nil || got.Address.Addr() != want {
					t.Fatalf("attempt %d: want %v, got %v (%v)", i+1, want, got.Address, err)
				}
				report(i >= 4)
			}
			if calls > 3 {
				t.Fatalf("alternating families defeated the DNS cache: %d lookups", calls)
			}
		})
	}
}

// A refreshed address can still be stale. Retries should neither query on
// each port nor push the next lookup back indefinitely as failures continue.
func TestRepeatedDialFailureBoundsPositiveCache(t *testing.T) {
	now := time.Now()
	d := Dialer{}.WithDiscovery()
	d.book.now = func() time.Time { return now }
	p := Path{Host: "edge.example.org", Port: 443, Pin: make([]byte, 32)}
	old, current := netip.MustParseAddr("9.9.9.9"), netip.MustParseAddr("1.1.1.1")
	lookups := 0
	d.book.lookup = func(_ context.Context, k lookupKey) (netip.Addr, time.Duration) {
		if k.v6 {
			return netip.Addr{}, 0
		}
		lookups++
		if lookups <= 2 {
			return old, 5 * time.Minute
		}
		return current, 5 * time.Minute
	}
	for i := 0; i <= 7; i++ {
		want := old
		if i == 7 {
			want = current
		}
		got, report, err := d.destination(t.Context(), p, p.Host, 7)
		if err != nil || got.Address.Addr() != want {
			t.Fatalf("at %ds: want %v, got %v (%v)", i*10, want, got.Address, err)
		}
		report(i == 7)
		now = now.Add(10 * time.Second)
	}
	if lookups != 3 {
		t.Fatalf("unexpected IPv4 lookup count: %d", lookups)
	}
}

func TestCommunityPoolPrefersIn322AndFallsBackToLegacy(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().Add(time.Hour)
	pin := sha256.Sum256([]byte("n1.in322.bond"))
	body := fmt.Sprintf("exit1|FREE|community|5|%d|c,n1.in322.bond,%s,3443", expires.Unix(), base64.RawURLEncoding.EncodeToString(pin[:]))
	raw := []byte(body + "|" + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(body))))
	packTXT := func(q dnsmessage.Question, payload []byte) []byte {
		var parts []string
		for i := 0; i < len(payload); i += 200 {
			end := min(i+200, len(payload))
			parts = append(parts, string(payload[i:end]))
		}
		m := dnsmessage.Message{
			Header:    dnsmessage.Header{Response: true},
			Questions: []dnsmessage.Question{q},
			Answers: []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.TXTResource{TXT: parts},
			}},
		}
		b, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var seen []string
	resolve := func(_ context.Context, _ int, req []byte) ([]byte, error) {
		var m dnsmessage.Message
		if err := m.Unpack(req); err != nil {
			return nil, err
		}
		q := m.Questions[0]
		name := q.Name.String()
		seen = append(seen, name)
		if name == CommunityPoolName+"." {
			return packTXT(q, raw), nil
		}
		return nil, errors.New("unexpected fallback")
	}
	got, err := dnsPool(t.Context(), resolve, pub, "community", 1, nil)
	if err != nil || !bytes.Equal(got, raw) || len(seen) == 0 || seen[0] != CommunityPoolName+"." {
		t.Fatalf("primary failed: err=%v seen=%v", err, seen)
	}
	seen = nil
	resolveFallback := func(_ context.Context, _ int, req []byte) ([]byte, error) {
		var m dnsmessage.Message
		if err := m.Unpack(req); err != nil {
			return nil, err
		}
		q := m.Questions[0]
		name := q.Name.String()
		seen = append(seen, name)
		if name == LegacyCommunityPoolName+"." {
			return packTXT(q, raw), nil
		}
		return nil, doh.ErrDNS
	}
	got, err = dnsPool(t.Context(), resolveFallback, pub, "community", 1, nil)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("fallback failed: err=%v seen=%v", err, seen)
	}
	// Verify multi-chunk TXT DNS responses >1024 bytes (up to 4096 bytes / 20 chunks) validate.
	var bigParts []string
	var bigBuf bytes.Buffer
	fmt.Fprintf(&bigBuf, "exit1|FREE|community|6|%d", expires.Unix())
	for i := range 16 {
		name := fmt.Sprintf("n%d.in322.bond", i)
		p := sha256.Sum256([]byte(name))
		fmt.Fprintf(&bigBuf, "|s%d,%s,%s,443,8443", i, name, base64.RawURLEncoding.EncodeToString(p[:]))
	}
	bigBody := bigBuf.String()
	bigRaw := []byte(bigBody + "|" + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(bigBody))))
	if len(bigRaw) <= 1024 || len(bigRaw) > 4096 {
		t.Fatalf("unexpected fixture size: %d", len(bigRaw))
	}
	for i := 0; i < len(bigRaw); i += 200 {
		bigParts = append(bigParts, string(bigRaw[i:min(i+200, len(bigRaw))]))
	}
	q := dnsmessage.Question{Name: dnsmessage.MustNewName(CommunityPoolName + "."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{Response: true},
		Questions: []dnsmessage.Question{q},
		Answers: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.TXTResource{TXT: bigParts},
		}},
	}
	wire, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	picked, err := selectPool(wire, q, pub, "community", 5, nil, time.Now())
	if err != nil || !bytes.Equal(picked, bigRaw) {
		t.Fatalf("multi-chunk large TXT rejected (%d bytes, %d chunks): %v", len(bigRaw), len(bigParts), err)
	}
}

func TestColdFamilyChoiceUsesTheBoundNetwork(t *testing.T) {
	v4, v6 := netip.MustParseAddr("9.9.9.9"), netip.MustParseAddr("2606:4700:4700::1111")
	for _, tc := range []struct {
		name  string
		want  netip.Addr
		calls int32
	}{
		{"dual", v6, 1}, {"ipv4-radio", v4, 1}, {"saved", v4, 0},
		{"no-aaaa", v4, 2}, {"silent-aaaa", v4, 2}, {"late-aaaa-only", v6, 2},
		{"cancel", netip.Addr{}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := Dialer{HasIPv6: func(network int64) bool {
					return network == 7 && tc.name != "ipv4-radio"
				}}.WithDiscovery()
				p := Path{Host: "edge.example.org", Port: 443, Pin: make([]byte, 32)}
				if tc.name == "saved" {
					d.book.hints[p.hintKey()] = addressHint{v4, time.Now().Unix()}
				}
				var calls, alive atomic.Int32
				d.book.lookup = func(ctx context.Context, k lookupKey) (netip.Addr, time.Duration) {
					calls.Add(1)
					alive.Add(1)
					defer alive.Add(-1)
					if k.network != 7 || k.name != p.Host {
						t.Error("lookup escaped its signed host or physical network")
					}
					if !k.v6 {
						if tc.name == "late-aaaa-only" {
							return netip.Addr{}, 0
						}
						return v4, time.Minute
					}
					switch tc.name {
					case "no-aaaa":
						return netip.Addr{}, 0
					case "silent-aaaa", "cancel":
						<-ctx.Done()
						return netip.Addr{}, 0
					case "late-aaaa-only":
						time.Sleep(450 * time.Millisecond)
					}
					return v6, time.Minute
				}
				ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
				defer cancel()
				if tc.name == "cancel" {
					time.AfterFunc(50*time.Millisecond, cancel)
				}
				start := time.Now()
				got, _, err := d.destination(ctx, p, p.Host, 7)
				elapsed := time.Since(start)
				synctest.Wait()
				if (err == nil) != tc.want.IsValid() || got.Address.Addr() != tc.want ||
					calls.Load() != tc.calls || alive.Load() != 0 {
					t.Fatalf("got %v, %d questions, %d pending, %v", got.Address, calls.Load(), alive.Load(), err)
				}
				if tc.name == "silent-aaaa" && elapsed > 200*time.Millisecond {
					t.Fatalf("IPv4 waited %s for a silent DNS response", elapsed)
				}
			})
		})
	}
}

func TestLiveSignedPool(t *testing.T) {
	wantFile := os.Getenv("EXIT_PILOT_POOL")
	if wantFile == "" {
		t.Skip("requires live publication and a public trust root")
	}
	raw, err := os.ReadFile(wantFile)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.ReadFile(os.Getenv("EXIT_PILOT_ROOT"))
	if err != nil {
		t.Fatal(err)
	}
	dir, err := Verify(raw, root, "pilot", 1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	resolve := doh.New(nil)
	for provider := range 2 {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		start := time.Now()
		got, err := dnsPool(ctx, func(ctx context.Context, _ int, q []byte) ([]byte, error) { return resolve(ctx, provider, q) }, root, "pilot", dir.Revision-1, nil)
		cancel()
		if err != nil || !bytes.Equal(raw, got) {
			t.Errorf("provider %d did not return expected signed pool", provider+1)
			continue
		}
		t.Logf("provider %d: revision %d, %d paths, %d bytes in %s", provider+1, dir.Revision, len(dir.Paths), len(got), time.Since(start))
	}
}
