package pilot

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func historyPool() Directory {
	d := Directory{Tier: "FREE", Region: "community", Revision: 9, Expires: time.Now().Add(time.Hour)}
	for index, n := range []int{1, 2, 2, 2, 1} {
		host := fmt.Sprintf("g%d.example.org", index)
		pin := sha256.Sum256([]byte(host))
		for port := range n {
			for _, proto := range []string{Masque, WebSocket} {
				d.Paths = append(d.Paths, Path{ID: fmt.Sprintf("g%d-%s-%d", index, proto, 443+port), Host: host,
					Port: uint16(443 + port), Pin: pin[:], Protocol: proto})
			}
		}
	}
	return d
}

func testHistory(seed int) Dialer {
	d := Dialer{history: &routeHistory{seed: sha256.Sum256([]byte(fmt.Sprint(seed))), samples: make(map[string]routeSample)}}
	d.RadioClasses(31, "wifi", 77, "cellular")
	return d
}

func TestRouteHistoryEvenColdStartAndDiversity(t *testing.T) {
	pool := historyPool()
	original := slices.Clone(pool.Paths)
	counts := map[string]int{}
	for i := range 5000 {
		d := testHistory(i)
		plan := d.history.routes(pool, [2]int64{31}, nil, nil, nil)
		a, b := plan[0].Path, plan[1].Path
		if a.Protocol == b.Protocol || a.Host == b.Host || len(plan) != 16 {
			t.Fatal("missing second failure domain")
		}
		seen := map[string]bool{}
		for i, r := range plan[:5] {
			if i != 0 && plan[i-1].Path.Protocol == r.Path.Protocol {
				t.Fatal("cold round did not alternate transport")
			}
			seen[r.Path.Host] = true
		}
		if len(seen) != 5 {
			t.Fatal("duplicate gateway before trying every healthy node")
		}
		next := d.history.routes(pool, [2]int64{77}, nil, nil, nil)
		if !a.Equal(next[0].Path) {
			t.Fatal("unstable cold choice")
		}
		counts[a.Host]++
	}
	t.Log("first choices across 5000 device seeds", counts)
	if len(counts) != 5 {
		t.Fatal("some gateways have no first choices")
	}
	for _, n := range counts {
		if n < 880 || n > 1120 {
			t.Fatal("number of ports biased cold distribution")
		}
	}
	if !slices.EqualFunc(original, pool.Paths, Path.Equal) {
		t.Fatal("mutated signed input")
	}
}

func TestRouteHistoryRadioScopeExpiryAndRevocation(t *testing.T) {
	d, pool := testHistory(1), historyPool()
	wifi, cell := pool.Paths[5], pool.Paths[10]
	d.history.record(Route{wifi, 31}, 520*time.Millisecond, true)
	d.history.record(Route{cell, 77}, 200*time.Millisecond, true)
	raw, err := d.RouteHints()
	if err != nil || bytes.Contains(raw, []byte(".org")) || bytes.Contains(raw, []byte(wifi.ID)) {
		t.Fatal("unexpected persisted data")
	}
	saved := testHistory(1)
	saved.RadioClasses(103, "wifi", 209, "cellular")
	if err := saved.RestoreRouteHints(raw, pool); err != nil {
		t.Fatal(err)
	}
	first := func(n int64) Path { return saved.history.routes(pool, [2]int64{n}, nil, nil, nil)[0].Path }
	if !first(103).Equal(wifi) || !first(209).Equal(cell) {
		t.Fatal("forgot transport or leaked ranking between radios")
	}
	saved.history.record(Route{wifi, 31}, 0, false)
	if !first(103).Equal(wifi) {
		t.Fatal("removed radio changed state")
	}
	saved.history.record(Route{wifi, 103}, 0, false)
	if first(103).Equal(wifi) {
		t.Fatal("recent failure not demoted")
	}
	saved.history.previous = wifi.ID
	if !first(103).Equal(wifi) {
		t.Fatal("lost explicit package-update hint")
	}
	active := &candidate{route: Route{cell, 209}}
	if saved.history.routes(pool, [2]int64{103}, nil, nil, active)[0].Path.Host != cell.Host {
		t.Fatal("replaced a live owner")
	}
	for _, mutate := range []func(*Path){
		func(p *Path) { p.Pin = make([]byte, 32) }, func(p *Path) { p.Host = "new.example.org" },
		func(p *Path) { p.Port++ }, func(p *Path) { p.Protocol = Masque }, func(p *Path) { p.ID = "new" },
	} {
		changed := wifi
		mutate(&changed)
		if err := saved.RestoreRouteHints(raw, Directory{Paths: []Path{changed}}); err != nil || len(saved.history.samples) != 0 {
			t.Fatal("stale pin or endpoint survived")
		}
	}
	for _, at := range []time.Time{time.Now().Add(-hintLifetime), time.Now().Add(time.Hour)} {
		altered, _ := json.Marshal(map[string]routeSample{routeKey("wifi", wifi): {At: at.Unix(), Quality: 750, SetupMS: 40}})
		if err := saved.RestoreRouteHints(altered, pool); err != nil || len(saved.history.samples) != 0 {
			t.Fatal("invalid clock accepted")
		}
	}
	for _, bad := range [][]byte{[]byte("null"), []byte("{}{}"), bytes.Repeat([]byte(" "), routeHintSize+1)} {
		if saved.RestoreRouteHints(bad, pool) == nil {
			t.Fatal("bad cache accepted")
		}
	}
}

func TestRouteHistoryRanksWorkingPortsAndBoundsMemory(t *testing.T) {
	pool, d := historyPool(), testHistory(9)
	slow, fast := pool.Paths[2], pool.Paths[4]
	d.history.record(Route{slow, 31}, 850*time.Millisecond, true)
	d.history.record(Route{fast, 31}, 90*time.Millisecond, true)
	first := func() Path { return d.history.routes(pool, [2]int64{31}, nil, nil, nil)[0].Path }
	if !first().Equal(fast) {
		t.Fatal("ignored setup time")
	}
	d.history.record(Route{slow, 31}, 750*time.Millisecond, true)
	if !first().Equal(slow) {
		t.Fatal("did not account for reliability")
	}
	for i := range 4 * maxRouteHints {
		p := fast
		p.ID = fmt.Sprintf("next-%d", i)
		d.history.record(Route{p, 31}, 500*time.Millisecond, true)
	}
	raw, err := d.RouteHints()
	if err != nil || len(raw) > routeHintSize || len(d.history.samples) != maxRouteHints {
		t.Fatal("history is unbounded")
	}
}

func TestRouteHistoryColdStaggerAndSilentPorts(t *testing.T) {
	for _, tc := range []struct {
		name          string
		learned, slow bool
		silent        int
		want          time.Duration
	}{
		{"regular", false, false, 1, 300 * time.Millisecond},
		{"adaptive", true, false, 1, 180 * time.Millisecond},
		{"regular-pair", false, false, 2, 5 * time.Second},
		{"adaptive-pair", true, false, 2, 2 * time.Second},
		{"constrained", true, true, 1, 1200 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pool, d := historyPool(), testHistory(2)
				if !tc.learned {
					d.history = nil
				}
				d.Constrained = func(int64) bool { return tc.slow }
				routes := d.history.routes(pool, [2]int64{31}, nil, nil, nil)
				var live, starts atomic.Int32
				open := func(ctx context.Context, p Path, n int64) (Link, error) {
					if live.Add(1) > 2 {
						t.Error("too many attempts")
					}
					defer live.Add(-1)
					if int(starts.Add(1)) <= tc.silent {
						<-ctx.Done()
						return nil, ctx.Err()
					}
					return &scriptedLink{in: make(chan []byte, 4), closed: make(chan struct{})}, nil
				}
				begin := time.Now()
				got, err := raceNetworks(t.Context(), routes, open, d.timings(), new(atomic.Int64), nil, time.Time{}, make(chan []Route))
				if err != nil {
					t.Fatal(err)
				}
				got.close()
				synctest.Wait()
				if time.Since(begin) != tc.want || live.Load() != 0 {
					t.Fatalf("elapsed %v, live %d", time.Since(begin), live.Load())
				}
				if tc.learned && len(d.history.samples) != tc.silent-1 {
					t.Fatal("canceled loser counted as a failure or preflight as success")
				}
			})
		})
	}
}

func TestRouteHistoryKeepsSlowFallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool, d := historyPool(), testHistory(5)
		routes := d.history.routes(pool, [2]int64{31}, nil, nil, nil)[:3]
		only := routes[0].Path.ID
		open := func(ctx context.Context, p Path, n int64) (Link, error) {
			if p.ID != only {
				return nil, errExhausted
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(4 * time.Second):
				return &scriptedLink{in: make(chan []byte, 4), closed: make(chan struct{})}, nil
			}
		}
		got, err := raceNetworks(t.Context(), routes, open, d.timings(), new(atomic.Int64), nil, time.Time{}, make(chan []Route))
		if err != nil || got.route.Path.ID != only {
			t.Fatal("short deadline permanently excluded a working route")
		}
		got.close()
	})
}

func TestRouteHistorySingleRadioFirstWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool, d := historyPool(), testHistory(18)
		routes := d.history.routes(pool, [2]int64{31}, nil, nil, nil)
		only := routes[0].Path.ID
		var calls atomic.Int32
		open := func(ctx context.Context, p Path, n int64) (Link, error) {
			calls.Add(1)
			if p.ID == only {
				select {
				case <-time.After(4 * time.Second):
					return &scriptedLink{in: make(chan []byte, 4), closed: make(chan struct{})}, nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}
		// Reserve the final activation budget inside Android's 22 s window.
		ctx, stop := context.WithTimeout(t.Context(), 22*time.Second-defaults.commit)
		defer stop()
		got, err := raceNetworks(ctx, routes, open, d.timings(), new(atomic.Int64), nil, time.Time{}, make(chan []Route))
		if err != nil || got.route.Path.ID != only || calls.Load() < int32(len(routes)+1) {
			t.Fatalf("full retry missed first window: %v, %d attempts", err, calls.Load())
		}
		got.close()
	})
}

// Five gateways, sixteen transports, one dual-stack gateway. A lost
// handshake on the only reachable family must leave time for activation.
func TestDualStackRecoveryInManualDeadline(t *testing.T) {
	for seed := range 12 {
		synctest.Test(t, func(t *testing.T) {
			pool, d := historyPool(), testHistory(seed).WithDiscovery()
			d.HasIPv6 = func(n int64) bool { return n == 31 }
			only := pool.Paths[6]
			ip := netip.MustParseAddr("2606:4700:4700::1111")
			if seed%2 == 0 {
				d.book.hints[only.hintKey()] = addressHint{ip, time.Now().Unix()}
			}
			d.book.lookup = func(_ context.Context, k lookupKey) (netip.Addr, time.Duration) {
				if !k.v6 {
					return netip.MustParseAddr("9.9.9.9"), 5 * time.Minute
				}
				if k.name == only.Host {
					return ip, 5 * time.Minute
				}
				return netip.Addr{}, 0
			}
			var pending, v6 atomic.Int32
			open := func(ctx context.Context, p Path, n int64) (Link, error) {
				if pending.Add(1) > 2 {
					t.Error("exceeded two connection attempts")
				}
				defer pending.Add(-1)
				dest, record, err := d.destination(ctx, p, p.Host, n)
				if err != nil {
					return nil, err
				}
				if dest.Address.Addr() == ip && v6.Add(1) > 1 {
					record(true)
					return &scriptedLink{in: make(chan []byte, 4), closed: make(chan struct{})}, nil
				}
				<-ctx.Done()
				record(false)
				return nil, ctx.Err()
			}
			routes := d.history.routes(pool, [2]int64{31}, nil, nil, nil)
			ctx, stop := context.WithTimeout(t.Context(), 22*time.Second-defaults.commit)
			defer stop()
			got, err := raceNetworks(ctx, routes, open, d.timings(), new(atomic.Int64), nil, time.Time{}, make(chan []Route))
			if err != nil || got.route.Path.Host != only.Host {
				t.Fatalf("seed %d missed the manual deadline: %v, %d IPv6 attempts", seed, err, v6.Load())
			}
			got.close()
			synctest.Wait()
			if pending.Load() != 0 {
				t.Fatal("a losing connection was left running")
			}
		})
	}
}

func TestRouteHistoryHonorsRecentOrSlowPath(t *testing.T) {
	d, r := testHistory(3), Route{historyPool().Paths[3], 31}
	policy := func(now time.Time, full, sticky bool) {
		t.Helper()
		if f, s := d.history.startPolicy(r, now); f != full || s != sticky {
			t.Fatalf("got full=%v sticky=%v", f, s)
		}
	}
	policy(time.Now(), false, false)
	d.history.record(r, 4*time.Second, true)
	policy(time.Now(), true, true)
	policy(time.Now().Add(3*time.Minute), true, false)
	policy(time.Now().Add(hintLifetime), false, false)
	d.history.record(r, 0, false)
	policy(time.Now(), false, false)
	d.history.previous = r.Path.ID
	policy(time.Now(), true, true)
}

func TestCommunityPressureAndBackupHints(t *testing.T) {
	pool := historyPool()
	a, b := Route{pool.Paths[0], 13}, Route{pool.Paths[2], 13}
	header := func(values ...string) entryOffers {
		h := http.Header{}
		for _, v := range values {
			h.Add(LoadHeader, v)
		}
		return readOffers(h)
	}
	if !preferStandby(header("40"), header("20"), a, b) || preferStandby(header("30"), header("20"), a, b) ||
		preferStandby(header("40"), header("0"), a, a) || preferStandby(header("40"), header("0"), a, Route{b.Path, 15}) {
		t.Fatal("invalid load comparison")
	}
	for _, bad := range []entryOffers{header(), header("-1"), header("101"), header("n/a"), header("0", "0")} {
		if bad.measured || preferStandby(header("70"), bad, a, b) {
			t.Fatal("untrusted load applied")
		}
	}
	now := time.Now()
	owner := pool.Paths[1]
	first, second := pool.Paths[3], pool.Paths[7]
	h := http.Header{}
	h.Set(ContinuityHeader, owner.ID+"/"+first.ID)
	h.Set(ContinuityH3Header, owner.ID+"/"+pool.Paths[2].ID)
	h.Set(BackupHeader, owner.ID+"/"+second.ID)
	h.Set(BackupH3Header, owner.ID+"/"+pool.Paths[6].ID)
	hints := readOffers(h)
	c := make(cooldown)
	routes := c.withContinuity([]Route{{owner, 13}, b}, pool, &a, hints, now.Add(4*time.Second), now, false)
	if len(routes) != 4 || routes[1].Path.via.ID != first.ID || routes[2].Path.via.ID != second.ID || !routes[3].Equal(b) {
		t.Fatal("backup missing or displaced the first direct attempt")
	}
	c.failed(Route{first, 13}, now)
	c.failed(Route{pool.Paths[2], 13}, now)
	if r, ok := c.recoveryEntry(pool, a.Path, 13, hints, now); !ok || r.Path.via.ID != second.ID {
		t.Fatal("unreachable entry not replaced")
	}
	hints.backup = "removed/" + second.ID
	if _, ok := c.recoveryEntry(pool, a.Path, 13, hints, now); ok {
		t.Fatal("accepted a different owner")
	}
}
