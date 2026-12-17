package pilot

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestLateGatewayDuringFirstConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := time.Now()
		tun := &quietTun{in: make(chan []byte), closed: make(chan struct{})}
		online := make(chan Status, 2)
		open := func(ctx context.Context, p Path, radio int64) (Link, error) {
			if time.Since(started) < 16*time.Second {
				return nil, errors.New("connection refused")
			}
			return &scriptedLink{in: make(chan []byte, 4), closed: make(chan struct{})}, nil
		}
		c, err := start(tun, open, testDirectory(t), func(s Status) {
			if s.Phase == "online" {
				online <- s
			}
		}, defaults)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.Networks(1, 0); err != nil {
			t.Fatal(err)
		}
		select {
		case <-online:
		case <-time.After(20 * time.Second):
			t.Fatal("late gateway missed the first connection window")
		}
	})
}

// The Android reserve may arrive while both Wi-Fi probes are still running.
// The first successful handshake must survive that callback. A silent reserve
// must not monopolize both slots for an entire list of slow paths.
func TestColdRadioReserve(t *testing.T) {
	for _, mode := range []string{"wifi-almost-ready", "mobile-first", "wifi-silent", "lost-wifi", "both-silent"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := testDirectory(t)
				for _, id := range []string{"second", "third", "fourth"} {
					p := d.Paths[0]
					p.ID = id
					p.Protocol = WebSocket
					p.Address = netip.AddrPortFrom(p.Address.Addr(), p.Address.Port()+uint16(len(d.Paths)))
					d.Paths = append(d.Paths, p)
				}
				started := time.Now()
				var live, peak, first atomic.Int32
				open := func(ctx context.Context, p Path, radio int64) (Link, error) {
					n := live.Add(1)
					defer live.Add(-1)
					for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
					}
					delay := time.Minute
					if radio == 1 && p.ID == "first" {
						first.Add(1)
						if mode == "wifi-almost-ready" || mode == "lost-wifi" {
							delay = 2150 * time.Millisecond
						}
					}
					if mode == "mobile-first" && radio == 1 || (mode == "wifi-silent" || mode == "lost-wifi") && radio == 2 {
						delay = 80 * time.Millisecond
					}
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-time.After(delay):
						return &scriptedLink{in: make(chan []byte, 4), closed: make(chan struct{})}, nil
					}
				}
				tun := &quietTun{in: make(chan []byte), closed: make(chan struct{})}
				online := make(chan Status, 8)
				timing := defaults
				timing.constrained = func(n int64) bool { return n == 2 }
				c, err := start(tun, open, d, func(s Status) {
					if s.Phase == "online" {
						online <- s
					}
				}, timing)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				set := func(preferred, spare int64) {
					t.Helper()
					if err := c.Networks(preferred, spare); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
				}
				if mode == "mobile-first" {
					set(2, 1)
				} else {
					set(1, 0)
					time.Sleep(1800 * time.Millisecond)
					set(2, 1)
					if mode == "lost-wifi" {
						set(2, 0)
					}
				}
				want, limit := int64(1), 2300*time.Millisecond
				switch mode {
				case "wifi-silent", "lost-wifi":
					want, limit = 2, 5400*time.Millisecond
				case "both-silent":
					time.Sleep(13 * time.Second)
					if err := c.Close(); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
					if len(online) != 0 || live.Load() != 0 || peak.Load() > 2 {
						t.Fatalf("unexpected success or leaked attempts: %d / %d", live.Load(), peak.Load())
					}
					return
				}
				select {
				case s := <-online:
					if s.Network != want || peak.Load() > 2 || first.Load() > 1 {
						t.Fatalf("network %d, peak %d, first starts %d", s.Network, peak.Load(), first.Load())
					}
				case <-time.After(limit - time.Since(started)):
					t.Fatalf("no connection after %v, first starts %d", limit, first.Load())
				}
			})
		})
	}
}
