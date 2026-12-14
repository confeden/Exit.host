package pilot

import (
	"bytes"
	"context"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

func TestIdleSurvivesRadioLossUntilDemand(t *testing.T) {
	for _, mode := range []string{"parked", "silent", "long-gap", "new-demand"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tun := &quietTun{in: make(chan []byte), closed: make(chan struct{})}
				var opens int
				var state Status
				sent := make(chan []byte, 4)
				open := func(context.Context, Path, int64) (Link, error) {
					opens++
					return &scriptedLink{in: make(chan []byte, 4), sent: sent, closed: make(chan struct{})}, nil
				}
				c, err := start(tun, open, testDirectory(t), func(s Status) { state = s }, defaults)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				network := func(id int64) {
					t.Helper()
					if err := c.Networks(id, 0); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
				}
				network(1)
				if mode != "long-gap" {
					time.Sleep(defaults.idle + time.Second)
				}
				if mode == "parked" || mode == "new-demand" {
					if err := c.Park(); err != nil {
						t.Fatal(err)
					}
				}
				before := c.ControlBytes()
				network(0)
				if mode == "long-gap" {
					time.Sleep(defaults.idle + time.Second)
				}
				dns := UDP(ClientIP, DNS[0], 40201, 53, DNSQuestion(82))
				if mode == "new-demand" {
					tun.in <- dns
					synctest.Wait()
				}
				network(2)
				if mode != "new-demand" {
					network(0)
					network(3)
					if state.Phase != "idle" || opens != 1 || c.ControlBytes() != before {
						t.Fatalf("radio callbacks woke a quiet tunnel: %+v", state)
					}
					tun.in <- dns
					synctest.Wait()
				}
				if state.Phase != "online" || opens != 2 || len(sent) != 1 || !bytes.Equal(<-sent, dns) {
					t.Fatalf("the next question should wake the tunnel once: %+v", state)
				}
			})
		})
	}
}

// Android can remove the first network before delivering the capabilities
// of the next. In particular a DNS question can arrive inside this gap.
func TestRadioGapHoldsOnlyFreshUnsentTraffic(t *testing.T) {
	for _, mode := range []string{"offline", "lost-quic", "return", "expired", "revoked", "long-offline"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := testDirectory(t)
				tun := &quietTun{in: make(chan []byte), closed: make(chan struct{})}
				makeLink := func() *scriptedLink {
					return &scriptedLink{in: make(chan []byte, 8), sent: make(chan []byte, 8), closed: make(chan struct{})}
				}
				first, second := makeLink(), makeLink()
				allow := make(chan struct{})
				var opens int
				open := func(ctx context.Context, _ Path, n int64) (Link, error) {
					opens++
					if n == 1 {
						return first, nil
					}
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-allow:
						return second, nil
					}
				}
				var state Status
				c, err := start(tun, open, d, func(s Status) { state = s }, defaults)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				selectNetwork := func(n int64) {
					t.Helper()
					if err := c.Networks(n, 0); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
				}
				selectNetwork(1)
				if state.Phase != "online" || state.Network != 1 {
					t.Fatalf("initial connection: %+v", state)
				}
				if mode == "lost-quic" || mode == "return" {
					selectNetwork(2) // the old QUIC socket is still open
				} else {
					selectNetwork(0)
				}
				before := c.ControlBytes()
				if mode == "long-offline" {
					time.Sleep(queuedLifetime + time.Second)
				}
				dns := UDP(ClientIP, DNS[0], 40101, 53, DNSQuestion(81))
				data := UDP(ClientIP, netip.MustParseAddr("93.184.216.34"), 40102, 443, []byte{42})
				tun.in <- dns
				tun.in <- data
				synctest.Wait()
				time.Sleep(700 * time.Millisecond)
				synctest.Wait()
				if len(first.sent) != 0 || len(second.sent) != 0 || c.ControlBytes() != before {
					t.Fatal("sent traffic on an unavailable or unverified network")
				}
				if state.Phase == "offline" && opens != 1 {
					t.Fatal("a packet started a radio while offline")
				}
				switch mode {
				case "expired":
					time.Sleep(queuedLifetime)
				case "revoked":
					d.Revision++
					paths := d.Paths
					d.Paths = nil
					if err := c.Configure(d); err != nil {
						t.Fatal(err)
					}
					d.Revision++
					d.Paths = paths
					if err := c.Configure(d); err != nil {
						t.Fatal(err)
					}
				case "return":
					selectNetwork(1)
				}
				close(allow)
				target, network := second, int64(2)
				if mode == "return" {
					target, network = first, 1
				}
				selectNetwork(network)
				if state.Phase != "online" || state.Network != network {
					t.Fatalf("network did not recover: %+v", state)
				}
				if mode == "expired" || mode == "revoked" || mode == "long-offline" {
					if len(target.sent) != 0 || (mode == "expired" && state.QueueDrops != 2) {
						t.Fatalf("stale traffic or wrong expiry count: %+v", state)
					}
					return
				}
				if len(target.sent) != 2 || !bytes.Equal(<-target.sent, dns) || !bytes.Equal(<-target.sent, data) {
					t.Fatalf("unsent DNS and UDP must cross the gap once, in order: %+v", state)
				}
			})
		})
	}
}
