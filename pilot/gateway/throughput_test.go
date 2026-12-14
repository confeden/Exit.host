package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"exit.host/pilot"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

// Both userspace TCP stacks, the client and the gateway share the host.
// Measure verified application bytes on one warm stream, without a radio,
// public origin or Android TUN. Never silently benchmark a different path.
func BenchmarkTunnelDownload(b *testing.B) {
	for index, protocol := range []string{pilot.Masque, pilot.WebSocket} {
		b.Run(protocol, func(b *testing.B) {
			l := buildLab(b, answer)
			l.d.Paths = l.d.Paths[index : index+1]
			f, err := newForwarder(l.h, nil)
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(f.Close)
			const size = 1 << 20
			body := make([]byte, size)
			rand.Read(body)
			var dials atomic.Int32
			f.dial = func(_ context.Context, network, dst string) (net.Conn, error) {
				if network != "tcp" || dst != "93.184.216.34:443" || dials.Add(1) != 1 {
					return nil, net.ErrClosed
				}
				a, origin := net.Pipe()
				go func() {
					defer origin.Close()
					var request [1]byte
					for {
						if _, err := io.ReadFull(origin, request[:]); err != nil {
							return
						}
						if _, err := origin.Write(body); err != nil {
							return
						}
					}
				}()
				return a, nil
			}
			h := newHost(b)
			client, events := l.start(b, h, nil)
			if first := waitFor(b, events, "online"); first.Protocol != protocol {
				b.Fatalf("unexpected route: %+v", first)
			}
			ctx, cancel := context.WithTimeout(b.Context(), 10*time.Second)
			defer cancel()
			c, err := gonet.DialContextTCP(ctx, h.s, address(netip.MustParseAddr("93.184.216.34"), 443), ipv4.ProtocolNumber)
			if err != nil {
				b.Fatal(err)
			}
			defer c.Close()
			got := make([]byte, size)
			download := func() {
				if err := c.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
					b.Fatal(err)
				}
				if n, err := c.Write([]byte{1}); n != 1 || err != nil {
					b.Fatalf("request wrote %d bytes: %v", n, err)
				}
				if n, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, body) {
					b.Fatalf("invalid response after %d bytes: %v", n, err)
				}
				select {
				case s := <-events:
					b.Fatalf("route changed: %+v", s)
				default:
				}
			}
			download()
			before := client.ControlBytes()
			b.SetBytes(size)
			b.ReportAllocs()
			for b.Loop() {
				download()
			}
			if dials.Load() != 1 {
				b.Fatalf("upstream dials: %d", dials.Load())
			}
			b.ReportMetric(float64(client.ControlBytes()-before)/float64(b.N), "control-B/op")
		})
	}
}
