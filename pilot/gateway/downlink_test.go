package gateway

import (
	"bytes"
	"context"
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

// Two real inner TCP sockets share an encrypted tunnel. Only large UDP
// replies disappear. A chatty second connection still receives small
// replies, as do the transport and the gateway's short health check.
func TestPartialDownlinkDuringSmallExchanges(t *testing.T) {
	l := buildLab(t, answer)
	var impaired atomic.Bool
	var dropped, forwarded atomic.Int64
	l.relayUDP(t, func(downlink bool, n int) bool {
		if downlink && impaired.Load() {
			if n >= 900 {
				dropped.Add(1)
				return true
			}
			forwarded.Add(1)
		}
		return false
	})
	f, err := NewForwarder(l.h)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Close)
	var upstreams atomic.Int32
	const size = 24789
	f.dial = func(_ context.Context, network, dst string) (net.Conn, error) {
		if network != "tcp" || dst != "93.184.216.34:443" {
			return nil, net.ErrClosed
		}
		upstreams.Add(1)
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			var q [128]byte
			for {
				if _, err := io.ReadFull(b, q[:]); err != nil {
					return
				}
				body := q[:]
				if q[0] != 0 {
					body = bytes.Repeat(q[:1], size)
				}
				if _, err := b.Write(body); err != nil {
					return
				}
			}
		}()
		return a, nil
	}
	h := newHost(t)
	client, events := l.start(t, h, nil)
	if first := waitFor(t, events, "online"); first.Protocol != pilot.Masque {
		t.Fatalf("wrong first path: %+v", first)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	dial := func() net.Conn {
		t.Helper()
		c, err := gonet.DialContextTCP(ctx, h.s, address(netip.MustParseAddr("93.184.216.34"), 443), ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		if err := c.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		return c
	}
	write := func(c net.Conn, id byte) {
		t.Helper()
		if n, err := c.Write(bytes.Repeat([]byte{id}, 128)); n != 128 || err != nil {
			t.Fatalf("request %d, wrote %d bytes: %v", id, n, err)
		}
	}
	read := func(c net.Conn, id byte, length int) {
		t.Helper()
		b := make([]byte, length)
		if n, err := io.ReadFull(c, b); err != nil || !bytes.Equal(b, bytes.Repeat([]byte{id}, length)) {
			t.Fatalf("reply %d, read %d bytes: %v", id, n, err)
		}
	}
	bulk, chat := dial(), dial()
	write(bulk, 1)
	read(bulk, 1, size)
	write(chat, 0)
	read(chat, 0, 128)
	time.Sleep(150 * time.Millisecond)
	overhead := client.ControlBytes()
	impaired.Store(true)
	start := time.Now()
	write(bulk, 2)
	var echoes int
	for {
		write(chat, 0)
		read(chat, 0, 128)
		echoes++
		select {
		case s := <-events:
			if s.Phase != "online" {
				continue
			}
			if s.Protocol != pilot.WebSocket || s.QueueDrops != 0 || time.Since(start) > 6*time.Second {
				t.Fatalf("unexpected recovery after %s: %+v", time.Since(start), s)
			}
			setup := time.Since(start)
			read(bulk, 2, size)
			write(bulk, 3)
			read(bulk, 3, size)
			if upstreams.Load() != 2 || dropped.Load() == 0 || forwarded.Load() == 0 || echoes < 2 {
				t.Fatal("missing evidence of concurrent traffic or socket reuse")
			}
			t.Logf("%d small exchanges, %d large datagrams lost, setup %s, download verified after %s",
				echoes, dropped.Load(), setup, time.Since(start))
			return
		default:
		}
		if time.Since(start) >= 6*time.Second {
			t.Fatalf("bulk reply stalled with %d small echoes, lost %d, passed %d, control bytes %d",
				echoes, dropped.Load(), forwarded.Load(), client.ControlBytes()-overhead)
		}
		time.Sleep(160 * time.Millisecond)
	}
}
