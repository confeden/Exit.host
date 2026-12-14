package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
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

// Keep four existing streams and a burst of lookups live through the gap
// between Android network callbacks. Only the final origin dial is a pipe.
func TestConcurrentTCPAndDNSAcrossRadioGap(t *testing.T) {
	t.Run("confirmed", func(t *testing.T) { testConcurrentGap(t, false) })
	t.Run("unconfirmed", func(t *testing.T) { testConcurrentGap(t, true) })
}

func testConcurrentGap(t *testing.T, loseLastACK bool) {
	const flows, queries = 4, 8
	l := buildLab(t, answer)
	f, err := NewForwarder(l.h)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Close)
	var upstreams atomic.Int32
	f.dial = func(_ context.Context, network, dst string) (net.Conn, error) {
		if network != "tcp" || dst != "93.184.216.34:443" {
			return nil, net.ErrClosed
		}
		upstreams.Add(1)
		in, out := net.Pipe()
		go func() { defer out.Close(); _, _ = io.Copy(out, out) }()
		return in, nil
	}
	// Force the two possible outcomes of cutting the radio just after
	// reading the last echo. Only its final standalone ACK can be lost.
	var lastPort, expected atomic.Uint32
	var payloadSeen atomic.Bool
	observed := make(chan struct{}, 1)
	l.h.Input = func(b []byte) {
		if len(b) >= 40 && b[9] == 6 && uint32(binary.BigEndian.Uint16(b[20:])) == lastPort.Load() {
			ack := binary.BigEndian.Uint32(b[28:])
			payload := len(b) - 20 - int(b[32]>>4)*4
			if payload == 64 {
				expected.Store(ack + 64)
				payloadSeen.Store(true)
			} else if payload == 0 && b[33] == 0x10 && payloadSeen.Load() &&
				ack == expected.Load() && lastPort.Swap(0) != 0 {
				if !loseLastACK {
					f.input(b)
				}
				observed <- struct{}{}
				return
			}
		}
		f.input(b)
	}
	h := newHost(t)
	client, events := l.start(t, h, nil)
	if first := waitFor(t, events, "online"); first.Protocol != pilot.Masque {
		t.Fatalf("expected HTTP/3, got %+v", first)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	var streams [flows]net.Conn
	for i := range streams {
		conn, err := gonet.DialContextTCP(ctx, h.s, address(netip.MustParseAddr("93.184.216.34"), 443), ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		streams[i] = conn
	}
	write := func(conn net.Conn, payload []byte) {
		t.Helper()
		if n, err := conn.Write(payload); err != nil || n != len(payload) {
			t.Fatalf("write %d of %d bytes: %v", n, len(payload), err)
		}
	}
	verify := func(conn net.Conn, payload []byte) {
		t.Helper()
		reply := make([]byte, len(payload))
		n, err := io.ReadFull(conn, reply)
		if err != nil || !bytes.Equal(reply, payload) {
			t.Fatalf("read %d of %d bytes or wrong stream: %v", n, len(payload), err)
		}
	}
	for i, conn := range streams {
		if i == flows-1 {
			lastPort.Store(uint32(conn.LocalAddr().(*net.TCPAddr).Port))
		}
		initial := bytes.Repeat([]byte{byte(i)}, 64)
		write(conn, initial)
		verify(conn, initial)
	}
	if upstreams.Load() != flows {
		t.Fatal("each stream needs its own upstream before the gap")
	}
	select {
	case <-observed:
	case <-time.After(time.Second):
		t.Fatal("did not observe the last TCP acknowledgement")
	}
	if err := client.Networks(0, 0); err != nil {
		t.Fatal(err)
	}
	waitFor(t, events, "offline")
	l.listener.StopUDP()
	var pending [flows][]byte
	for i, conn := range streams {
		pending[i] = make([]byte, 8192)
		rand.Read(pending[i])
		write(conn, pending[i])
	}
	var requests [queries]net.Conn
	for i := range requests {
		dst := address(pilot.DNS[i%len(pilot.DNS)], 53)
		conn, err := gonet.DialUDP(h.s, nil, &dst, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		requests[i] = conn
		write(conn, pilot.DNSQuestion(uint16(100+i)))
	}
	time.Sleep(900 * time.Millisecond)
	start := time.Now()
	if err := client.Networks(2, 0); err != nil {
		t.Fatal(err)
	}
	s := waitFor(t, events, "online")
	online := time.Since(start)
	if s.Network != 2 || s.Protocol != pilot.WebSocket || s.Recoveries != 1 ||
		s.Queued < flows+queries || s.QueueDrops != 0 {
		t.Fatalf("missing queued traffic or invalid recovery: %+v", s)
	}
	for i, conn := range requests {
		var reply [pilot.MTU]byte
		n, err := conn.Read(reply[:])
		if err != nil || !pilot.ValidDNSAnswer(reply[:n], uint16(100+i)) {
			t.Fatalf("query %d: %v, %d bytes", i, err, n)
		}
	}
	dns := time.Since(start)
	for i, conn := range streams {
		verify(conn, pending[i])
	}
	drained := time.Since(start)
	// Check both directions after all buffered writes have drained.
	for i, conn := range streams {
		rand.Read(pending[i])
		write(conn, pending[i])
		verify(conn, pending[i])
	}
	if upstreams.Load() != flows {
		t.Fatalf("unexpected redial, got %d upstreams", upstreams.Load())
	}
	t.Logf("900 ms offline, %d queued, cumulative after callback: online=%v DNS=%v TCP=%v fresh=%v",
		s.Queued, online, dns, drained, time.Since(start))
}
