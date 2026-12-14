package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"exit.host/pilot"
	"exit.host/pilot/internal/pki"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// A second independent userspace IP stack acts as the Android TUN in CI.
type host struct {
	s      *stack.Stack
	nic    *channel.Endpoint
	ctx    context.Context
	cancel context.CancelFunc
	once   sync.Once
}

func newHost(t testing.TB) *host {
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol}})
	nic := channel.New(512, pilot.MTU, "")
	if e := s.CreateNIC(1, nic); e != nil {
		t.Fatal(e)
	}
	addr := tcpip.AddrFrom4(pilot.ClientIP.As4())
	if e := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: addr.WithPrefix()}, stack.AddressProperties{}); e != nil {
		t.Fatal(e)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	ctx, cancel := context.WithCancel(context.Background())
	h := &host{s: s, nic: nic, ctx: ctx, cancel: cancel}
	t.Cleanup(func() { _ = h.Close() })
	return h
}

func (h *host) Read(b []byte) (int, error) {
	pkt := h.nic.ReadContext(h.ctx)
	if pkt == nil {
		return 0, net.ErrClosed
	}
	v := pkt.ToView()
	defer v.Release()
	pkt.DecRef()
	return copy(b, v.AsSlice()), nil
}
func (h *host) Write(b []byte) (int, error) {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(bytes.Clone(b))})
	h.nic.InjectInbound(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()
	return len(b), nil
}
func (h *host) Close() error {
	h.once.Do(func() { h.cancel(); h.s.Destroy(); h.nic.Close() })
	return nil
}

func address(ip netip.Addr, port uint16) tcpip.FullAddress {
	return tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ip.As4()), Port: port}
}

func TestTCPFlowAndDNSAcrossPathLoss(t *testing.T) {
	l := buildLab(t, answer)
	f, err := NewForwarder(l.h)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Close)
	var upstreams atomic.Int64
	// No external traffic. Only the final dial to a fixture destination is
	// substituted. The inner TCP sequence space, congestion control, DNS and
	// both outer transports operate on real packets.
	f.dial = func(_ context.Context, network, dst string) (net.Conn, error) {
		if network != "tcp" || dst != "93.184.216.34:443" {
			return nil, net.ErrClosed
		}
		upstreams.Add(1)
		a, b := net.Pipe()
		go func() { defer b.Close(); _, _ = io.Copy(b, b) }()
		return a, nil
	}
	h := newHost(t)
	c, events := l.start(t, h, nil)
	if first := waitFor(t, events, "online"); first.Protocol != pilot.Masque {
		t.Fatalf("first: %+v", first)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	checkDNS := func(tcpMode bool) {
		t.Helper()
		addr := address(pilot.DNS[0], 53)
		var conn net.Conn
		var err error
		if tcpMode {
			conn, err = gonet.DialContextTCP(ctx, h.s, addr, ipv4.ProtocolNumber)
		} else {
			conn, err = gonet.DialUDP(h.s, nil, &addr, ipv4.ProtocolNumber)
		}
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		q := pilot.DNSQuestion(392)
		if tcpMode {
			q = append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)
		}
		if _, err = conn.Write(q); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 2048)
		var n int
		if tcpMode {
			if _, err = io.ReadFull(conn, buf[:2]); err != nil {
				t.Fatal(err)
			}
			n = int(binary.BigEndian.Uint16(buf))
			if n > len(buf) {
				t.Fatal("oversized DNS reply")
			}
			_, err = io.ReadFull(conn, buf[:n])
		} else {
			n, err = conn.Read(buf)
		}
		if err != nil || !pilot.ValidDNSAnswer(buf[:n], 392) {
			t.Fatalf("DNS over TCP=%v: %v, %d bytes", tcpMode, err, n)
		}
	}
	checkDNS(false)
	checkDNS(true)
	conn, err := gonet.DialContextTCP(ctx, h.s, address(netip.MustParseAddr("93.184.216.34"), 443), ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	transfer := func(n int) {
		t.Helper()
		_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
		b := make([]byte, n)
		rand.Read(b)
		got := make([]byte, n)
		wrote := make(chan error, 1)
		go func() { _, err := io.Copy(conn, bytes.NewReader(b)); wrote <- err }()
		if read, err := io.ReadFull(conn, got); err != nil {
			for len(events) > 0 {
				t.Logf("transition before read failure: %+v", <-events)
			}
			t.Fatalf("read %d of %d: %v", read, n, err)
		}
		if err := <-wrote; err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(b, got) {
			t.Fatal("stream corruption")
		}
	}
	transfer(128 << 10)
	if err := c.Networks(2, 1); err != nil {
		t.Fatal(err)
	}
	transfer(64 << 10)
	after := waitFor(t, events, "online")
	if after.Network != 2 {
		t.Fatalf("expected new network: %+v", after)
	}
	l.listener.StopUDP()
	start := time.Now()
	transfer(128 << 10)
	elapsed := time.Since(start)
	s := waitFor(t, events, "online")
	t.Logf("recovery setup %d ms, queued %d, overflow %d, failed writes %d", s.HandoverMS, s.Queued, s.QueueDrops, s.WriteErrors)
	if s.Protocol != pilot.WebSocket || upstreams.Load() != 1 {
		t.Fatalf("flow split: %+v, upstreams %d", s, upstreams.Load())
	}
	checkDNS(false)
	checkDNS(true)
	t.Logf("320 KiB echo, single inner TCP, DNS on UDP and TCP, recovery + final 128 KiB echo %s", elapsed)
}

func TestDestinationBounds(t *testing.T) {
	f := Forwarder{local: map[netip.Addr]bool{netip.MustParseAddr("8.8.8.8"): true}}
	for _, s := range []string{"127.0.0.1:80", "169.254.169.254:80", "10.0.0.1:443", "100.64.1.1:80", "192.168.10.1:80",
		"0.0.0.0:80", "224.0.0.1:8080", "198.18.1.1:53", "8.8.8.8:443", "1.1.1.1:25", "1.1.1.1:53", "10.76.0.53:445", "[::1]:443"} {
		if f.allowed(netip.MustParseAddrPort(s)) {
			t.Errorf("allowed %s", s)
		}
	}
	for _, s := range []string{"93.184.216.34:443", "10.76.0.53:53", "10.76.0.54:53"} {
		if !f.allowed(netip.MustParseAddrPort(s)) {
			t.Errorf("rejected %s", s)
		}
	}
}

func TestScopedEchoNeverUsesAnUpstream(t *testing.T) {
	l := buildLab(t, answer)
	f, err := NewForwarder(l.h)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Close)
	var external atomic.Bool
	f.dial = func(context.Context, string, string) (net.Conn, error) {
		external.Store(true)
		return nil, net.ErrClosed
	}
	h := newHost(t)
	client, events := l.start(t, h, nil)
	waitFor(t, events, "online")
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
	defer cancel()
	conn, err := gonet.DialContextTCP(ctx, h.s, address(diagnostic.Addr(), diagnostic.Port()), ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err = conn.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		t.Fatal(err)
	}
	echo := func() {
		payload := make([]byte, 1024)
		rand.Read(payload)
		if _, err := conn.Write(payload); err != nil {
			t.Fatal(err)
		}
		out := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, out); err != nil || !bytes.Equal(out, payload) {
			t.Fatalf("invalid echo: %v", err)
		}
	}
	echo()
	anchor := l.h.active.Load()
	for _, network := range []int64{2, 1, 3} {
		if err := client.Networks(network, 0); err != nil {
			t.Fatal(err)
		}
		s := waitFor(t, events, "online")
		if s.Network != network {
			t.Fatalf("old physical network retained: %+v", s)
		}
		if network != 3 && (s.Migrations == 0 || l.h.active.Load() != anchor) {
			t.Fatal("lost authenticated QUIC session")
		}
		echo()
	}
	if external.Load() {
		t.Fatal("diagnostic packet escaped the gateway")
	}
	if f.allowed(netip.MustParseAddrPort("10.76.0.7:443")) {
		t.Fatal("other diagnostic port accepted")
	}
}

func TestSustainedSlowPathUsesVerifiedAlternative(t *testing.T) {
	testSustainedSlowPath(t, 0)
}

func TestSustainedSlowPathWithUnresponsiveFirstPort(t *testing.T) {
	testSustainedSlowPath(t, 1)
}

func TestSustainedSlowPathThroughSecondIngress(t *testing.T) {
	testSustainedSlowPath(t, 2)
}

func testSustainedSlowPath(t *testing.T, stalledPorts int32) {
	l := buildLab(t, answer)
	server := l.d.Paths[0].Address
	var stalled atomic.Int32
	// Each stalled port accepts TCP but never answers the TLS client hello.
	for i := int32(0); i < stalledPorts; i++ {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			stalled.Add(1)
			_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			_, _ = io.Copy(io.Discard, conn)
		}()
		if i == 0 {
			slow := l.d.Paths[1]
			slow.ID = "stalled"
			l.d.Paths = []pilot.Path{l.d.Paths[0], slow, l.d.Paths[1]}
		}
		l.d.Paths[i+1].Address = listener.Addr().(*net.TCPAddr).AddrPort()
	}
	wantPath, wantOwner := "tls", ""
	if stalledPorts == 2 {
		// The direct UDP path is slow and both direct TCP paths stall.
		// Only the approved entry can reach the same owner over TLS.
		identity, err := pki.NewIdentity("entry.example.org")
		if err != nil {
			t.Fatal(err)
		}
		current := func() (time.Time, error) { return time.Now().Add(time.Hour), nil }
		l.h.Continuity = &Continuity{pair: "tls/entry", current: current}
		entry := NewHub(answer)
		device := sha256.Sum256(l.device.Leaf.RawSubjectPublicKeyInfo)
		listener := labListener(t, pilot.DeviceTLS(identity, device), entry)
		addr := netip.MustParseAddrPort(listener.Addr)
		entry.Continuity = &Continuity{pair: "tls/entry", target: server, localPort: addr.Port(), current: current}
		l.d.Paths = append(l.d.Paths, pilot.Path{ID: "entry", Protocol: pilot.WebSocket, Address: addr, Certificate: identity.Leaf.Raw})
		wantPath, wantOwner = "entry", "tls"
	}
	f, err := NewForwarder(l.h)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Close)
	var upstreams atomic.Int64
	f.dial = func(_ context.Context, network, dst string) (net.Conn, error) {
		upstreams.Add(1)
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			buf := make([]byte, 600)
			for {
				if _, err := io.ReadFull(b, buf); err != nil {
					return
				}
				if _, err := b.Write(buf[:1]); err != nil {
					return
				}
			}
		}()
		return a, nil
	}
	var shaping atomic.Bool
	var delayed atomic.Int64
	l.relayUDP(t, func(downlink bool, n int) bool {
		if shaping.Load() && downlink && n >= 1200 {
			// Model a FIFO bottleneck. Reordering an entire flight past
			// one delayed datagram can instead turn delay into QUIC loss.
			delayed.Add(1)
			time.Sleep(430 * time.Millisecond)
		}
		return false
	})
	h := newHost(t)
	_, events := l.start(t, h, nil)
	if s := waitFor(t, events, "online"); s.Protocol != pilot.Masque {
		t.Fatal("expected QUIC first")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 17*time.Second)
	defer cancel()
	conn, err := gonet.DialContextTCP(ctx, h.s, address(netip.MustParseAddr("93.184.216.34"), 443), ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	start := time.Now()
	var switched bool
	for i := 0; i < 52; i++ {
		if i == 18 {
			shaping.Store(true)
		}
		if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		payload := bytes.Repeat([]byte{byte(i)}, 600)
		if _, err := conn.Write(payload); err != nil {
			t.Fatal(err)
		}
		var result [1]byte
		if _, err := io.ReadFull(conn, result[:]); err != nil || result[0] != byte(i) {
			t.Fatalf("response %d interrupted: %v", i, err)
		}
		if switched {
			if upstreams.Load() != 1 || delayed.Load() < 2 || stalled.Load() != stalledPorts {
				t.Fatal("insufficient evidence for preserved flow")
			}
			t.Logf("repeatable 430 ms shaping, selected %s after %s with one inner TCP connection", wantPath, time.Since(start))
			return
		}
		select {
		case s := <-events:
			if s.Phase != "online" || s.Protocol != pilot.WebSocket || s.Path != wantPath || s.Owner != wantOwner ||
				s.QueueDrops != 0 || time.Since(start) < 8*time.Second {
				t.Fatalf("unexpected event after %d large datagrams: %+v", delayed.Load(), s)
			}
			switched = true
		default:
		}
		time.Sleep(300 * time.Millisecond)
	}
	t.Fatalf("no improvement selected, delayed datagrams %d, stalled TLS ports %d", delayed.Load(), stalled.Load())
}
