package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"exit.host/pilot"
	"exit.host/pilot/internal/pki"
	"golang.org/x/net/dns/dnsmessage"
)

func answer(_ context.Context, _ int, q []byte) ([]byte, error) {
	var m dnsmessage.Message
	if err := m.Unpack(q); err != nil || len(m.Questions) != 1 {
		return nil, errDNS
	}
	m.Response = true
	m.Answers = []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 10},
		Body:   &dnsmessage.AResource{A: [4]byte{93, 184, 216, 34}},
	}}
	return m.Pack()
}

type lab struct {
	h              *Hub
	device, server tls.Certificate
	listener       *Listener
	d              pilot.Directory
}

// A port assigned by the kernel for TCP can already be in use for UDP.
// Retry only a loopback fixture's ephemeral allocation, never a fixed
// gateway port, failed session or unrelated bind error.
func ephemeralPair[T any](t testing.TB, open func() (T, error)) T {
	t.Helper()
	const wsaAddrInUse = syscall.Errno(10048)
	for attempt := 1; ; attempt++ {
		pair, err := open()
		if err == nil {
			return pair
		}
		conflict := errors.Is(err, syscall.EADDRINUSE) || (runtime.GOOS == "windows" && errors.Is(err, wsaAddrInUse))
		if !conflict || attempt >= 4 {
			t.Fatal(err)
		}
		t.Logf("ephemeral port collision on attempt %d, requesting another pair", attempt)
	}
}

func labListener(t testing.TB, conf *tls.Config, h *Hub) *Listener {
	t.Helper()
	listener := ephemeralPair(t, func() (*Listener, error) {
		return Listen("127.0.0.1:0", conf, h)
	})
	t.Cleanup(listener.Close)
	return listener
}

func TestEphemeralPortCollision(t *testing.T) {
	busy, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	attempts := 0
	socket := ephemeralPair(t, func() (net.PacketConn, error) {
		attempts++
		if attempts == 1 {
			return net.ListenPacket("udp4", busy.LocalAddr().String())
		}
		return net.ListenPacket("udp4", "127.0.0.1:0")
	})
	defer socket.Close()
	if attempts != 2 || socket.LocalAddr().String() == busy.LocalAddr().String() {
		t.Fatal("expected a fresh allocation after the occupied UDP port")
	}
}

func buildLab(t testing.TB, resolve Resolve) *lab {
	t.Helper()
	server, err := pki.New(true)
	if err != nil {
		t.Fatal(err)
	}
	device, err := pki.New(false)
	if err != nil {
		t.Fatal(err)
	}
	h := NewHub(resolve)
	listener := labListener(t, pilot.DeviceTLS(server, sha256.Sum256(device.Leaf.RawSubjectPublicKeyInfo)), h)
	p := pilot.Path{ID: "quic", Address: netip.MustParseAddrPort(listener.Addr), Protocol: pilot.Masque, Certificate: server.Certificate[0]}
	q := p
	q.ID = "tls"
	q.Protocol = pilot.WebSocket
	d := pilot.Directory{Region: "test", Revision: 1, Tier: "FREE", Expires: time.Now().Add(time.Hour), Paths: []pilot.Path{p, q}}
	return &lab{h, device, server, listener, d}
}

type tunnel struct {
	toClient, fromClient chan []byte
	closed               chan struct{}
	once                 sync.Once
}

func newTun() *tunnel {
	return &tunnel{toClient: make(chan []byte, 10), fromClient: make(chan []byte, 10), closed: make(chan struct{})}
}
func (t *tunnel) Read(b []byte) (int, error) {
	select {
	case v := <-t.toClient:
		return copy(b, v), nil
	case <-t.closed:
		return 0, net.ErrClosed
	}
}
func (t *tunnel) Write(b []byte) (int, error) {
	select {
	case t.fromClient <- bytes.Clone(b):
		return len(b), nil
	case <-t.closed:
		return 0, net.ErrClosed
	}
}
func (t *tunnel) Close() error { t.once.Do(func() { close(t.closed) }); return nil }

func waitFor(t testing.TB, events <-chan pilot.Status, phase string) pilot.Status {
	t.Helper()
	var last pilot.Status
	timeout := time.After(9 * time.Second)
	for {
		select {
		case s := <-events:
			last = s
			if s.Phase == phase {
				return s
			}
		case <-timeout:
			t.Fatalf("waiting for %s; last status %+v", phase, last)
		}
	}
}

func (l *lab) start(t testing.TB, tun io.ReadWriteCloser, bind pilot.BindSocket) (*pilot.Client, chan pilot.Status) {
	t.Helper()
	events := make(chan pilot.Status, 128)
	c, err := pilot.Start(tun, pilot.Dialer{Identity: l.device, Bind: bind}, l.d, func(s pilot.Status) { events <- s })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	waitFor(t, events, "offline")
	if err := c.Networks(1, 0); err != nil {
		t.Fatal(err)
	}
	return c, events
}

func TestRealHandoverAndRevocation(t *testing.T) {
	var primary, backup atomic.Int64
	l := buildLab(t, func(ctx context.Context, i int, q []byte) ([]byte, error) {
		if i == 0 {
			primary.Add(1)
			return nil, errDNS
		}
		backup.Add(1)
		return answer(ctx, i, q)
	})
	dst := netip.MustParseAddr("93.184.216.34")
	l.h.Input = func(b []byte) {
		if body := pilot.UDPBody(b, 3456, 8080); body != nil {
			l.h.Output(pilot.UDP(dst, pilot.ClientIP, 8080, 3456, body))
		}
	}
	tun := newTun()
	c, events := l.start(t, tun, nil)
	first := waitFor(t, events, "online")
	if first.Protocol != pilot.Masque || first.PublicPath || primary.Load() == 0 || backup.Load() == 0 {
		t.Fatalf("first: %+v, DNS calls %d %d", first, primary.Load(), backup.Load())
	}
	echo := func() {
		body := []byte("inner traffic")
		tun.toClient <- pilot.UDP(pilot.ClientIP, dst, 3456, 8080, body)
		select {
		case b := <-tun.fromClient:
			if !bytes.Equal(pilot.UDPBody(b, 8080, 3456), body) {
				t.Fatal("unexpected tunneled payload")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("no tunneled traffic")
		}
	}
	echo()
	anchor := l.h.active.Load()
	if err := c.Networks(2, 1); err != nil {
		t.Fatal(err)
	}
	waitFor(t, events, "handover")
	second := waitFor(t, events, "online")
	if second.Network != 2 || second.Recoveries != 1 || second.Migrations != 1 || anchor != l.h.active.Load() {
		t.Fatalf("handover: %+v", second)
	}
	echo()
	if err := c.Networks(1, 2); err != nil {
		t.Fatal(err)
	}
	back := waitFor(t, events, "online")
	if back.Network != 1 || back.Migrations != 2 || anchor != l.h.active.Load() {
		t.Fatalf("return migration: %+v", back)
	}
	echo()
	l.listener.StopUDP()
	// A silent peer is detected on demand even if the close frame is lost.
	tun.toClient <- pilot.UDP(pilot.ClientIP, dst, 3456, 9090, []byte("trigger"))
	third := waitFor(t, events, "online")
	if third.Protocol != pilot.WebSocket {
		t.Fatalf("UDP fallback: %+v", third)
	}
	t.Logf("live TLS and QUIC over loopback, make-before-break %d ms, fallback setup %d ms", second.HandoverMS, third.HandoverMS)
	echo()
	d := l.d
	d.Revision++
	d.Paths = nil
	if err := c.Configure(d); err != nil {
		t.Fatal(err)
	}
	waitFor(t, events, "revoked")
	if err := c.Configure(l.d); err == nil {
		t.Fatal("rollback accepted")
	}
	if err := c.Networks(0, 0); err != nil {
		t.Fatal(err)
	}
	select {
	case <-tun.closed:
		t.Fatal("guard removed during revocation")
	default:
	}
}

// Keep every client end open, as if a radio vanished without delivering FIN.
// The replacement must retire its predecessor even when the old peer is silent.
func TestSupersededWebSocketsReleaseSlots(t *testing.T) {
	l := buildLab(t, answer)
	dialer := pilot.Dialer{Identity: l.device}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	for i := 0; i < cap(l.h.slots)*2; i++ {
		link, err := dialer.Open(ctx, l.d.Paths[1], 1)
		if err != nil {
			t.Fatalf("opening replacement %d: %v", i, err)
		}
		defer link.Close()
		stop := context.AfterFunc(ctx, func() { _ = link.Close() })
		for _, kind := range []byte{pilot.Check, 0, pilot.Activate} {
			var request []byte
			switch kind {
			case pilot.Check:
				body := make([]byte, pilot.MTU-28)
				body[0] = kind
				request = pilot.Control(body, false)
			case pilot.Activate:
				body := make([]byte, 1+pilot.TokenLength)
				body[0] = kind
				request = pilot.Control(body, false)
			default:
				request = pilot.DNSProbePacket(pilot.DNS[0], pilot.DNSQuestion(16), false)
			}
			if err := link.Write(request); err != nil {
				t.Fatal(err)
			}
			var buf [pilot.MTU]byte
			if _, err := link.Read(buf[:]); err != nil {
				t.Fatal(err)
			}
		}
		stop()
		deadline := time.Now().Add(time.Second)
		for len(l.h.slots) > 1 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if len(l.h.slots) != 1 || l.h.active.Load() == nil {
			t.Fatalf("replacement %d left %d slots occupied", i, len(l.h.slots))
		}
	}
}

func TestOfflineExpiryAndRecoveryKeepGuard(t *testing.T) {
	l := buildLab(t, answer)
	tun := newTun()
	c, events := l.start(t, tun, nil)
	waitFor(t, events, "online")
	if err := c.Networks(0, 0); err != nil {
		t.Fatal(err)
	}
	waitFor(t, events, "offline")
	if err := c.Networks(2, 0); err != nil {
		t.Fatal(err)
	}
	s := waitFor(t, events, "online")
	if s.Network != 2 || s.Recoveries != 1 {
		t.Fatalf("no automatic recovery: %+v", s)
	}
	d := l.d
	d.Revision++
	d.Expires = time.Now().Add(300 * time.Millisecond)
	if err := c.Configure(d); err != nil {
		t.Fatal(err)
	}
	waitFor(t, events, "revoked")
	if err := c.Networks(3, 0); err != nil {
		t.Fatal(err)
	}
	if s := waitFor(t, events, "revoked"); s.Network != 0 {
		t.Fatal("expired route retained")
	}
	select {
	case <-tun.closed:
		t.Fatal("guard removed at expiry")
	default:
	}
	d.Revision++
	d.Expires = time.Now().Add(time.Hour)
	if err := c.Configure(d); err != nil {
		t.Fatal(err)
	}
	if s := waitFor(t, events, "online"); s.Network != 3 {
		t.Fatalf("unexpected recovery: %+v", s)
	}
}

func TestNamedGatewayBothProtocols(t *testing.T) {
	l := buildLab(t, answer)
	named, err := pki.NewIdentity("eu-pilot.example.org")
	if err != nil {
		t.Fatal(err)
	}
	listener := labListener(t, pilot.DeviceTLS(named, sha256.Sum256(l.device.Leaf.RawSubjectPublicKeyInfo)), l.h)
	for _, p := range l.d.Paths {
		p.Address = netip.MustParseAddrPort(listener.Addr)
		p.Certificate = named.Leaf.Raw
		d := l.d
		d.Paths = []pilot.Path{p}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		stage := pilot.ProbeStage(ctx, pilot.Dialer{Identity: l.device}.WithDiscovery(), d, 1)
		cancel()
		if stage != "ok" || l.h.active.Load() != nil {
			t.Fatalf("%s preflight: %s", p.Protocol, stage)
		}
	}
}

func TestBothTransportsRequireBothIdentities(t *testing.T) {
	l := buildLab(t, answer)
	wrong, _ := pki.New(false)
	foreign, _ := pki.New(true)
	for _, p := range l.d.Paths {
		for _, test := range []string{"device", "server", "protect"} {
			t.Run(p.Protocol+"-"+test, func(t *testing.T) {
				q := p
				d := pilot.Dialer{Identity: l.device}
				if test == "device" {
					d.Identity = wrong
				}
				if test == "server" {
					q.Certificate = foreign.Certificate[0]
				}
				if test == "protect" {
					d.Bind = func(int, int64) error { return errors.New("protection denied") }
				}
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				conn, err := d.Open(ctx, q, 1)
				if err == nil {
					_ = conn.Close()
					t.Fatal("untrusted path admitted")
				}
			})
		}
	}
}

// Relay encrypted UDP packets without looking inside them. Dropping traffic
// here leaves every socket open and gives the client no disconnect event.
func TestSilentDropAndIdleBudget(t *testing.T) {
	testDrop(t, false)
}

func TestSmallPacketsSurviveButPayloadStalls(t *testing.T) {
	testDrop(t, true)
}

func TestSilentDropAfterMigration(t *testing.T) {
	l := buildLab(t, answer)
	tun := newTun()
	c, events := l.start(t, tun, nil)
	if s := waitFor(t, events, "online"); s.Protocol != pilot.Masque {
		t.Fatalf("first: %+v", s)
	}
	if err := c.Networks(2, 1); err != nil {
		t.Fatal(err)
	}
	if s := waitFor(t, events, "online"); s.Network != 2 || s.Migrations != 1 {
		t.Fatalf("migration failed: %+v", s)
	}
	// Withhold only the migrated session's responses. QUIC stays open
	// and the same gateway can verify a replacement TLS connection.
	old := l.h.active.Load()
	old.mu.Lock()
	defer old.mu.Unlock()
	tun.toClient <- pilot.UDP(pilot.ClientIP, netip.MustParseAddr("93.184.216.34"), 3000, 443, []byte("demand"))
	s := waitFor(t, events, "online")
	if s.Protocol != pilot.WebSocket || s.Network != 2 || s.HandoverMS < 1900 || s.HandoverMS > 2700 {
		t.Fatalf("expected two fast-path timeouts after migration: %+v", s)
	}
	t.Logf("loss after migration: %d ms", s.HandoverMS)
}

// A cellular callback can arrive only after Wi-Fi has already failed both
// health checks. The old QUIC session is still authenticated at the hub.
func TestLateRadioAfterSilentLoss(t *testing.T) {
	for _, mode := range []string{"resume", "retired", "revoked"} {
		t.Run(mode, func(t *testing.T) {
			l := buildLab(t, answer)
			var down atomic.Bool
			var newSockets atomic.Int32
			l.h.Input = func(packet []byte) {
				if q := pilot.UDPBody(packet, 4242, 53); q != nil {
					if a, err := answer(context.Background(), 1, q); err == nil {
						l.h.Output(pilot.UDP(pilot.DNS[1], pilot.ClientIP, 53, 4242, a))
					}
				}
			}
			tun := newTun()
			c, events := l.start(t, tun, func(_ int, n int64) error {
				if n == 1 && down.Load() {
					return errors.New("old network unavailable")
				}
				if n == 2 {
					newSockets.Add(1)
				}
				return nil
			})
			if first := waitFor(t, events, "online"); first.Protocol != pilot.Masque {
				t.Fatalf("first: %+v", first)
			}
			owner := l.h.active.Load()
			owner.mu.Lock()
			unlock := sync.OnceFunc(owner.mu.Unlock)
			defer unlock()
			down.Store(true)
			tun.toClient <- pilot.UDP(pilot.ClientIP, netip.MustParseAddr("93.184.216.34"), 3444, 443, []byte("first"))
			waitFor(t, events, "connecting")
			if mode == "revoked" {
				d := l.d
				d.Revision++
				d.Paths = nil
				if err := c.Configure(d); err != nil {
					t.Fatal(err)
				}
				waitFor(t, events, "revoked")
			} else if mode == "retired" {
				time.Sleep(2600 * time.Millisecond)
			}
			unlock()
			tun.toClient <- pilot.UDP(pilot.ClientIP, pilot.DNS[1], 4242, 53, pilot.DNSQuestion(315))
			if err := c.Networks(2, 1); err != nil {
				t.Fatal(err)
			}
			if mode == "revoked" {
				waitFor(t, events, "revoked")
				if newSockets.Load() != 0 {
					t.Fatal("revoked session attempted migration")
				}
				return
			}
			online := waitFor(t, events, "online")
			same := l.h.active.Load() == owner
			if online.Network != 2 || online.Recoveries != 1 || online.QueueDrops != 0 ||
				same != (mode == "resume") || (online.Migrations == 1) != same || (same && newSockets.Load() != 1) {
				t.Fatalf("same owner=%v sockets=%d state=%+v", same, newSockets.Load(), online)
			}
			select {
			case packet := <-tun.fromClient:
				if !pilot.ValidDNSAnswer(pilot.UDPBody(packet, 53, 4242), 315) {
					t.Fatal("queued DNS corrupted")
				}
			case <-time.After(time.Second):
				t.Fatal("queued DNS lost")
			}
		})
	}
}

// Relay opaque datagrams on loopback. Tests can delay or discard by
// direction and size without changing the product or the OS network.
func (l *lab) relayUDP(t *testing.T, drop func(downlink bool, size int) bool) {
	t.Helper()
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = relay.Close() })
	server := l.d.Paths[0].Address
	l.d.Paths[0].Address = relay.LocalAddr().(*net.UDPAddr).AddrPort()
	go func() {
		var peer netip.AddrPort
		buf := make([]byte, 65535)
		for {
			n, source, err := relay.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if drop(source == server, n) {
				continue
			}
			dst := server
			if source == server {
				dst = peer
			} else {
				peer = source
			}
			if dst.IsValid() {
				if _, err := relay.WriteToUDPAddrPort(buf[:n], dst); err != nil {
					return
				}
			}
		}
	}()
}

func testDrop(t *testing.T, largeOnly bool) {
	l := buildLab(t, answer)
	var blackhole atomic.Bool
	var wire atomic.Int64
	l.relayUDP(t, func(_ bool, n int) bool {
		wire.Add(int64(n))
		return blackhole.Load() && (!largeOnly || n >= 900)
	})
	tun := newTun()
	c, events := l.start(t, tun, nil)
	if s := waitFor(t, events, "online"); s.Protocol != pilot.Masque {
		t.Fatalf("first: %+v", s)
	}
	// Wait past initial path MTU discovery and ACKs before sampling.
	if !largeOnly {
		time.Sleep(1200 * time.Millisecond)
		wireStart, innerStart := wire.Load(), c.ControlBytes()
		time.Sleep(2 * time.Second)
		if got := c.ControlBytes() - innerStart; got != 0 {
			t.Fatalf("idle health traffic: %d", got)
		}
		t.Logf("quiet 2s: %d inner health bytes, %d outer UDP payload bytes", c.ControlBytes()-innerStart, wire.Load()-wireStart)
	}
	blackhole.Store(true)
	start := time.Now()
	data := []byte("synthetic demand")
	if largeOnly {
		data = make([]byte, 1180)
	}
	tun.toClient <- pilot.UDP(pilot.ClientIP, netip.MustParseAddr("93.184.216.34"), 3000, 443, data)
	s := waitFor(t, events, "online")
	elapsed := time.Since(start)
	if s.Protocol != pilot.WebSocket || elapsed > 6*time.Second {
		t.Fatalf("silent drop: status %+v elapsed %s", s, elapsed)
	}
	// On the fast loopback path allow 850 ms of quiet and two 550 ms
	// unanswered probes. Check the user-observed time against the report.
	if s.HandoverMS < 1900 || elapsed-time.Duration(s.HandoverMS)*time.Millisecond > 300*time.Millisecond {
		t.Fatalf("detection excluded from recovery %d, elapsed %s", s.HandoverMS, elapsed)
	}
	t.Logf("UDP loss (large only=%t) to authenticated TCP, including detection: %s", largeOnly, elapsed)
}

func TestActiveDNSLossDespiteOtherTraffic(t *testing.T) {
	l := buildLab(t, answer)
	tun := newTun()
	// All startup checks pass, but DNS stops working in the forwarding plane.
	l.h.Input = func(b []byte) {
		if data := pilot.UDPBody(b, 4000, 443); data != nil {
			l.h.Output(pilot.UDP(netip.MustParseAddr("93.184.216.34"), pilot.ClientIP, 443, 4000, data))
		}
	}
	_, events := l.start(t, tun, nil)
	if s := waitFor(t, events, "online"); s.Protocol != pilot.Masque {
		t.Fatalf("first: %+v", s)
	}
	tun.toClient <- pilot.UDP(pilot.ClientIP, pilot.DNS[0], 50000, 53, pilot.DNSQuestion(88))
	for range 4 {
		time.Sleep(700 * time.Millisecond)
		tun.toClient <- pilot.UDP(pilot.ClientIP, netip.MustParseAddr("93.184.216.34"), 4000, 443, []byte("alive"))
		select {
		case <-tun.fromClient:
		case <-time.After(time.Second):
			t.Fatal("unrelated flow was not working")
		}
	}
	if s := waitFor(t, events, "online"); s.Protocol != pilot.WebSocket || s.HandoverMS < 4300 {
		t.Fatalf("DNS did not recover: %+v", s)
	}
}

func TestMissingDNSReplyRecoveredForOriginalSocket(t *testing.T) {
	l := buildLab(t, answer)
	tun := newTun()
	var drops, retries atomic.Int32
	l.h.Input = func(b []byte) {
		q := pilot.UDPBody(b, 43017, 53)
		_, dst, ok := pilot.IPv4(b)
		if !ok || q == nil {
			return
		}
		if dst == pilot.DNS[0] {
			drops.Add(1)
			return
		}
		if dst == pilot.DNS[1] {
			retries.Add(1)
			a, err := answer(context.Background(), 1, q)
			if err == nil {
				l.h.Output(pilot.UDP(dst, pilot.ClientIP, 53, 43017, a))
			}
		}
	}
	_, events := l.start(t, tun, nil)
	waitFor(t, events, "online")
	original := l.h.active.Load()
	start := time.Now()
	tun.toClient <- pilot.UDP(pilot.ClientIP, pilot.DNS[0], 43017, 53, pilot.DNSQuestion(71))
	select {
	case b := <-tun.fromClient:
		src, dst, ok := pilot.IPv4(b)
		if !ok || src != pilot.DNS[0] || dst != pilot.ClientIP ||
			!pilot.ValidDNSAnswer(pilot.UDPBody(b, 53, 43017), 71) {
			t.Fatal("late resolver reply did not reach the original socket")
		}
		if drops.Load() != 1 || retries.Load() != 1 || l.h.active.Load() != original {
			t.Fatal("expected a single alternate request on the original connection")
		}
		t.Logf("lost primary query to valid alternate reply: %s", time.Since(start))
	case <-time.After(4 * time.Second):
		t.Fatal("application never saw the DNS answer")
	}
}

// DNS clients commonly send multiple questions at once, sometimes sharing a
// source port. A missing reply for one must not hide another failed request.
func TestConcurrentDNSFailover(t *testing.T) {
	l := buildLab(t, answer)
	tun := newTun()
	var retries atomic.Int32
	l.h.Input = func(b []byte) {
		_, dst, ok := pilot.IPv4(b)
		q := pilot.UDPBody(b, 43017, 53)
		if !ok || q == nil || dst != pilot.DNS[1] {
			return
		}
		retries.Add(1)
		a, err := answer(context.Background(), 1, q)
		if err == nil {
			l.h.Output(pilot.UDP(dst, pilot.ClientIP, 53, 43017, a))
		}
	}
	_, events := l.start(t, tun, nil)
	waitFor(t, events, "online")
	original := l.h.active.Load()
	wanted := map[uint16]bool{101: true, 102: true, 103: true, 104: true}
	for _, id := range []uint16{101, 102, 101, 103, 104} {
		tun.toClient <- pilot.UDP(pilot.ClientIP, pilot.DNS[0], 43017, 53, pilot.DNSQuestion(id))
	}
	deadline := time.After(3 * time.Second)
	for len(wanted) > 0 {
		select {
		case b := <-tun.fromClient:
			src, _, ok := pilot.IPv4(b)
			body := pilot.UDPBody(b, 53, 43017)
			if !ok || src != pilot.DNS[0] || len(body) < 12 {
				t.Fatal("invalid DNS reply")
			}
			id := uint16(body[0])<<8 | uint16(body[1])
			if !wanted[id] || !pilot.ValidDNSAnswer(body, id) {
				t.Fatal("duplicate or misdirected DNS reply")
			}
			delete(wanted, id)
		case <-deadline:
			t.Fatalf("%d concurrent DNS transactions were lost", len(wanted))
		}
	}
	if retries.Load() != 4 || l.h.active.Load() != original {
		t.Fatal("redundant query or unnecessary transport switch")
	}
}

func TestPendingDNSCrossesTransportLoss(t *testing.T) {
	l := buildLab(t, answer)
	tun := newTun()
	received := make(chan struct{}, 1)
	l.h.Input = func(b []byte) {
		_, dst, ok := pilot.IPv4(b)
		q := pilot.UDPBody(b, 42101, 53)
		if !ok || q == nil {
			return
		}
		if dst == pilot.DNS[0] {
			received <- struct{}{}
			return
		}
		a, err := answer(context.Background(), 1, q)
		if err == nil {
			l.h.Output(pilot.UDP(dst, pilot.ClientIP, 53, 42101, a))
		}
	}
	_, events := l.start(t, tun, nil)
	if s := waitFor(t, events, "online"); s.Protocol != pilot.Masque {
		t.Fatal("QUIC did not win the first race")
	}
	tun.toClient <- pilot.UDP(pilot.ClientIP, pilot.DNS[0], 42101, 53, pilot.DNSQuestion(521))
	select {
	case <-received:
	case <-time.After(time.Second):
		t.Fatal("original query missing")
	}
	l.listener.StopUDP()
	if s := waitFor(t, events, "online"); s.Protocol != pilot.WebSocket {
		t.Fatal("TCP fallback missing")
	}
	select {
	case b := <-tun.fromClient:
		src, _, ok := pilot.IPv4(b)
		if !ok || src != pilot.DNS[0] || !pilot.ValidDNSAnswer(pilot.UDPBody(b, 53, 42101), 521) {
			t.Fatal("unmatched answer on replacement transport")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a transport switch abandoned a live DNS transaction")
	}
}

func TestDNSAcrossSimulatedRadioGap(t *testing.T) {
	testDNSAcrossGap(t, true)
}

func TestQUICSurvivesBriefRadioCallbackGap(t *testing.T) {
	testDNSAcrossGap(t, false)
}

func testDNSAcrossGap(t *testing.T, stopUDP bool) {
	l := buildLab(t, answer)
	tun := newTun()
	var seen atomic.Int32
	l.h.Input = func(b []byte) {
		_, dst, ok := pilot.IPv4(b)
		q := pilot.UDPBody(b, 42301, 53)
		if !ok || q == nil || dst != pilot.DNS[0] {
			return
		}
		seen.Add(1)
		if a, err := answer(context.Background(), 0, q); err == nil {
			l.h.Output(pilot.UDP(dst, pilot.ClientIP, 53, 42301, a))
		}
	}
	c, events := l.start(t, tun, nil)
	if s := waitFor(t, events, "online"); s.Protocol != pilot.Masque {
		t.Fatal("expected a live QUIC session")
	}
	owner := l.h.active.Load()
	if owner == nil {
		t.Fatal("no active gateway session")
	}
	if err := c.Networks(0, 0); err != nil {
		t.Fatal(err)
	}
	waitFor(t, events, "offline")
	// No network is eligible for the full quiet interval. With UDP still
	// available the original connection can be validated on the new radio.
	if stopUDP {
		l.listener.StopUDP()
	}
	before := c.ControlBytes()
	tun.toClient <- pilot.UDP(pilot.ClientIP, pilot.DNS[0], 42301, 53, pilot.DNSQuestion(587))
	time.Sleep(900 * time.Millisecond)
	if seen.Load() != 0 || c.ControlBytes() != before {
		t.Fatal("client sent a query or a probe while both radios were absent")
	}
	start := time.Now()
	if err := c.Networks(2, 0); err != nil {
		t.Fatal(err)
	}
	s := waitFor(t, events, "online")
	if s.Network != 2 || s.Queued != 1 || s.QueueDrops != 0 || s.Recoveries != 1 {
		t.Fatalf("unexpected replacement: %+v", s)
	}
	if stopUDP {
		if s.Protocol != pilot.WebSocket || s.Migrations != 0 || l.h.active.Load() == owner {
			t.Fatalf("expected a verified TCP replacement: %+v", s)
		}
	} else if s.Protocol != pilot.Masque || s.Migrations != 1 || l.h.active.Load() != owner {
		t.Fatalf("reopened a viable QUIC session: %+v", s)
	}
	select {
	case b := <-tun.fromClient:
		src, _, ok := pilot.IPv4(b)
		if !ok || src != pilot.DNS[0] || !pilot.ValidDNSAnswer(pilot.UDPBody(b, 53, 42301), 587) || seen.Load() != 1 {
			t.Fatal("lost, duplicated or mismatched DNS answer")
		}
		t.Logf("900 ms offline, network notification to valid DNS reply: %s", time.Since(start))
	case <-time.After(time.Second):
		t.Fatal("missing reply to the DNS request made during the radio gap")
	}
}

func TestDNSFailureCannotPromote(t *testing.T) {
	l := buildLab(t, func(context.Context, int, []byte) ([]byte, error) { return nil, errDNS })
	tun := newTun()
	c, events := l.start(t, tun, nil)
	waitFor(t, events, "waiting")
	if l.h.active.Load() != nil {
		t.Fatal("promoted despite DNS outage")
	}
	if err := c.Networks(0, 0); err != nil {
		t.Fatal(err)
	}
	waitFor(t, events, "offline")
	before := c.ControlBytes()
	time.Sleep(1200 * time.Millisecond)
	if before != c.ControlBytes() {
		t.Fatal("radio activity with no network")
	}
	select {
	case <-tun.closed:
		t.Fatal("guard removed during outage")
	default:
	}
}

func TestSignedPortRotationWithoutDNSBootstrap(t *testing.T) {
	l := buildLab(t, answer)
	nextServer := labListener(t, pilot.DeviceTLS(l.server, sha256.Sum256(l.device.Leaf.RawSubjectPublicKeyInfo)), l.h)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	current, err := pilot.Sign(l.d, priv, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	d := l.d
	d.Revision = 2
	newPath := d.Paths[1]
	newPath.Address = netip.MustParseAddrPort(nextServer.Addr)
	newPath.ID = "new-port"
	d.Paths = []pilot.Path{newPath}
	rotated, err := pilot.Sign(d, priv, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var mode atomic.Int64
	l.h.Directory = func() ([]byte, int64, error) {
		switch mode.Load() {
		case 1:
			return current, 1, nil
		case 2:
			return rotated, 2, nil
		default:
			return append(bytes.Clone(rotated), 1), 3, nil
		}
	}
	c, events := l.start(t, newTun(), nil)
	waitFor(t, events, "online")
	dialer := pilot.Dialer{Identity: l.device}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if _, err := dialer.Refresh(ctx, current, pub, "test", 1, 1); err == nil {
		t.Fatal("corrupt update accepted")
	}
	mode.Store(1)
	if raw, err := dialer.Refresh(ctx, current, pub, "test", 1, 1); err != nil || len(raw) != 0 {
		t.Fatal("expected 304")
	}
	mode.Store(2)
	raw, err := dialer.Refresh(ctx, current, pub, "test", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	next, err := pilot.Verify(raw, pub, "test", 2, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err = c.Configure(next); err != nil {
		t.Fatal(err)
	}
	if s := waitFor(t, events, "online"); s.Path != "new-port" || s.Protocol != pilot.WebSocket {
		t.Fatalf("did not move: %+v", s)
	}
	mode.Store(1)
	if _, err := dialer.Refresh(ctx, rotated, pub, "test", 2, 1); err == nil {
		t.Fatal("rollback accepted")
	}
}
