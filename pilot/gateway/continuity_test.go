package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"exit.host/pilot"
	"exit.host/pilot/internal/pki"
	"github.com/quic-go/quic-go/http3"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

func TestContinuityConfigurationUsesOneApprovedPair(t *testing.T) {
	root, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	a, err := pki.NewIdentity("a.example.org")
	if err != nil {
		t.Fatal(err)
	}
	b, err := pki.NewIdentity("b.example.org")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	paths := []pilot.PoolServer{
		{ID: "a", Certificate: a.Leaf.Raw, Ports: []uint16{443}},
		{ID: "b", Certificate: b.Leaf.Raw, Ports: []uint16{8443}},
	}
	raw, err := pilot.SignPool("pilot", 7, now.Add(time.Hour), paths, key, now)
	if err != nil {
		t.Fatal(err)
	}
	read := func() (pilot.Directory, error) { return pilot.Verify(raw, root, "pilot", 7, time.Now()) }
	const pair = "a-wss-443/b-wss-8443"
	// Policy validation only. These tests never dial a public address.
	target := netip.MustParseAddrPort("1.1.1.1:443")
	owner, err := NewContinuity(pair, "b-h3-8443", netip.AddrPort{}, a.Leaf.Raw, read)
	if err != nil {
		t.Fatal(err)
	}
	ingress, err := NewContinuity(pair, "b-h3-8443", target, b.Leaf.Raw, read)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []struct {
		offer string
		addr  netip.AddrPort
		self  []byte
	}{
		{pair, target, a.Leaf.Raw},
		{pair, netip.AddrPort{}, b.Leaf.Raw},
		{pair, netip.MustParseAddrPort("127.0.0.1:443"), b.Leaf.Raw},
		{pair, netip.MustParseAddrPort("10.0.0.1:443"), b.Leaf.Raw},
		{pair, netip.MustParseAddrPort("1.1.1.1:444"), b.Leaf.Raw},
		{"a-h3-443/b-wss-8443", target, b.Leaf.Raw},
		{"a-wss-443/a-wss-443", target, b.Leaf.Raw},
		{"a-wss-443/other", target, b.Leaf.Raw},
	} {
		if _, err := NewContinuity(invalid.offer, "", invalid.addr, invalid.self, read); err == nil {
			t.Fatal("invalid fixed pair accepted")
		}
	}
	for _, invalid := range []string{"a-h3-443", "b-wss-8443", "b-h3-443", "absent"} {
		if _, err := NewContinuity(pair, invalid, target, b.Leaf.Raw, read); err == nil {
			t.Fatal("accepted a different HTTP/3 endpoint or transport")
		}
	}
	raw, err = pilot.SignPool("pilot", 8, now.Add(time.Hour), paths[1:], key, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, conf := range []*Continuity{owner, ingress} {
		if _, err := conf.current(); !errors.Is(err, errPair) {
			t.Fatal("revoked owner still trusted")
		}
	}
}

func TestTCPThroughSecondIngress(t *testing.T) {
	for _, mode := range []string{"tls", "h3", "h3-unavailable"} {
		t.Run(mode, func(t *testing.T) { testSecondIngress(t, mode) })
	}
}

func TestActiveHTTP3EntryFollowsRadio(t *testing.T) {
	testSecondIngress(t, "h3-roam")
}

func TestRepeatedLossAfterDirectReturn(t *testing.T) {
	testSecondIngress(t, "repeat")
}

func testSecondIngress(t *testing.T, mode string) {
	roam := mode == "h3-roam"
	repeat := mode == "repeat"
	if roam || repeat {
		mode = "h3"
	}
	const pair = "tls/entry"
	const h3Pair = "tls/entry-h3"
	current := func() (time.Time, error) { return time.Now().Add(time.Hour), nil }
	l := &lab{h: NewHub(answer)}
	var err error
	l.device, err = pki.New(false)
	if err != nil {
		t.Fatal(err)
	}
	l.server, err = pki.NewIdentity("owner.example.org")
	if err != nil {
		t.Fatal(err)
	}
	l.h.Continuity = &Continuity{pair: pair, current: current}
	if mode != "tls" {
		l.h.Continuity.h3Pair = h3Pair
	}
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
		a, b := net.Pipe()
		go func() { defer b.Close(); _, _ = io.Copy(b, b) }()
		return a, nil
	}
	device := sha256.Sum256(l.device.Leaf.RawSubjectPublicKeyInfo)
	l.listener = labListener(t, pilot.DeviceTLS(l.server, device), l.h)
	exit := netip.MustParseAddrPort(l.listener.Addr)
	l.d = pilot.Directory{Region: "test", Tier: "FREE", Revision: 1, Expires: time.Now().Add(time.Hour),
		Paths: []pilot.Path{
			{ID: "quic", Protocol: pilot.Masque, Address: exit, Certificate: l.server.Leaf.Raw},
			{ID: "tls", Protocol: pilot.WebSocket, Address: exit, Certificate: l.server.Leaf.Raw},
		}}
	identity, err := pki.NewIdentity("entry.example.org")
	if err != nil {
		t.Fatal(err)
	}
	entry := NewHub(answer)
	var socket net.PacketConn
	listener := ephemeralPair(t, func() (net.Listener, error) {
		tcp, err := listenTCP("127.0.0.1:0")
		if err == nil && mode == "h3" {
			socket, err = net.ListenPacket("udp4", tcp.Addr().String())
			if err != nil {
				_ = tcp.Close()
			}
		}
		return tcp, err
	})
	addr := listener.Addr().(*net.TCPAddr).AddrPort()
	entry.Continuity = &Continuity{pair: pair, h3Pair: l.h.Continuity.h3Pair, target: exit, localPort: addr.Port(), current: current}
	var quicServer *http3.Server
	if mode == "h3" {
		t.Cleanup(func() { _ = socket.Close() })
		quicServer = &http3.Server{Handler: entry, TLSConfig: pilot.DeviceTLS(identity, device),
			EnableDatagrams: true, QUICConfig: pilot.QUICConfig(), MaxHeaderBytes: 8192}
		t.Cleanup(func() { _ = quicServer.Close() })
		go func() {
			if err := quicServer.Serve(socket); !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				t.Error(err)
			}
		}()
	}
	accepted := make(chan net.Conn, 8)
	server := &http.Server{Handler: entry, ConnState: func(c net.Conn, state http.ConnState) {
		if state == http.StateHijacked {
			accepted <- c
		}
	}}
	t.Cleanup(func() { _ = server.Close() })
	go func() {
		if err := server.Serve(tls.NewListener(listener, pilot.DeviceTLS(identity, device))); !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	}()
	l.d.Paths = append(l.d.Paths, pilot.Path{ID: "entry", Protocol: pilot.WebSocket, Address: addr, Certificate: identity.Leaf.Raw})
	if mode != "tls" {
		l.d.Paths = append(l.d.Paths, pilot.Path{ID: "entry-h3", Protocol: pilot.Masque, Address: addr, Certificate: identity.Leaf.Raw})
	}
	// The phone can only reach the exit directly over the simulated UDP
	// network. The entry can still reach its original TCP listener.
	l.d.Paths[1].Address = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), exit.Port())
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = relay.Close() })
	l.d.Paths[0].Address = relay.LocalAddr().(*net.UDPAddr).AddrPort()
	var lost atomic.Bool
	go func() {
		var mobile netip.AddrPort
		var buf [65535]byte
		for {
			n, src, err := relay.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				return
			}
			dst := exit
			if src == exit {
				dst = mobile
			} else {
				mobile = src
			}
			if !lost.Load() && dst.IsValid() {
				if _, err := relay.WriteToUDPAddrPort(buf[:n], dst); err != nil {
					return
				}
			}
		}
	}()
	h := newHost(t)
	var unavailable atomic.Bool
	var badDials atomic.Int32
	client, events := l.start(t, h, func(_ int, network int64) error {
		if network == 3 && unavailable.Load() {
			badDials.Add(1)
			return net.ErrClosed
		}
		return nil
	})
	if first := waitFor(t, events, "online"); first.Protocol != pilot.Masque {
		t.Fatal("expected a direct HTTP/3 path")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	conn, err := gonet.DialContextTCP(ctx, h.s, address(netip.MustParseAddr("93.184.216.34"), 443), ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	check := func(b byte) {
		t.Helper()
		_ = conn.SetDeadline(time.Now().Add(7 * time.Second))
		sent := bytes.Repeat([]byte{b}, 8192)
		if _, err := conn.Write(sent); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(sent))
		if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(sent, got) {
			for len(events) > 0 {
				t.Logf("transition %+v", <-events)
			}
			t.Fatalf("interrupted TCP stream: %v", err)
		}
	}
	check(1)
	lost.Store(true)
	check(2)
	after := waitFor(t, events, "online")
	if after.Path != "entry" || after.Owner != "tls" || after.EntryPreflights != 1 || after.QueueDrops != 0 ||
		!entry.Continuity.busy.Load() || entry.active.Load() != nil {
		t.Fatalf("entry acquired forwarding state or reconnected independently: %+v", after)
	}
	if repeat {
		// Repeat the failure on this radio after a verified direct return,
		// inside the one-minute cooldown for unused speculative handshakes.
		// Losing the early start can make Android borrow LTE unnecessarily.
		lost.Store(false)
		time.Sleep(20 * time.Second)
		check(3)
		direct := waitFor(t, events, "online")
		if direct.Path != "quic" || direct.Owner != "" || direct.Network != 1 || direct.Recoveries != 2 {
			t.Fatalf("no direct return on the original radio: %+v", direct)
		}
		time.Sleep(pilot.DrainWindow + 100*time.Millisecond)
		check(4)
		lost.Store(true)
		check(5)
		again := waitFor(t, events, "online")
		if again.Path != "entry" || again.Owner != "tls" || again.Network != 1 || again.EntryPreflights != 2 ||
			again.QueueDrops != 0 || again.Recoveries != 3 || upstreams.Load() != 1 {
			t.Fatalf("second loss missed early preparation or the original TCP owner: %+v", again)
		}
		return
	}
	l.d.Revision++
	if err := client.Configure(l.d); err != nil {
		t.Fatal(err)
	}
	if s := waitFor(t, events, "online"); s.Owner != "tls" || s.Recoveries != 1 {
		t.Fatal("valid directory refresh interrupted the original exit")
	}
	check(3)
	<-accepted
	lost.Store(false)
	if err := client.Networks(2, 1); err != nil {
		t.Fatal(err)
	}
	back := waitFor(t, events, "online")
	if back.Owner != "" || back.Protocol != pilot.Masque || back.Network != 2 || back.Recoveries != 2 {
		t.Fatalf("did not return to direct delivery: %+v", back)
	}
	check(4)
	// On the next elective radio change a direct migration cannot reach
	// the exit. The old route may only be replaced by the same owner.
	lost.Store(true)
	if err := client.Networks(3, 2); err != nil {
		t.Fatal(err)
	}
	switched := waitFor(t, events, "online")
	wantPath, wantProtocol := "entry", pilot.WebSocket
	if mode == "h3" {
		wantPath, wantProtocol = "entry-h3", pilot.Masque
	}
	if switched.Owner != "tls" || switched.Path != wantPath || switched.Protocol != wantProtocol ||
		switched.Network != 3 || switched.Recoveries != 3 {
		t.Fatalf("elective handoff lost the TCP owner: %+v", switched)
	}
	check(5)
	if roam {
		// Direct access remains unavailable on both radios. The entry
		// admits one stream, so reconnecting to it cannot stand in for
		// migrating the same outer QUIC connection and inner TLS session.
		owner := l.h.active.Load()
		if owner == nil {
			t.Fatal("no active exit session")
		}
		for i, step := range []struct {
			target, old int64
			gap         bool
		}{{2, 3, false}, {3, 0, false}, {2, 0, true}} {
			if step.gap {
				if err := client.Networks(0, 0); err != nil {
					t.Fatal(err)
				}
				waitFor(t, events, "offline")
				time.Sleep(450 * time.Millisecond)
			}
			started := time.Now()
			if err := client.Networks(step.target, step.old); err != nil {
				t.Fatal(err)
			}
			s := waitFor(t, events, "online")
			if s.Network != step.target || s.Path != "entry-h3" || s.Owner != "tls" ||
				s.Migrations != switched.Migrations+i+1 || s.QueueDrops != 0 ||
				l.h.active.Load() != owner || !entry.Continuity.busy.Load() || entry.active.Load() != nil {
				t.Fatalf("entry lost on move %d after %v: %+v", i, time.Since(started), s)
			}
			check(byte(6 + i))
			t.Logf("entry move %d to verified echo in %v", i, time.Since(started))
		}
		if upstreams.Load() != 1 {
			t.Fatal("entry radio movement replaced the upstream TCP connection")
		}
		return
	}
	// Delivery on the new entry fails immediately after promotion. The
	// previously verified direct radio is still available.
	unavailable.Store(true)
	lost.Store(false)
	if mode == "h3" {
		if err := quicServer.Close(); err != nil {
			t.Fatal(err)
		}
	} else if err := (<-accepted).Close(); err != nil {
		t.Fatal(err)
	}
	if s := waitFor(t, events, "online"); s.Protocol != pilot.Masque || s.Network != 2 || s.Recoveries != 4 || badDials.Load() != 0 {
		t.Fatalf("failed to restore the previous direct path: %+v, bad dials %d", s, badDials.Load())
	}
	check(6)
	// Simulate Android removing Wi-Fi before delivering the cellular
	// callback. The TCP stream is active, between two application writes.
	lost.Store(true)
	if err := client.Networks(0, 0); err != nil {
		t.Fatal(err)
	}
	waitFor(t, events, "offline")
	time.Sleep(450 * time.Millisecond)
	if err := client.Networks(5, 0); err != nil {
		t.Fatal(err)
	}
	gap := waitFor(t, events, "online")
	if gap.Owner != "tls" || gap.Path != "entry" || gap.Network != 5 || gap.Recoveries != 5 || entry.active.Load() != nil {
		t.Fatalf("radio gap lost the active TCP exit: %+v", gap)
	}
	check(7)
	lost.Store(false)
	l.d.Revision++
	l.d.Paths = l.d.Paths[:2]
	if err := client.Configure(l.d); err != nil {
		t.Fatal(err)
	}
	direct := waitFor(t, events, "online")
	if direct.Owner != "" || direct.Path != "quic" || direct.Recoveries != 6 {
		t.Fatalf("removed ingress remained active: %+v", direct)
	}
	check(8)
	if upstreams.Load() != 1 {
		t.Fatal("replaced the upstream TCP connection")
	}
	t.Logf("one TCP dial, indirect setup %d ms, direct return %d ms", after.HandoverMS, back.HandoverMS)
}
