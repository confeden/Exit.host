package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"exit.host/pilot"
	"exit.host/pilot/internal/pki"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

type testMeshNode struct {
	server, peer          tls.Certificate
	socket                netip.AddrPort
	c                     *Community
	listener              *Listener
	leased, probes, dials atomic.Int32
	revoke                atomic.Bool
}

func makeMeshNode(t *testing.T, name string) *testMeshNode {
	t.Helper()
	node := new(testMeshNode)
	var err error
	node.server, err = pki.NewIdentity(name + ".example.org")
	if err != nil {
		t.Fatal(err)
	}
	node.peer, err = pki.NewPeer(name + ".mesh.invalid")
	if err != nil {
		t.Fatal(err)
	}
	node.c = NewCommunity(func(_ context.Context, _ DeviceID, _, action string) (time.Duration, error) {
		if node.revoke.Load() && action != "release" {
			return 0, ErrDenied
		}
		switch action {
		case "probe":
			node.probes.Add(1)
		case "acquire":
			node.leased.Add(1)
		case "release":
			node.leased.Add(-1)
		}
		return 90 * time.Second, nil
	}, answer, func() ([]byte, int64, error) { return nil, 0, errPair })
	t.Cleanup(node.c.Close)
	node.c.forward = func(h *Hub) (*Forwarder, error) {
		f, err := NewForwarder(h)
		if err != nil {
			return nil, err
		}
		f.dial = func(_ context.Context, network, dst string) (net.Conn, error) {
			if network != "tcp" || dst != "93.184.216.34:443" {
				return nil, net.ErrClosed
			}
			node.dials.Add(1)
			a, b := net.Pipe()
			go func() { defer b.Close(); _, _ = io.Copy(b, b) }()
			return a, nil
		}
		return f, nil
	}
	node.listener = ephemeralPair(t, func() (*Listener, error) { return node.c.Listen("127.0.0.1:0", node.server) })
	t.Cleanup(node.listener.Close)
	node.socket = netip.MustParseAddrPort(node.listener.Addr)
	return node
}

func meshLab(t *testing.T) (*testMeshNode, *testMeshNode, pilot.Directory) {
	t.Helper()
	a, b := makeMeshNode(t, "a"), makeMeshNode(t, "b")
	root, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	raw, err := pilot.SignPool("community", 4, now.Add(time.Hour), []pilot.PoolServer{
		{ID: "a", Certificate: a.server.Leaf.Raw, Ports: []uint16{a.socket.Port()}},
		{ID: "b", Certificate: b.server.Leaf.Raw, Ports: []uint16{b.socket.Port()}},
	}, key, now)
	if err != nil {
		t.Fatal(err)
	}
	read := func() (pilot.Directory, error) { return pilot.Verify(raw, root, "community", 4, time.Now()) }
	d, err := read()
	if err != nil {
		t.Fatal(err)
	}
	for i, local := range []*testMeshNode{a, b} {
		remote := []*testMeshNode{b, a}[i]
		pin := sha256.Sum256(remote.peer.Leaf.Raw)
		cfg := MeshConfig{Local: d.Paths[2*i+1].ID, Peers: []MeshPeer{{
			Path: d.Paths[3-2*i].ID, PeerPin: pin[:], Target: remote.socket,
		}}}
		configure := func() error { return local.c.ConfigureMesh(cfg, local.peer, local.server.Leaf.Raw, read) }
		if configure() == nil {
			t.Fatal("operator config accepted loopback")
		}
		// Exercise the real validation without ever dialing a public address.
		cfg.Peers[0].Target = netip.AddrPortFrom(netip.MustParseAddr("1.1.1.1"), remote.socket.Port())
		if err := configure(); err != nil {
			t.Fatal(err)
		}
		link := local.c.mesh.links[0]
		link.target, link.entry.target = remote.socket, remote.socket
	}
	for i := range d.Paths {
		n := []*testMeshNode{a, b}[i/2]
		p := d.Paths[i]
		d.Paths[i] = pilot.Path{ID: p.ID, Protocol: p.Protocol, Certificate: n.server.Leaf.Raw, Address: n.socket}
	}
	return a, b, d
}

func TestCommunityPeerAuthenticationAndWithdrawal(t *testing.T) {
	a, b, _ := meshLab(t)
	ab, ba := a.c.mesh.links[0], b.c.mesh.links[0]
	if !a.c.mesh.poll(t.Context(), ab) || ab.ready(time.Now()) {
		t.Fatal("expected one-way status only")
	}
	if !b.c.mesh.poll(t.Context(), ba) || !ab.ready(time.Now()) || !ba.ready(time.Now()) {
		t.Fatal("bidirectional health exchange failed")
	}
	if a.probes.Load()+b.probes.Load() != 0 {
		t.Fatal("peer health queried accounts")
	}
	w := httptest.NewRecorder()
	a.c.mesh.advertise(w, DeviceID{})
	if w.Header().Get(pilot.ContinuityHeader) != ab.offer.pair || w.Header().Get(pilot.ContinuityH3Header) != ab.offer.h3Pair {
		t.Fatal("no approved offer")
	}
	a.c.mesh.identity = a.server
	if a.c.mesh.poll(t.Context(), ab) {
		t.Fatal("accepted gateway key as dedicated peer credential")
	}
	a.c.mesh.identity = a.peer
	ab.checked.Store(time.Now().Add(-meshFresh).UnixNano())
	w = httptest.NewRecorder()
	a.c.mesh.advertise(w, DeviceID{})
	if w.Header().Get(pilot.ContinuityHeader) != "" {
		t.Fatal("stale peer advertised")
	}
	if !a.c.mesh.poll(t.Context(), ab) || !ab.ready(time.Now()) {
		t.Fatal("peer did not rejoin")
	}
	// An approved TLS identity at an unrelated address cannot advertise.
	r := httptest.NewRequest(http.MethodGet, "https://"+a.c.mesh.local.Host+meshPath, nil)
	r.RequestURI = meshPath
	r.RemoteAddr = "127.0.0.9:1234"
	r.TLS.ServerName = r.Host
	r.TLS.PeerCertificates = append(r.TLS.PeerCertificates, b.peer.Leaf)
	w = httptest.NewRecorder()
	a.c.ServeHTTP(w, r)
	if w.Code != 404 || w.Header().Get(pilot.LoadHeader) != "" {
		t.Fatal("peer source restriction failed")
	}
	ab.offer.current = func() (time.Time, error) { return time.Time{}, errPair }
	if a.c.mesh.poll(t.Context(), ab) {
		t.Fatal("polled revoked path")
	}
}

func TestCommunityMeshPreservesUpstream(t *testing.T) {
	// The relay is a phone-only fault boundary. The owner remains online
	// and the client cannot directly reach its TCP listener on this radio.
	a, b, d := meshLab(t)
	if !a.c.mesh.poll(t.Context(), a.c.mesh.links[0]) || !b.c.mesh.poll(t.Context(), b.c.mesh.links[0]) {
		t.Fatal("missing peer health")
	}
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	var lost atomic.Bool
	go func() {
		var phone netip.AddrPort
		var buf [65535]byte
		for {
			n, src, err := relay.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				return
			}
			dst := a.socket
			if src == dst {
				dst = phone
			} else {
				phone = src
			}
			if !lost.Load() && dst.IsValid() {
				if _, err = relay.WriteToUDPAddrPort(buf[:n], dst); err != nil {
					return
				}
			}
		}
	}()
	// Keep the incoming source check for real servers, and give the
	// loopback entry a distinct simulated mesh source after polling.
	b.c.mesh.links[0].target = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.4"), a.socket.Port())
	d.Paths[0].Address = relay.LocalAddr().(*net.UDPAddr).AddrPort()
	d.Paths[1].Address = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.3"), a.socket.Port())
	device, err := pki.New(false)
	if err != nil {
		t.Fatal(err)
	}
	h := newHost(t)
	client, events := (&lab{device: device, d: d}).start(t, h, nil)
	defer client.Close()
	if s := waitFor(t, events, "online"); s.Path != d.Paths[0].ID {
		t.Fatal("unexpected owner")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 14*time.Second)
	defer cancel()
	conn, err := gonet.DialContextTCP(ctx, h.s, address(netip.MustParseAddr("93.184.216.34"), 443), ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	echo := func(i byte) {
		t.Helper()
		_ = conn.SetDeadline(time.Now().Add(7 * time.Second))
		body := bytes.Repeat([]byte{i}, 8192)
		if _, err := conn.Write(body); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(body))
		if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(body, got) {
			t.Fatalf("broken original flow: %v", err)
		}
	}
	echo(1)
	lost.Store(true)
	echo(2)
	s := waitFor(t, events, "online")
	if s.Owner != d.Paths[1].ID || s.Path != d.Paths[3].ID || s.QueueDrops != 0 {
		t.Fatalf("unexpected recovery %+v", s)
	}
	echo(3)
	if a.leased.Load() != 1 || b.leased.Load() != 0 || b.probes.Load() == 0 || a.dials.Load() != 1 || b.dials.Load() != 0 {
		t.Fatal("entry changed the lease, opened another origin, or skipped enrollment")
	}
	lost.Store(false)
	if err := client.Networks(2, 1); err != nil {
		t.Fatal(err)
	}
	if after := waitFor(t, events, "online"); after.Owner != "" || after.Path != d.Paths[0].ID {
		t.Fatalf("did not return direct: %+v", after)
	}
	echo(4)
	if a.dials.Load() != 1 {
		t.Fatal("upstream changed on direct return")
	}
}

func TestCommunityMeshSelectsFreshIndependentStandby(t *testing.T) {
	m := &communityMesh{}
	for i, load := range []int64{90, 5, 45} {
		l := &meshLink{offer: &Continuity{pair: fmt.Sprintf("a/peer%d", i), current: func() (time.Time, error) { return time.Now().Add(time.Hour), nil }}}
		l.checked.Store(time.Now().UnixNano())
		l.received.Store(time.Now().UnixNano())
		l.load.Store(load)
		m.links = append(m.links, l)
	}
	get := func() (string, string) {
		w := httptest.NewRecorder()
		m.advertise(w, DeviceID{12})
		return w.Header().Get(pilot.ContinuityHeader), w.Header().Get(pilot.BackupHeader)
	}
	if a, b := get(); a != "a/peer1" || b != "a/peer2" {
		t.Fatal("ignored lighter peer")
	}
	m.links[1].checked.Store(0)
	if a, b := get(); a != "a/peer2" || b != "a/peer0" {
		t.Fatal("did not replace unavailable peer")
	}
	m.links[2].offer.current = func() (time.Time, error) { return time.Time{}, errors.New("withdrawn") }
	if a, b := get(); a != "a/peer0" || b != "" {
		t.Fatal("revoked standby still offered")
	}
}

func TestCommunityRegistryRequiresPeerAndOriginalTLS(t *testing.T) {
	a, b, _ := meshLab(t)
	ab, ba := a.c.mesh.links[0], b.c.mesh.links[0]
	ab.standby = true
	if _, err := a.c.mesh.registryStream(t.Context(), ab); err == nil {
		t.Fatal("unconfigured relay accepted")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var accepted atomic.Int32
	go func() {
		for {
			socket, err := listener.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() { defer socket.Close(); _, _ = io.Copy(socket, socket) }()
		}
	}()
	ba.registry = &Continuity{target: netip.MustParseAddrPort(listener.Addr().String()), current: ba.entry.current}
	ba.permits = make(chan struct{}, 6)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	stream, err := a.c.mesh.registryStream(ctx, ab)
	if err != nil {
		t.Fatal(err)
	}
	_ = stream.SetDeadline(time.Now().Add(2 * time.Second))
	payload := []byte("synthetic transport")
	if _, err = stream.Write(payload); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(payload))
	if _, err = io.ReadFull(stream, buf); err != nil || !bytes.Equal(payload, buf) {
		t.Fatal("fixed endpoint unavailable")
	}
	_ = stream.Close()
	if _, err := a.c.mesh.backupTLS(ctx, ab); err == nil {
		t.Fatal("untrusted endpoint accepted")
	}
	a.c.mesh.identity = a.server
	if _, err := a.c.mesh.registryStream(ctx, ab); err == nil || accepted.Load() != 2 {
		t.Fatal("unapproved credential reached destination")
	}
	if a.probes.Load()+b.probes.Load() != 0 {
		t.Fatal("backup used a subscriber account")
	}
}
