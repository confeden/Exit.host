package catalogmesh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"exit.host/pilot"
	"exit.host/pilot/internal/pki"
)

func fixtures(t *testing.T) (Anchor, func(int64, string) []byte) {
	t.Helper()
	root, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := pki.NewIdentity("gateway.example.org")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	makeRecord := func(revision int64, id string) []byte {
		t.Helper()
		var servers []pilot.PoolServer
		if id != "" {
			servers = []pilot.PoolServer{{ID: id, Certificate: gateway.Leaf.Raw, Ports: []uint16{443, 8443}}}
		}
		raw, err := pilot.SignPool("pilot", revision, now.Add(time.Hour), servers, key, now)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	return Anchor{Root: root, Revision: 7, Digest: digest(makeRecord(7, "one"))}, makeRecord
}

func TestStoreChecksEveryRevision(t *testing.T) {
	a, makeRecord := fixtures(t)
	_, foreign := fixtures(t)
	dir := t.TempDir()
	c, err := openCatalog(dir, "pilot", a)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	before, next, revoke := makeRecord(7, "one"), makeRecord(8, "two"), makeRecord(9, "")
	for _, invalid := range [][]byte{makeRecord(6, "old"), makeRecord(7, "fork"), foreign(8, "two"),
		{0}, bytes.Repeat([]byte{1}, maxRecord+1), append(bytes.Clone(next), 'x')} {
		if ok, err := c.accept(invalid, now, true); ok || !errors.Is(err, errRecord) {
			t.Fatal("invalid seed accepted")
		}
	}
	if ok, err := c.accept(before, now, true); !ok || err != nil {
		t.Fatal("pinned initial revision rejected")
	}
	if ok, err := c.accept(next, now, true); !ok || err != nil {
		t.Fatal("new signed revision rejected")
	}
	c, err = openCatalog(dir, "pilot", a)
	if err != nil || !bytes.Equal(c.get(now).raw, next) || c.get(now.Add(2*time.Hour)).raw != nil {
		t.Fatal("wrong persisted data or stale record served after expiry")
	}
	for _, replay := range [][]byte{before, makeRecord(8, "fork")} {
		if _, err := c.accept(replay, now, true); !errors.Is(err, errRecord) {
			t.Fatal("accepted replay across restart")
		}
	}
	if _, err := c.accept(revoke, now.Add(2*time.Hour), true); !errors.Is(err, errRecord) {
		t.Fatal("accepted expired update")
	}
	if ok, err := c.accept(revoke, now, true); !ok || err != nil {
		t.Fatal("a signed empty list must propagate")
	}
	if ok, err := c.accept(revoke, now, true); ok || err != nil {
		t.Fatal("identical record caused another write")
	}
	missing := filepath.Join(dir, "nonexistent", "out")
	c.file = missing
	if ok, err := c.accept(makeRecord(10, "new"), now, true); ok || err == nil || !bytes.Equal(c.get(now).raw, revoke) {
		t.Fatal("failed persistence advanced the active revision")
	}
}

type labNode struct {
	id       tls.Certificate
	address  netip.AddrPort
	listener net.Listener
	server   *http.Server
	node     *Node
	seeds    string
}

func ring(t *testing.T, anchors ...Anchor) []*labNode {
	t.Helper()
	var lab []*labNode
	for i := range 4 {
		id, err := pki.NewPeer(fmt.Sprintf("n%d.mesh.invalid", i))
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.%d:0", i+1))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		lab = append(lab, &labNode{id: id, listener: ln, address: ln.Addr().(*net.TCPAddr).AddrPort(), seeds: t.TempDir()})
	}
	for i, entry := range lab {
		cfg := Config{Listen: entry.address, Region: "pilot", Anchors: anchors}
		for _, other := range []*labNode{lab[(i+1)%4], lab[(i+3)%4]} {
			cfg.Peers = append(cfg.Peers, Peer{Address: other.address, Certificate: other.id.Leaf.Raw})
		}
		n, err := New(cfg, entry.id, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		entry.node, entry.server = n, n.server()
		t.Cleanup(func() {
			for _, p := range n.peers {
				p.client.CloseIdleConnections()
			}
			_ = entry.server.Close()
		})
		go func() {
			err := entry.server.Serve(tls.NewListener(entry.listener, entry.server.TLSConfig))
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				t.Error("mesh test listener failed")
			}
		}()
	}
	return lab
}

func TestRingToleratesOneMissingNeighbor(t *testing.T) {
	a, makeRecord := fixtures(t)
	b, other := fixtures(t)
	nodes := ring(t, a, b)
	key := digest(a.Root)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	seed := func(n int, anchor Anchor, raw []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(nodes[n].seeds, digest(anchor.Root)+".pool"), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	step := func(i int) (int, int) { return nodes[i].node.sync(ctx, nodes[i].seeds) }
	seed(0, a, makeRecord(7, "one"))
	seed(2, b, other(7, "one"))
	for _, i := range []int{0, 2, 1, 3, 0, 2} {
		if _, failed := step(i); failed > 0 {
			t.Fatalf("healthy peer %d had %d failures", i, failed)
		}
	}
	for i, entry := range nodes {
		for _, anchor := range []Anchor{a, b} {
			got := entry.node.catalogs[digest(anchor.Root)].get(time.Now())
			if digest(got.raw) != anchor.Digest {
				t.Fatalf("node %d did not converge", i)
			}
		}
	}
	var reused atomic.Bool
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) { reused.Store(info.Reused) },
	}
	c := nodes[0].node.catalogs[key]
	p := nodes[0].node.peers[0]
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), "GET", p.origin+prefix+key, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("If-None-Match", c.get(time.Now()).tag)
	resp, err := p.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	same := resp.StatusCode == http.StatusNotModified && resp.TLS.Version == tls.VersionTLS13
	resp.Body.Close()
	if !reused.Load() || !same {
		t.Fatal("unchanged snapshot did not reuse TLS and return 304")
	}
	if err := nodes[1].server.Close(); err != nil {
		t.Fatal(err)
	}
	revoked := makeRecord(8, "")
	seed(0, a, revoked)
	for _, i := range []int{0, 3, 2} {
		updated, failures := step(i)
		if updated != 1 || (i != 3 && failures == 0) {
			t.Fatalf("node %d: changed=%d failures=%d", i, updated, failures)
		}
	}
	if got := nodes[2].node.catalogs[key].get(time.Now()); !bytes.Equal(got.raw, revoked) {
		t.Fatal("alternate neighbor failed to forward signed revocation")
	}
}

func TestRunRefreshAndShutdown(t *testing.T) {
	a, makeRecord := fixtures(t)
	nodes := ring(t, a)
	peer := nodes[0]
	// Use a real Run listener instead of the lab's HTTP loop.
	if err := peer.server.Close(); err != nil {
		t.Fatal(err)
	}
	dir := peer.node.catalogs[digest(a.Root)]
	seed := filepath.Join(peer.seeds, dir.id+".pool")
	next := makeRecord(8, "two")
	if err := os.WriteFile(seed, next, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	wake := make(chan os.Signal, 1)
	done := make(chan error, 1)
	go func() { done <- peer.node.Run(ctx, peer.seeds, wake) }()
	wait := func(raw []byte) {
		t.Helper()
		for !bytes.Equal(dir.get(time.Now()).raw, raw) {
			select {
			case err := <-done:
				t.Fatalf("early exit from Run: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
	wait(next)
	revoked := makeRecord(9, "")
	if err := publish(seed, revoked); err != nil {
		t.Fatal(err)
	}
	wake <- os.Interrupt
	wait(revoked)
	// The production signal channel stays open. If a caller does close
	// it, Run must not poll the network in a tight loop.
	close(wake)
	neighbor := nodes[1].node
	changed, err := neighbor.peers[1].pull(ctx, neighbor.catalogs[dir.id])
	if err != nil || !changed || !bytes.Equal(neighbor.catalogs[dir.id].get(time.Now()).raw, revoked) {
		t.Fatalf("running server failed to export the verified update: %v", err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation left catalog listener running")
	}
}

func TestSeedIOFailureDoesNotBlockPeer(t *testing.T) {
	a, makeRecord := fixtures(t)
	nodes := ring(t, a)
	id := digest(a.Root)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	next := makeRecord(8, "two")
	if ok, err := nodes[1].node.catalogs[id].accept(next, time.Now(), true); !ok || err != nil {
		t.Fatal(err)
	}
	target := nodes[0]
	if err := os.Mkdir(filepath.Join(target.seeds, id+".pool"), 0700); err != nil {
		t.Fatal(err)
	}
	changed, failed := target.node.sync(ctx, target.seeds)
	if changed != 1 || failed != 1 || !bytes.Equal(target.node.catalogs[id].get(time.Now()).raw, next) {
		t.Fatalf("seed failure affected a healthy peer: changed=%d failed=%d", changed, failed)
	}
}

func TestPeerRejectsUnlistedKeyOrAddress(t *testing.T) {
	a, _ := fixtures(t)
	nodes := ring(t, a)
	target := nodes[0]
	valid := nodes[1]
	other := nodes[2]
	for _, tc := range []struct {
		from *labNode
		id   tls.Certificate
	}{{valid, other.id}, {other, valid.id}, {valid, tls.Certificate{}}} {
		base := valid.node.peers[1]
		tr := base.client.Transport.(*http.Transport).Clone()
		tr.TLSClientConfig.Certificates = nil
		if tc.id.PrivateKey != nil {
			tr.TLSClientConfig.Certificates = []tls.Certificate{tc.id}
		}
		d := net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(tc.from.address.Addr(), 0))}
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return d.DialContext(ctx, "tcp", target.address.String())
		}
		client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
		if res, err := client.Get(base.origin + prefix + digest(a.Root)); err == nil {
			res.Body.Close()
			t.Fatal("untrusted peer obtained an HTTP response")
		}
		tr.CloseIdleConnections()
	}
}

func TestSimultaneousUpdatesConverge(t *testing.T) {
	a, makeRecord := fixtures(t)
	c, err := openCatalog(t.TempDir(), "pilot", a)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := int64(8); i < 24; i++ {
		raw := makeRecord(i, "one")
		wg.Go(func() {
			if _, err := c.accept(raw, time.Now(), true); err != nil && !errors.Is(err, errRecord) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	raw, err := os.ReadFile(c.file)
	if err != nil || !bytes.Equal(raw, makeRecord(23, "one")) || !bytes.Equal(raw, c.get(time.Now()).raw) {
		t.Fatal("a slower writer replaced a newer revision")
	}
}

func TestPublisherValidatesBothSources(t *testing.T) {
	a, makeRecord := fixtures(t)
	_, foreign := fixtures(t)
	state, cache := t.TempDir(), t.TempDir()
	local := filepath.Join(state, "directory.json")
	copyName := filepath.Join(cache, digest(a.Root)+".pool")
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(state, "root.pub"), a.Root)
	initial, next, revoked := makeRecord(7, "one"), makeRecord(8, "two"), makeRecord(9, "")
	write(local, initial)
	var degraded bool
	read, err := Publisher(state, cache, "pilot", func(value bool) { degraded = value })
	if err != nil {
		t.Fatal(err)
	}
	want := func(data []byte, revision int64, bad bool) {
		t.Helper()
		got, rev, err := read()
		if err != nil || rev != revision || !bytes.Equal(got, data) || degraded != bad {
			t.Fatalf("revision=%d degraded=%v err=%v", rev, degraded, err)
		}
		// A caller must not be able to mutate the accepted snapshot.
		got[0] = 0
	}
	want(initial, 7, true)
	write(copyName, foreign(100, "other"))
	want(initial, 7, true)
	write(copyName, next)
	want(next, 8, false)
	write(copyName, makeRecord(8, "fork"))
	want(next, 8, true)
	write(copyName, initial)
	want(next, 8, false)
	write(local, revoked)
	want(revoked, 9, false)
	if err := os.Remove(copyName); err != nil {
		t.Fatal(err)
	}
	want(revoked, 9, true)
}

func TestExpiredStoredRevocationCannotReopenOlderPool(t *testing.T) {
	root, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	state, cache := t.TempDir(), t.TempDir()
	now := time.Now().Truncate(time.Second)
	old, err := pki.NewIdentity("old.example.org")
	if err != nil {
		t.Fatal(err)
	}
	live, err := pilot.SignPool("pilot", 3, now.Add(time.Hour),
		[]pilot.PoolServer{{ID: "old", Certificate: old.Leaf.Raw, Ports: []uint16{443}}}, key, now)
	if err != nil {
		t.Fatal(err)
	}
	expired, err := pilot.SignPool("pilot", 4, now.Add(-time.Minute), nil, key, now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string][]byte{
		filepath.Join(state, "directory.json"): live, filepath.Join(state, "root.pub"): root,
		filepath.Join(cache, digest(root)+".pool"): expired,
	} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	c, err := openCatalog(cache, "pilot", Anchor{Root: root, Revision: 3, Digest: digest(live)})
	if err != nil || c.get(now).raw != nil || c.anchor.Revision != 4 {
		t.Fatal("restart discarded the floor or leaked an expired record")
	}
	read, err := Publisher(state, cache, "pilot", nil)
	if err != nil {
		t.Fatal(err)
	}
	if data, _, err := read(); err == nil || data != nil {
		t.Fatal("old profile resurrected after the newer revocation expired")
	}
}
