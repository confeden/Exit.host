package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"exit.host/pilot"
	"exit.host/pilot/internal/pki"
)

func TestMirrorsOnBothTransportsAndLivePoolUpgrade(t *testing.T) {
	l := buildLab(t, answer)
	server, err := pki.NewIdentity("active.example.org")
	if err != nil {
		t.Fatal(err)
	}
	listener := labListener(t, pilot.DeviceTLS(server, sha256.Sum256(l.device.Leaf.RawSubjectPublicKeyInfo)), l.h)
	addr := netip.MustParseAddrPort(listener.Addr)
	for i := range l.d.Paths {
		l.d.Paths[i].Address = addr
		l.d.Paths[i].Certificate = server.Leaf.Raw
	}
	root, key, _ := ed25519.GenerateKey(nil)
	current, err := pilot.Sign(l.d, key, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	servers := []pilot.PoolServer{{ID: "new", Certificate: server.Leaf.Raw, Ports: []uint16{addr.Port()}}}
	next, err := pilot.SignPool(l.d.Region, 2, l.d.Expires, servers, key, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var reads atomic.Int32
	l.h.Directory = func() ([]byte, int64, error) {
		reads.Add(1)
		return next, 2, nil
	}
	client := pilot.Dialer{Identity: l.device}.WithDiscovery()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	for _, path := range l.d.Paths {
		got, err := client.ReadMirror(ctx, current, root, l.d.Region, 1, 1, path.ID)
		if err != nil || !bytes.Equal(got, next) {
			t.Fatalf("mirror %s: %v", path.Protocol, err)
		}
		if l.h.active.Load() != nil {
			t.Fatal("catalog request promoted a tunnel")
		}
	}
	if reads.Load() != 2 {
		t.Fatal("did not read both mirrors")
	}
	if _, err := client.ReadMirror(ctx, current, root, l.d.Region, 1, 1, "not-signed"); err == nil || reads.Load() != 2 {
		t.Fatal("manual verification used an unrelated endpoint")
	}
	c, events := l.start(t, newTun(), nil)
	before := waitFor(t, events, "online")
	active := l.h.active.Load()
	updated, err := pilot.Verify(next, root, l.d.Region, 2, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err = c.Configure(updated); err != nil {
		t.Fatal(err)
	}
	after := waitFor(t, events, "online")
	if active == nil || l.h.active.Load() != active || before.Recoveries != after.Recoveries ||
		after.Protocol != before.Protocol || after.Path == before.Path {
		t.Fatalf("legacy-to-pool upgrade interrupted the running link: %+v -> %+v", before, after)
	}
}

func TestDirectoryBeyondFirstTwoOrigins(t *testing.T) {
	l := buildLab(t, answer)
	root, key, _ := ed25519.GenerateKey(nil)
	working := l.d.Paths[1]
	var old []pilot.Path
	for _, id := range []string{"wrong-a", "wrong-b"} {
		cert, err := pki.New(true)
		if err != nil {
			t.Fatal(err)
		}
		p := working
		p.ID = id
		p.Certificate = cert.Leaf.Raw
		old = append(old, p)
	}
	dir := l.d
	dir.Paths = append(old, working)
	raw, err := pilot.Sign(dir, key, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	next := l.d
	next.Revision++
	update, err := pilot.Sign(next, key, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	l.h.Directory = func() ([]byte, int64, error) { return update, next.Revision, nil }
	var calls atomic.Int32
	dial := pilot.Dialer{Identity: l.device, Bind: func(int, int64) error { calls.Add(1); return nil }}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	got, err := dial.Refresh(ctx, raw, root, dir.Region, 1, 1)
	if err != nil || !bytes.Equal(got, update) || calls.Load() != 3 {
		t.Fatalf("third mirror attempts=%d, err=%v", calls.Load(), err)
	}
	calls.Store(0)
	got, err = dial.ReadMirror(ctx, raw, root, dir.Region, 1, 1, working.ID)
	if err != nil || !bytes.Equal(got, update) || calls.Load() != 1 {
		t.Fatal("active origin was not used exclusively")
	}
}
