package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"exit.host/pilot"
	"exit.host/pilot/internal/pki"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

// Explicit field test for a dedicated, enrolled laboratory gateway. There
// is no OS TUN or local listener. Only this process's synthetic traffic
// enters its in-memory stack. The private key never leaves this process.
func TestFieldOneStream(t *testing.T) {
	dir := os.Getenv("EXIT_PILOT_FIELD_DIR")
	if dir == "" {
		t.Skip("requires a fresh private enrollment directory and an operator")
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		t.Fatal("expected a private field directory")
	}
	device, err := pki.New(false)
	if err != nil {
		t.Fatal(err)
	}
	mark := func(name string, data []byte) {
		if err := pki.Create(filepath.Join(dir, name), data); err != nil {
			t.Fatal(err)
		}
	}
	mark("device.der", device.Certificate[0])
	deadline := time.Now().Add(150 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, "enrolled")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("operator did not finish enrollment")
		}
		time.Sleep(250 * time.Millisecond)
	}
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || len(b) > pilot.MaxProfile {
			t.Fatalf("invalid public file %s", name)
		}
		return b
	}
	root := ed25519.PublicKey(read("root.pub"))
	load := func(name string, revision int64) pilot.Directory {
		d, err := pilot.Verify(read(name), root, "field", revision, time.Now())
		if err != nil || d.Revision != revision {
			t.Fatalf("invalid signed revision %d", revision)
		}
		return d
	}
	first, both, back := load("first.json", 1), load("both.json", 2), load("back.json", 3)
	if len(first.Paths) != 1 || len(both.Paths) != 2 || len(back.Paths) != 1 ||
		!first.Paths[0].Equal(both.Paths[0]) || !first.Paths[0].Equal(back.Paths[0]) ||
		first.Paths[0].Protocol != pilot.Masque || both.Paths[1].Protocol != pilot.WebSocket ||
		first.Paths[0].Address.Port() == both.Paths[1].Address.Port() ||
		!bytes.Equal(first.Paths[0].Certificate, both.Paths[1].Certificate) {
		t.Fatal("expected one test hub with two signed ports and transports")
	}
	if os.Getenv("EXIT_PILOT_FIELD_STALE") == "1" {
		// The signer supplies a different, operator-owned old IP. Fail its
		// first dial locally, then use real DoH, mutual TLS and Ed25519 to
		// retrieve the current directory without changing public DNS.
		stale := load("stale.json", 1)
		current := both.Paths[1]
		if len(stale.Paths) != 1 || !pilot.PublicIP(stale.Paths[0].Address.Addr()) ||
			stale.Paths[0].Address.Addr() == current.Address.Addr() ||
			stale.Paths[0].Address.Addr().Is6() != current.Address.Addr().Is6() {
			t.Fatal("expected a stale signed address of the same family")
		}
		current.Address = stale.Paths[0].Address
		if current.Address.Port() != both.Paths[1].Address.Port() || !current.Equal(stale.Paths[0]) {
			t.Fatal("only the signed address may differ")
		}
		var attempts atomic.Int32
		probe := pilot.Dialer{Identity: device, Bind: func(int, int64) error {
			if attempts.Add(1) == 1 {
				return errors.New("simulated stale literal")
			}
			return nil
		}}.WithDiscovery()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		raw := read("stale.json")
		if _, err := probe.Refresh(ctx, raw, root, "field", 1, 1); err == nil || attempts.Load() != 1 {
			t.Fatal("the initial dial must only try the literal")
		}
		start := time.Now()
		next, err := probe.Refresh(ctx, raw, root, "field", 1, 1)
		if err != nil || !bytes.Equal(next, read("both.json")) || attempts.Load() < 3 {
			t.Fatal("no authenticated update after a stale literal")
		}
		t.Logf("real encrypted lookup and mutually authenticated directory replacement in %s", time.Since(start))
	}
	h := newHost(t)
	events := make(chan pilot.Status, 64)
	c, err := pilot.Start(h, pilot.Dialer{Identity: device}, first, func(s pilot.Status) { events <- s })
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Networks(1, 0); err != nil {
		t.Fatal(err)
	}
	online := func(protocol string) pilot.Status {
		s := waitFor(t, events, "online")
		if !s.PublicPath || s.Protocol != protocol {
			t.Fatalf("unexpected transport %s", s.Protocol)
		}
		return s
	}
	online(pilot.Masque)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	conn, err := gonet.DialContextTCP(ctx, h.s, address(diagnostic.Addr(), diagnostic.Port()), ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	echo := func(n int) {
		t.Helper()
		if err := conn.SetDeadline(time.Now().Add(12 * time.Second)); err != nil {
			t.Fatal(err)
		}
		payload := make([]byte, n)
		rand.Read(payload)
		if written, err := conn.Write(payload); err != nil || written != n {
			t.Fatal("test stream write failed")
		}
		reply := make([]byte, n)
		if _, err := io.ReadFull(conn, reply); err != nil || !bytes.Equal(payload, reply) {
			t.Fatal("test stream interrupted or corrupt")
		}
	}
	dns := func() {
		for i, ip := range pilot.DNS {
			dst := address(ip, 53)
			s, err := gonet.DialUDP(h.s, nil, &dst, ipv4.ProtocolNumber)
			if err != nil {
				t.Fatal(err)
			}
			id := uint16(7713 + i)
			if err := s.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Write(pilot.DNSQuestion(id)); err != nil {
				s.Close()
				t.Fatal(err)
			}
			var b [pilot.MTU]byte
			n, err := s.Read(b[:])
			s.Close()
			if err != nil || !pilot.ValidDNSAnswer(b[:n], id) {
				t.Fatalf("virtual resolver %d failed", i+1)
			}
		}
	}
	echo(8192)
	dns()
	if err := c.Configure(both); err != nil {
		t.Fatal(err)
	}
	online(pilot.Masque)
	var get func()
	if os.Getenv("EXIT_PILOT_FIELD_WEB") == "1" {
		var closeWeb func()
		get, closeWeb = fieldHTTPS(t, ctx, h)
		defer closeWeb()
		get()
	}
	mark("online", []byte("ready"))
	start := time.Now()
	if get != nil {
		get()
	}
	last := start
	var gap time.Duration
	var selected pilot.Status
	var samples int
	for time.Since(start) < 20*time.Second {
		time.Sleep(100 * time.Millisecond)
		echo(128)
		now := time.Now()
		gap = max(gap, now.Sub(last))
		last = now
		samples++
		for len(events) > 0 {
			s := <-events
			if s.Phase == "online" {
				selected = s
			}
		}
		if selected.Protocol == pilot.WebSocket {
			break
		}
	}
	if selected.Protocol != pilot.WebSocket || selected.QueueDrops != 0 {
		t.Fatalf("no clean automatic recovery to TCP after %d replies, max gap %s", samples, gap)
	}
	echo(8192)
	dns()
	t.Logf("automatic QUIC to TLS, setup including detection %d ms, longest reply gap %s, %d samples, %d queued, %d overflow", selected.HandoverMS, gap, samples, selected.Queued, selected.QueueDrops)
	if err := c.Configure(back); err != nil {
		t.Fatal(err)
	}
	recovered := online(pilot.Masque)
	echo(8192)
	dns()
	if get != nil {
		get()
	}
	t.Logf("signed return to QUIC %d ms, same TCP stream, both virtual resolvers verified in all three phases", recovered.HandoverMS)
}
