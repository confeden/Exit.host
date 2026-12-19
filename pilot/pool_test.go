package pilot_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"strconv"
	"strings"
	"testing"
	"time"

	"exit.host/pilot"
	"exit.host/pilot/internal/pki"
)

func TestCompactPoolTrustAndBounds(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	exp := now.Add(time.Hour)
	root, key, _ := ed25519.GenerateKey(nil)
	var servers []pilot.PoolServer
	var certs []*x509.Certificate
	for i := range 4 {
		id := "s" + strconv.Itoa(i)
		c, err := pki.NewIdentity(id + ".example.org")
		if err != nil {
			t.Fatal(err)
		}
		certs = append(certs, c.Leaf)
		servers = append(servers, pilot.PoolServer{ID: id, Certificate: c.Leaf.Raw, Ports: []uint16{443, 8443}})
	}
	raw, err := pilot.SignPool("pilot", 23, exp, servers, key, now)
	if err != nil || len(raw) > 512 || bytes.Contains(raw, []byte("Address")) {
		t.Fatalf("compact format: %d bytes, %v", len(raw), err)
	}
	d, err := pilot.Verify(raw, root, "pilot", 23, now)
	if err != nil || len(d.Paths) != 16 || d.Revision != 23 || !d.Expires.Equal(exp) {
		t.Fatalf("pool contents: %d paths, %v", len(d.Paths), err)
	}
	for i, path := range d.Paths {
		cert := certs[i/4]
		pin := sha256.Sum256(cert.Raw)
		if path.Address.IsValid() || path.Host != cert.DNSNames[0] || !bytes.Equal(path.Pin, pin[:]) ||
			!path.Public() || !strings.Contains(string(raw), path.Host) || len(path.Certificate) != 0 {
			t.Fatal("address leaked or pin missing")
		}
		if i%4 == 0 && (path.Port != 443 || path.Protocol != pilot.Masque) ||
			i%4 == 1 && (path.Port != 8443 || path.Protocol != pilot.WebSocket) {
			t.Fatal("primary / alternate order changed")
		}
		config, err := path.TLS(tls.Certificate{})
		if err != nil || config.VerifyConnection == nil || config.ServerName != path.Host {
			t.Fatal("missing TLS proof")
		}
		if err := config.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}); err != nil {
			t.Fatal(err)
		}
		if err := config.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{certs[(i/4+1)%4]}}); err == nil {
			t.Fatal("accepted a different gateway")
		}
		path.Host = "other.example.org"
		wrong, err := path.TLS(tls.Certificate{})
		if err != nil || wrong.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}) == nil {
			t.Fatal("accepted wrong SAN with a matching pin")
		}
	}
	foreign, _, _ := ed25519.GenerateKey(nil)
	mutated := bytes.Replace(raw, []byte("s0.example.org"), []byte("s9.example.org"), 1)
	for _, tc := range []struct {
		raw    []byte
		root   ed25519.PublicKey
		region string
		floor  int64
		when   time.Time
	}{
		{mutated, root, "pilot", 0, now}, {raw, foreign, "pilot", 0, now},
		{raw, root, "test", 0, now}, {raw, root, "pilot", 24, now},
		{raw, root, "pilot", 23, exp}, {raw[:len(raw)-1], root, "pilot", 23, now},
		{append(bytes.Clone(raw), '\n'), root, "pilot", 23, now},
	} {
		if _, err := pilot.Verify(tc.raw, tc.root, tc.region, tc.floor, tc.when); err == nil {
			t.Fatal("untrusted pool accepted")
		}
	}
	if _, err := pilot.Sign(d, key, now); err == nil {
		t.Fatal("compact metadata silently lost during JSON conversion")
	}
	for _, bad := range [][]pilot.PoolServer{
		{servers[0], servers[0]},
		{{ID: "a", Certificate: certs[0].Raw, Ports: []uint16{0}}},
		{{ID: "a", Certificate: certs[0].Raw, Ports: []uint16{443, 443}}},
		{{ID: "a", Certificate: certs[0].Raw}},
		{{ID: "a", Certificate: certs[0].Raw, Ports: []uint16{1, 2, 3}}},
		{{ID: "a|bad", Certificate: certs[0].Raw, Ports: []uint16{443}}},
	} {
		if _, err := pilot.SignPool("pilot", 24, exp, bad, key, now); err == nil {
			t.Fatal("invalid group accepted")
		}
	}
	revoke, err := pilot.SignPool("pilot", 24, exp, nil, key, now)
	if err != nil {
		t.Fatal(err)
	}
	empty, err := pilot.Verify(revoke, root, "pilot", 24, now)
	if err != nil || len(empty.Paths) != 0 {
		t.Fatal("signed revocation failed")
	}
}

func TestPoolScalesToLargeDynamicCatalog(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	exp := now.Add(time.Hour)
	root, key, _ := ed25519.GenerateKey(nil)
	makeServers := func(n int) []pilot.PoolServer {
		var servers []pilot.PoolServer
		for i := range n {
			id := "s" + strconv.Itoa(i)
			c, err := pki.NewIdentity(id + ".in322.bond")
			if err != nil {
				t.Fatal(err)
			}
			servers = append(servers, pilot.PoolServer{ID: id, Certificate: c.Leaf.Raw, Ports: []uint16{443, 8443}})
		}
		return servers
	}
	raw, err := pilot.SignPool("community", 6, exp, makeServers(16), key, now)
	if err != nil {
		t.Fatalf("16-server (64-path) pool rejected: %v", err)
	}
	d, err := pilot.Verify(raw, root, "community", 6, now)
	if err != nil || len(d.Paths) != 64 {
		t.Fatalf("expected 64 paths, got %d (%v)", len(d.Paths), err)
	}
	if _, err := pilot.SignPool("community", 6, exp, makeServers(17), key, now); err == nil {
		t.Fatal("17-server (68-path) pool exceeded ceiling without error")
	}
}
