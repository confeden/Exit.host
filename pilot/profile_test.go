package pilot_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/netip"
	"testing"
	"time"

	"exit.host/pilot"
	"exit.host/pilot/internal/pki"
)

func TestDirectory(t *testing.T) {
	now := time.Now()
	root, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	server, err := pki.New(true)
	if err != nil {
		t.Fatal(err)
	}
	p := pilot.Path{ID: "first", Address: netip.MustParseAddrPort("192.0.2.1:443"), Protocol: pilot.Masque, Certificate: server.Certificate[0]}
	d := pilot.Directory{Region: "test", Tier: "FREE", Revision: 4, Expires: now.Add(time.Hour), Paths: []pilot.Path{p}}
	raw, err := pilot.Sign(d, key, now)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pilot.Verify(raw, root, "test", 4, now)
	if err != nil || !got.Paths[0].Equal(p) {
		t.Fatalf("valid: %v", err)
	}
	bad := append([]byte(nil), raw...)
	bad[40] ^= 1
	for name, check := range map[string]struct {
		data   []byte
		trust  ed25519.PublicKey
		region string
		floor  int64
		clock  time.Time
	}{
		"tamper": {bad, root, "test", 0, now}, "foreign": {raw, other, "test", 0, now},
		"rollback": {raw, root, "test", 5, now}, "region": {raw, root, "other", 0, now},
		"expired": {raw, root, "test", 4, d.Expires}, "trailing": {append(raw, '{'), root, "test", 0, now},
	} {
		if _, err := pilot.Verify(check.data, check.trust, check.region, check.floor, check.clock); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	d.Paths = append(d.Paths, p)
	if _, err := pilot.Sign(d, key, now); err == nil {
		t.Error("duplicate path accepted")
	}
	d.Paths = nil
	if _, err := pilot.Sign(d, key, now); err != nil {
		t.Error("signed empty revocation rejected")
	}
	d.Tier = "PLUS"
	if _, err := pilot.Sign(d, key, now); err == nil {
		t.Error("unexpected tier accepted")
	}
}
