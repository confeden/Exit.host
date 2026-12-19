package mobile

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"exit.host/pilot"
	"exit.host/pilot/internal/pki"
)

type testPlatform struct{}

func TestUpdateHintOnlyReordersExistingPaths(t *testing.T) {
	for _, tc := range []struct{ hint, order string }{
		{"", "abc"}, {"removed", "abc"}, {"a", "abc"}, {"c", "cab"}, {"b", "bac"},
	} {
		paths := []pilot.Path{{ID: "a"}, {ID: "b"}, {ID: "c", Host: "c.example.org"}}
		preferPreviousExit(paths, tc.hint)
		if paths[0].ID+paths[1].ID+paths[2].ID != tc.order {
			t.Errorf("incorrect path order for hint %q", tc.hint)
		}
		for _, path := range paths {
			if path.ID == "c" && path.Host != "c.example.org" {
				t.Fatal("hint changed the signed path")
			}
		}
	}
	preferPreviousExit(nil, "removed")
}

func (testPlatform) Bind(int32, int64) bool      { return false }
func (testPlatform) Constrained(int64) bool      { return false }
func (testPlatform) HasIPv6(int64) bool          { return false }
func (testPlatform) Report(string)               {}
func (testPlatform) Sign([]byte) ([]byte, error) { return nil, errors.New("unused") }

func TestAsyncIdentityOwnsDER(t *testing.T) {
	id, err := pki.New(false)
	if err != nil {
		t.Fatal(err)
	}
	scratch := bytes.Clone(id.Certificate[0])
	d, err := dialer(scratch, testPlatform{})
	if err != nil {
		t.Fatal(err)
	}
	// gobind releases the Java byte array when Start returns. Emulate reuse.
	clear(scratch)
	if !bytes.Equal(d.Identity.Certificate[0], id.Certificate[0]) || !bytes.Equal(d.Identity.Leaf.Raw, id.Certificate[0]) {
		t.Fatal("asynchronous mTLS identity still aliases caller storage")
	}
}

func TestRefreshBeforeExpiryWithoutPolling(t *testing.T) {
	root, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, tc := range []struct{ valid, delay time.Duration }{
		{24 * time.Hour, 6 * time.Hour}, {4 * time.Hour, 2 * time.Hour}, {90 * time.Second, time.Minute},
	} {
		raw, err := pilot.SignPool("pilot", 7, now.Add(tc.valid), nil, key, now)
		if err != nil {
			t.Fatal(err)
		}
		delay, err := RefreshDelayMS(raw, root, "pilot", 7)
		if err != nil || delay > tc.delay.Milliseconds() || delay < (tc.delay-time.Second).Milliseconds() {
			t.Fatalf("valid for %s: delay=%d err=%v", tc.valid, delay, err)
		}
		if _, err := RefreshDelayMS(raw, root, "pilot", 8); err == nil {
			t.Fatal("untrusted schedule")
		}
	}
}

func TestDomainListIsVerifiedAndDeduplicated(t *testing.T) {
	root, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var servers []pilot.PoolServer
	for _, id := range []string{"d", "c", "a", "b"} {
		server, err := pki.NewIdentity(id + ".example.org")
		if err != nil {
			t.Fatal(err)
		}
		servers = append(servers, pilot.PoolServer{ID: id, Certificate: server.Leaf.Raw, Ports: []uint16{443, 8443}})
	}
	now := time.Now()
	raw, err := pilot.SignPool("pilot", 20, now.Add(time.Hour), servers, key, now)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Domains(raw, root, "pilot", 20)
	if err != nil || got != "d.example.org\nc.example.org\na.example.org\nb.example.org" {
		t.Fatalf("wrong catalog: %q, %v", got, err)
	}
	if names, err := Domains(raw, root, "pilot", 21); err == nil || names != "" {
		t.Fatal("displayed a rollback")
	}
	raw[20] ^= 1
	if names, err := Domains(raw, root, "pilot", 20); err == nil || names != "" {
		t.Fatal("displayed unverified names")
	}
}
