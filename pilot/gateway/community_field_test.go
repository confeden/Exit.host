package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"exit.host/pilot"
	"exit.host/pilot/internal/pki"
)

// Opt-in operator trial. A new key exists only in this process. The operator
// authorizes its digest for the duration of this check, never a real order.
func TestCommunityField(t *testing.T) {
	dir := os.Getenv("EXIT_COMMUNITY_FIELD")
	if dir == "" {
		t.Skip("requires explicit access to a community test account")
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		t.Fatal("expected a private temporary directory")
	}
	read := func(name string) []byte {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || len(raw) > pilot.MaxProfile {
			t.Fatal("missing field input")
		}
		return raw
	}
	root, raw := read("root.pub"), read("directory.txt")
	d, err := pilot.Verify(raw, root, "community", 1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	device, err := pki.New(false)
	if err != nil {
		t.Fatal(err)
	}
	id := sha256.Sum256(device.Leaf.RawSubjectPublicKeyInfo)
	if err = pki.Create(filepath.Join(dir, "request"), []byte(base64.RawURLEncoding.EncodeToString(id[:]))); err != nil {
		t.Fatal("could not write enrollment request")
	}
	deadline := time.Now().Add(90 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, "enrolled")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no field enrollment")
		}
		time.Sleep(100 * time.Millisecond)
	}
	dialer := pilot.Dialer{Identity: device}.WithDiscovery()
	ctx, cancel := context.WithTimeout(t.Context(), 70*time.Second)
	defer cancel()
	if os.Getenv("EXIT_COMMUNITY_DNS") == "1" {
		discovered, err := dialer.Bootstrap(ctx, root, d.Region, 0, 1)
		if err != nil || !bytes.Equal(discovered, raw) {
			t.Fatalf("DNS snapshot mismatch: %v", err)
		}
		t.Log("verified active DNS directory")
	}
	selection := strings.Split(os.Getenv("EXIT_COMMUNITY_PATHS"), ",")
	chosen := make([]pilot.Path, 0, len(selection))
	for _, name := range selection {
		for _, p := range d.Paths {
			if p.ID == name {
				chosen = append(chosen, p)
			}
		}
	}
	if len(chosen) == 0 || len(chosen) != len(selection) {
		t.Fatal("unknown signed path")
	}
	d.Paths = chosen
	host := newHost(t)
	events := make(chan pilot.Status, 128)
	c, err := pilot.Start(host, dialer, d, func(s pilot.Status) { events <- s })
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err = c.Networks(1, 0); err != nil {
		t.Fatal(err)
	}
	online := waitFor(t, events, "online")
	if !online.PublicPath {
		t.Fatal("unexpected route")
	}
	t.Logf("authenticated path %s", online.Path)
	get, closeWeb := fieldHTTPS(t, ctx, host)
	defer closeWeb()
	get()
	mirror, err := dialer.ReadMirror(ctx, raw, root, d.Region, d.Revision, 1, online.Path)
	if err != nil || !bytes.Equal(raw, mirror) {
		t.Fatalf("mirror mismatch: %v", err)
	}
	get()
	if os.Getenv("EXIT_COMMUNITY_RENEW") == "1" {
		t.Log("waiting for one renewal")
		for range 4 {
			time.Sleep(8 * time.Second)
			get()
		}
	}
	fmt.Println("Verified public directory and application data")
}
