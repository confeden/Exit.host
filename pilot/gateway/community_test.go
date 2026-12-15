package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"exit.host/pilot"
	"exit.host/pilot/internal/pki"
)

type postFunc func(*http.Request) (*http.Response, error)

func (fn postFunc) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestCommunitySignedRequests(t *testing.T) {
	pub, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rawKey := sha256.Sum256([]byte("test-device"))
	client := &http.Client{Transport: postFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != registryURL || req.Method != "POST" || req.URL.RawQuery != "" {
			t.Fatal("wrong endpoint")
		}
		var body map[string]string
		if json.NewDecoder(req.Body).Decode(&body) != nil || body["node"] != "test" {
			t.Fatal("envelope")
		}
		raw, _ := base64.RawURLEncoding.DecodeString(body["data"])
		sig, _ := base64.RawURLEncoding.DecodeString(body["sig"])
		if !ed25519.Verify(pub, append([]byte("Exit.host gateway v1\n"), raw...), sig) {
			t.Fatal("signature")
		}
		var doc map[string]any
		if json.Unmarshal(raw, &doc) != nil || doc["device"] != base64.RawURLEncoding.EncodeToString(rawKey[:]) ||
			doc["action"] != "acquire" || len(doc["nonce"].(string)) != 32 || len(doc) != 5 {
			t.Fatal("unexpected data")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"ttl":90}`))}, nil
	})}
	got, err := issuer("test", secret, client)(t.Context(), rawKey, strings.Repeat("x", 32), "acquire")
	if err != nil || got != 90*time.Second {
		t.Fatal("invalid grant")
	}
}

func TestCommunityRevocationAndOutage(t *testing.T) {
	for _, revoked := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			var released atomic.Int32
			c := NewCommunity(func(ctx context.Context, key DeviceID, ticket, action string) (time.Duration, error) {
				switch action {
				case "release":
					released.Add(1)
				case "renew":
					if revoked {
						return 0, ErrDenied
					}
					return 0, errUnavailable
				}
				return 90 * time.Second, nil
			}, answer, nil)
			defer c.Close()
			x := c.enter(DeviceID{4})
			if err := x.probe(); err != nil {
				t.Fatal(err)
			}
			// Exercise the real renewal and expiry timers without gVisor's
			// runtime-level network sleepers under the virtual clock.
			x.arm(time.Now(), 90*time.Second)
			go x.maintain(90 * time.Second)
			synctest.Wait()
			time.Sleep(31 * time.Second)
			synctest.Wait()
			if (x.ctx.Err() != nil) != revoked {
				t.Fatal("confused revocation with transient failure")
			}
			time.Sleep(58 * time.Second)
			synctest.Wait()
			if x.ctx.Err() == nil || released.Load() != 1 || len(c.peers) != 0 {
				t.Fatal("did not expire exactly once")
			}
		})
	}
}

func TestCommunityReleaseRetry(t *testing.T) {
	for _, tt := range []struct {
		name      string
		first     error
		expiring  bool
		wantCalls int
	}{
		{"success", nil, false, 1},
		{"temporary", errUnavailable, false, 2},
		{"denied", ErrDenied, false, 1},
		{"expiring", errUnavailable, true, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var calls int
				var firstTicket string
				start := time.Now()
				c := NewCommunity(func(ctx context.Context, key DeviceID, ticket, action string) (time.Duration, error) {
					if action != "release" || key != (DeviceID{7}) || ticket == "" || ctx.Err() != nil {
						t.Fatal("unexpected release request")
					}
					calls++
					if calls == 1 {
						firstTicket = ticket
						return 0, tt.first
					}
					if ticket != firstTicket || time.Since(start) < 100*time.Millisecond {
						t.Fatal("retry must retain the old ticket and back off")
					}
					return 0, nil
				}, answer, nil)
				x := c.enter(DeviceID{7})
				x.arm(start, 90*time.Second)
				if tt.expiring {
					time.Sleep(87*time.Second + 950*time.Millisecond)
				}
				x.dispose()
				x.dispose()
				c.Close()
				if calls != tt.wantCalls {
					t.Fatalf("release requests: got %d, want %d", calls, tt.wantCalls)
				}
			})
		})
	}
}

func TestCommunityReleaseRetryBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls int
		c := NewCommunity(func(ctx context.Context, key DeviceID, ticket, action string) (time.Duration, error) {
			calls++
			<-ctx.Done()
			return 0, errUnavailable
		}, answer, nil)
		x := c.enter(DeviceID{5})
		start := time.Now()
		x.arm(start, 90*time.Second)
		c.Close()
		if calls != 2 || time.Since(start) > 7*time.Second {
			t.Fatalf("outage: %d attempts over %v", calls, time.Since(start))
		}
	})
}

func TestCommunityRejectedReleaseIsFinal(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, status := range []int{400, 403, 409, 429} {
		client := &http.Client{Transport: postFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(strings.Repeat("x", 512)))}, nil
		})}
		_, err := issuer("test", key, client)(t.Context(), DeviceID{8}, strings.Repeat("a", 32), "release")
		if err != ErrDenied {
			t.Errorf("release response %d must be final", status)
		}
	}
}

func TestCommunityIsolatesDevicesAndReleasesSlots(t *testing.T) {
	server, err := pki.New(true)
	if err != nil {
		t.Fatal(err)
	}
	var keys [2]tls.Certificate
	var allowed [2]DeviceID
	for i := range keys {
		keys[i], err = pki.New(false)
		if err != nil {
			t.Fatal(err)
		}
		allowed[i] = sha256.Sum256(keys[i].Leaf.RawSubjectPublicKeyInfo)
	}
	var mu sync.Mutex
	held := map[DeviceID]string{}
	var count, release atomic.Int32
	lease := func(_ context.Context, key DeviceID, ticket, action string) (time.Duration, error) {
		mu.Lock()
		defer mu.Unlock()
		if key != allowed[0] && key != allowed[1] {
			return 0, ErrDenied
		}
		switch action {
		case "acquire":
			if _, ok := held[key]; ok {
				t.Error("one device acquired twice")
			}
			held[key] = ticket
			count.Add(1)
		case "release":
			if held[key] != ticket {
				t.Error("wrong reservation")
			}
			delete(held, key)
			release.Add(1)
		}
		return 90 * time.Second, nil
	}
	c := NewCommunity(lease, answer, func() ([]byte, int64, error) { return []byte("public directory"), 1, nil })
	c.grace = 20 * time.Millisecond
	t.Cleanup(c.Close)
	l := ephemeralPair(t, func() (*Listener, error) { return c.Listen("127.0.0.1:0", server) })
	t.Cleanup(l.Close)
	ap := netip.MustParseAddrPort(l.Addr)
	var clients [2]*pilot.Client
	var taps [2]*tunnel
	var peers [2]*tenant
	for i, protocol := range []string{pilot.Masque, pilot.WebSocket} {
		path := pilot.Path{ID: "test", Protocol: protocol, Address: ap, Certificate: server.Certificate[0]}
		test := lab{device: keys[i], d: pilot.Directory{Region: "test", Revision: 1, Tier: "FREE", Expires: time.Now().Add(time.Hour), Paths: []pilot.Path{path}}}
		taps[i] = newTun()
		client, events := test.start(t, taps[i], nil)
		clients[i] = client
		waitFor(t, events, "online")
		c.mu.Lock()
		peers[i] = c.peers[allowed[i]]
		c.mu.Unlock()
		if peers[i] == nil {
			t.Fatal("missing authenticated owner")
		}
		peers[i].mu.Lock()
		fwd := peers[i].fwd
		peers[i].mu.Unlock()
		if fwd == nil {
			t.Fatal("no forwarding network")
		}
	}
	a, b := peers[0], peers[1]
	if count.Load() != 2 || a == b || a.hub == b.hub || a.fwd.stack == b.fwd.stack || a.fwd.free.budget == b.fwd.free.budget {
		t.Fatal("data path or policy shared across users")
	}
	for i, peer := range peers {
		for _, dst := range []string{"127.0.0.1:80", "169.254.169.254:80", "10.0.0.1:443", "192.168.1.1:53", "93.184.216.34:25", "93.184.216.34:6881"} {
			if peer.fwd.allowed(netip.MustParseAddrPort(dst)) {
				t.Fatal("prohibited destination")
			}
		}
		// The same IP/port tuple on both virtual interfaces must never cross.
		body := bytes.Repeat([]byte{byte(i + 1)}, 16)
		peer.hub.Output(pilot.UDP(netip.MustParseAddr("93.184.216.34"), pilot.ClientIP, 8080, 3456, body))
		select {
		case got := <-taps[i].fromClient:
			if !bytes.Equal(pilot.UDPBody(got, 8080, 3456), body) {
				t.Fatal("wrong recipient")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("lost recipient data")
		}
		select {
		case <-taps[1-i].fromClient:
			t.Fatal("cross-account leak")
		default:
		}
	}
	unknown, _ := pki.New(false)
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: pilot.ServerName, Certificates: []tls.Certificate{unknown},
		InsecureSkipVerify: true} // Loopback fixture only.
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", l.Addr, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err = io.WriteString(conn, "GET "+pilot.DirectoryPath+" HTTP/1.1\r\nHost: "+pilot.ServerName+"\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	reply, err := io.ReadAll(conn)
	if err != nil || !bytes.HasPrefix(reply, []byte("HTTP/1.1 403")) || bytes.Contains(reply, []byte("public directory")) {
		t.Fatal("unauthorized peer")
	}
	for _, client := range clients {
		_ = client.Close()
	}
	until := time.Now().Add(3 * time.Second)
	for release.Load() != 2 && time.Now().Before(until) {
		time.Sleep(10 * time.Millisecond)
	}
	if release.Load() != 2 {
		t.Fatal("reservation leak")
	}
}
