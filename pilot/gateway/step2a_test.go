package gateway

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"exit.host/pilot"
	"exit.host/pilot/internal/pki"
)

func TestStep2ACoverInBandAuthReplayAndLegacyMTLS(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 15*time.Second)
	defer stop()

	const host = "n1.in322.bond"
	server, err := pki.NewIdentity(host)
	if err != nil {
		t.Fatal(err)
	}
	device, err := pki.New(false)
	if err != nil {
		t.Fatal(err)
	}
	devKey := device.PrivateKey.(*ecdsa.PrivateKey)
	devSPKI, err := x509.MarshalPKIXPublicKey(&devKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	wantID := sha256.Sum256(devSPKI)

	dir := []byte(`{"region":"community","tier":"FREE","revision":1}`)
	c := NewCommunity(
		func(_ context.Context, id DeviceID, _, _ string) (time.Duration, error) {
			if id != wantID {
				return 0, errors.New("unexpected device ID")
			}
			return time.Minute, nil
		},
		func(context.Context, int, []byte) ([]byte, error) { return nil, errors.New("unused") },
		func() ([]byte, int64, error) { return dir, 1, nil },
	)
	defer c.Close()

	ln, err := c.Listen("127.0.0.1:0", server)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := netip.MustParseAddrPort(ln.tcp.Addr().String())
	port := strconv.Itoa(int(addr.Port()))

	rootPool := x509.NewCertPool()
	rootPool.AddCert(server.Leaf)
	newClient := func() *http.Client {
		return &http.Client{
			Transport: &http.Transport{
				TLSClientConfig:   &tls.Config{RootCAs: rootPool, ServerName: host, MinVersion: tls.VersionTLS13},
				DisableKeepAlives: true,
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "tcp", addr.String())
				},
			},
		}
	}

	// 1. Active prober (no client cert, no Authorization) gets neutral cover
	// for both bare Host and Host:port.
	for _, hostHdr := range []string{host, host + ":" + port} {
		for _, tc := range []struct {
			path string
			want int
			body string
		}{
			{"/", http.StatusOK, "<p>OK</p>"},
			{"/index.html", http.StatusOK, "<p>OK</p>"},
			{"/robots.txt", http.StatusOK, "Disallow: /"},
			{"/ip", http.StatusNotFound, ""},
			{"/directory", http.StatusNotFound, ""},
			{pilot.IPPath, http.StatusNotFound, ""},
			{"/community/peer", http.StatusNotFound, ""},
			{"/unknown", http.StatusNotFound, ""},
		} {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+":"+port+tc.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = hostHdr
			res, err := newClient().Do(req)
			if err != nil {
				t.Fatalf("probe %s (%s) failed: %v", hostHdr, tc.path, err)
			}
			body, _ := io.ReadAll(res.Body)
			res.Body.Close()
			if res.StatusCode != tc.want {
				t.Fatalf("probe %s (%s): want %d, got %d (%q)", hostHdr, tc.path, tc.want, res.StatusCode, string(body))
			}
			if tc.body != "" && !strings.Contains(string(body), tc.body) {
				t.Fatalf("probe %s (%s) body missing %q: %q", hostHdr, tc.path, tc.body, string(body))
			}
		}
	}

	// 2. Opt-in InBandAuth uses Chrome uTLS (WSS) and cert-less QUIC (H3)
	// with in-band TLS 1.3 exporter proof on loopback.
	inBandDialer := pilot.Dialer{Identity: device, InBandAuth: true}
	for _, proto := range []string{pilot.WebSocket, pilot.Masque} {
		p := pilot.Path{ID: "n1-" + proto, Protocol: proto, Address: addr, Certificate: server.Certificate[0]}
		link, err := inBandDialer.Open(ctx, p, 0)
		if err != nil {
			t.Fatalf("in-band %s Open failed: %v", proto, err)
		}
		_ = link.Close()
	}

	// 3. Replaying a captured Authorization header on a different connection is rejected.
	c1, err := tls.Dial("tcp", addr.String(), &tls.Config{RootCAs: rootPool, ServerName: host, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	st1 := c1.ConnectionState()
	captured, err := pilot.SignDeviceAuth(device, st1.ExportKeyingMaterial, host, pilot.DirectoryPath)
	c1.Close()
	if err != nil {
		t.Fatal(err)
	}
	replayReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+":"+port+pilot.DirectoryPath, nil)
	replayReq.Host = host
	replayReq.Header.Set(pilot.DeviceAuthHeader, captured)
	res, err := newClient().Do(replayReq)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("replayed auth accepted: %d", res.StatusCode)
	}

	// 4. Legacy mTLS client (0.5.1-0.5.4) still connects with no Authorization header.
	legacyDialer := pilot.Dialer{Identity: device}
	for _, proto := range []string{pilot.WebSocket, pilot.Masque} {
		legacy := pilot.Path{ID: "legacy-" + proto, Protocol: proto, Address: addr, Certificate: server.Certificate[0]}
		link, err := legacyDialer.Open(ctx, legacy, 0)
		if err != nil {
			t.Fatalf("legacy mTLS %s Open failed: %v", proto, err)
		}
		_ = link.Close()
	}

	// 5. Malformed Authorization fails closed.
	if _, ok := pilot.VerifyDeviceAuth("Bearer bad", &st1, host, pilot.StreamPath); ok {
		t.Fatal("malformed auth accepted")
	}
}
