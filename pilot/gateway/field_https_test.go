package gateway

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"io"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"exit.host/pilot"
	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

// Only the opt-in field test calls this helper. Resolve the project's public
// site inside the tunnel. A raw TLS socket prevents a transparent HTTP retry,
// another TCP dial or a redirect from masking a broken upstream connection.
func fieldHTTPS(t *testing.T, ctx context.Context, h *host) (get func(), closeWeb func()) {
	t.Helper()
	const name = "exit.host"
	q := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 8251, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
		}},
	}
	raw, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	dst := address(pilot.DNS[0], 53)
	dns, err := gonet.DialUDP(h.s, nil, &dst, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer dns.Close()
	if err := dns.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := dns.Write(raw); err != nil {
		t.Fatal("tunneled site lookup failed")
	}
	var buf [pilot.MTU]byte
	n, err := dns.Read(buf[:])
	var a dnsmessage.Message
	if err != nil || a.Unpack(buf[:n]) != nil || !a.Response || a.Truncated || a.ID != q.ID ||
		a.RCode != dnsmessage.RCodeSuccess || len(a.Questions) != 1 || a.Questions[0] != q.Questions[0] {
		t.Fatal("invalid site lookup response")
	}
	var ip netip.Addr
	for _, rr := range a.Answers {
		if v, ok := rr.Body.(*dnsmessage.AResource); ok && rr.Header.Name == q.Questions[0].Name &&
			rr.Header.Class == dnsmessage.ClassINET && pilot.PublicIP(netip.AddrFrom4(v.A)) {
			ip = netip.AddrFrom4(v.A)
			break
		}
	}
	if !ip.IsValid() {
		t.Fatal("expected a direct public site A record")
	}
	conn, err := gonet.DialContextTCP(ctx, h.s, address(ip, 443), ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal("upstream TCP failed")
	}
	web := tls.Client(conn, &tls.Config{
		ServerName: name, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"},
	})
	t.Cleanup(func() { _ = conn.Close() })
	if err := web.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := web.HandshakeContext(ctx); err != nil {
		t.Fatal("upstream TLS validation failed")
	}
	reader := bufio.NewReader(web)
	var expected [sha256.Size]byte
	var completed int
	return func() {
		t.Helper()
		if err := web.SetDeadline(time.Now().Add(12 * time.Second)); err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+name+"/styles.css", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Accept-Encoding", "identity")
		start := time.Now()
		if err := req.Write(web); err != nil {
			t.Fatal("existing HTTPS connection could not write")
		}
		resp, err := http.ReadResponse(reader, req)
		if err != nil {
			t.Fatal("existing HTTPS connection lost its response")
		}
		defer resp.Body.Close()
		const limit = 256 << 10
		hash := sha256.New()
		size, err := io.Copy(hash, io.LimitReader(resp.Body, limit+1))
		if err != nil || resp.StatusCode != http.StatusOK || resp.Close || size == 0 || size > limit {
			t.Fatalf("invalid upstream transfer: status %d, bytes %d, close %t", resp.StatusCode, size, resp.Close)
		}
		digest := [sha256.Size]byte(hash.Sum(nil))
		if completed > 0 && digest != expected {
			t.Fatal("upstream resource changed across transports")
		}
		expected = digest
		completed++
		t.Logf("one upstream TLS socket: response %d, %d verified bytes in %s", completed, size, time.Since(start))
	}, func() { _ = web.Close() }
}
