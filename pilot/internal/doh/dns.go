// Package doh provides encrypted DNS for the gateway and the client's
// narrowly scoped, explicitly network-bound gateway address recovery.
package doh

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type Resolve func(context.Context, int, []byte) ([]byte, error)

var ErrDNS = errors.New("no usable encrypted DNS response")

// Each resolver has an independent literal bootstrap, TLS name and pool.
// The system resolver is not a fallback. DNS request bodies are never logged.
func New(control func(string, string, syscall.RawConn) error) Resolve {
	return newResolver(control, time.Minute)
}

// Keep connections only across the small burst of control-plane lookups.
// Long-lived gateway application DNS uses the separate pool above.
func Discovery(control func(string, string, syscall.RawConn) error) Resolve {
	return newResolver(control, 5*time.Second)
}

func newResolver(control func(string, string, syscall.RawConn) error, idle time.Duration) Resolve {
	type provider struct {
		url    string
		client *http.Client
	}
	makeProvider := func(host, v4, v6 string) provider {
		d := tls.Dialer{
			NetDialer: &net.Dialer{Timeout: 1500 * time.Millisecond, Control: control, KeepAlive: -1},
			Config:    &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}},
		}
		return provider{"https://" + host + "/dns-query", &http.Client{
			Transport: &http.Transport{
				DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return bootstrap(ctx, v4, v6, d.DialContext)
				},
				ForceAttemptHTTP2: true, MaxConnsPerHost: 4, IdleConnTimeout: idle, DisableCompression: true,
			},
			Timeout: 1800 * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrDNS },
		}}
	}
	providers := []provider{
		makeProvider("cloudflare-dns.com", "1.1.1.1:443", "[2606:4700:4700::1111]:443"),
		makeProvider("dns.quad9.net", "9.9.9.9:443", "[2620:fe::fe]:443"),
	}
	return func(ctx context.Context, index int, query []byte) ([]byte, error) {
		var q dnsmessage.Message
		if index < 0 || index >= len(providers) || len(query) > 4096 || q.Unpack(query) != nil || q.Response ||
			q.OpCode != 0 || len(q.Questions) != 1 || q.Questions[0].Class != dnsmessage.ClassINET {
			return nil, ErrDNS
		}
		p := providers[index]
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.url, bytes.NewReader(query))
		if err != nil {
			return nil, ErrDNS
		}
		req.Header.Set("Accept", "application/dns-message")
		req.Header.Set("Content-Type", "application/dns-message")
		res, err := p.client.Do(req)
		if err != nil {
			return nil, ErrDNS
		}
		defer res.Body.Close()
		mt, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
		if err != nil || res.StatusCode != 200 || mt != "application/dns-message" {
			return nil, ErrDNS
		}
		raw, err := io.ReadAll(io.LimitReader(res.Body, 65536))
		var a dnsmessage.Message
		if err != nil || len(raw) > 65535 || a.Unpack(raw) != nil || !a.Response || a.ID != q.ID ||
			len(a.Questions) != 1 || a.Questions[0] != q.Questions[0] || a.RCode == dnsmessage.RCodeServerFailure ||
			a.RCode == dnsmessage.RCodeRefused {
			return nil, ErrDNS
		}
		return raw, nil
	}
}

// Start the second provider only on failure or a late answer. A valid
// NXDOMAIN is an answer, not a reason to leak a query to another provider.
func Pair(ctx context.Context, resolve Resolve, first int, q []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	type answer struct {
		data []byte
		err  error
	}
	results := make(chan answer, 2)
	ask := func(i int) { data, err := resolve(ctx, i, q); results <- answer{data, err} }
	go ask(first)
	timer := time.NewTimer(400 * time.Millisecond)
	defer timer.Stop()
	started := 1
	for finished := 0; finished < 2; {
		select {
		case <-ctx.Done():
			return nil, ErrDNS
		case a := <-results:
			if a.err == nil {
				return a.data, nil
			}
			finished++
		case <-timer.C:
		}
		if started == 1 {
			started++
			go ask(1 - first)
		}
	}
	return nil, ErrDNS
}
