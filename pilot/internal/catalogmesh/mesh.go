package catalogmesh

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"exit.host/pilot"
	"golang.org/x/net/netutil"
)

const prefix = "/v1/catalog/"

type Peer struct {
	Address     netip.AddrPort
	Certificate []byte // Exact DER, distributed out of band.
}

type Config struct {
	Listen  netip.AddrPort
	Region  string
	Peers   []Peer
	Anchors []Anchor
}

type peer struct {
	client *http.Client
	origin string
}

type Node struct {
	listen   netip.AddrPort
	identity tls.Certificate
	catalogs map[string]*catalog
	peers    []peer
	clients  map[netip.Addr]*tls.Config
}

var errPeer = errors.New("untrusted catalog peer")
var region = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

func peerCertificate(raw []byte) (*x509.Certificate, error) {
	cert, err := x509.ParseCertificate(raw)
	if err != nil || cert.IsCA || len(cert.DNSNames) != 1 || !pilot.ValidName(cert.DNSNames[0]) ||
		!strings.HasSuffix(cert.DNSNames[0], ".mesh.invalid") || len(cert.ExtKeyUsage) != 2 ||
		cert.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth || cert.ExtKeyUsage[1] != x509.ExtKeyUsageClientAuth ||
		time.Now().Before(cert.NotBefore) || !time.Now().Before(cert.NotAfter) {
		return nil, errPeer
	}
	return cert, nil
}

func New(cfg Config, identity tls.Certificate, cache string) (*Node, error) {
	if len(identity.Certificate) != 1 || identity.PrivateKey == nil || !region.MatchString(cfg.Region) ||
		len(cfg.Anchors) < 1 || len(cfg.Anchors) > 8 || len(cfg.Peers) < 1 || len(cfg.Peers) > 4 ||
		!cfg.Listen.IsValid() || cfg.Listen.Port() == 0 || !unicast(cfg.Listen.Addr()) {
		return nil, errors.New("invalid mesh configuration")
	}
	self, err := peerCertificate(identity.Certificate[0])
	if err != nil {
		return nil, err
	}
	identity.Leaf = self
	n := &Node{listen: cfg.Listen, identity: identity, catalogs: make(map[string]*catalog),
		clients: make(map[netip.Addr]*tls.Config)}
	for _, a := range cfg.Anchors {
		c, err := openCatalog(cache, cfg.Region, a)
		if err != nil {
			return nil, err
		}
		if n.catalogs[c.id] != nil {
			return nil, errors.New("duplicate catalog")
		}
		n.catalogs[c.id] = c
	}
	names := map[string]bool{self.DNSNames[0]: true}
	keys := map[string]bool{digest(self.RawSubjectPublicKeyInfo): true}
	for _, p := range cfg.Peers {
		ip := p.Address.Addr()
		if !unicast(ip) || ip == cfg.Listen.Addr() || p.Address.Port() == 0 || n.clients[ip] != nil ||
			cfg.Listen.Addr().IsLoopback() != ip.IsLoopback() {
			return nil, errPeer
		}
		cert, err := peerCertificate(p.Certificate)
		if err != nil || names[cert.DNSNames[0]] || keys[digest(cert.RawSubjectPublicKeyInfo)] {
			return nil, errPeer
		}
		name := cert.DNSNames[0]
		names[name], keys[digest(cert.RawSubjectPublicKeyInfo)] = true, true
		trust := x509.NewCertPool()
		trust.AddCert(cert)
		tc := &tls.Config{
			MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{identity},
			NextProtos: []string{"http/1.1"}, SessionTicketsDisabled: true,
			VerifyConnection: func(s tls.ConnectionState) error {
				if len(s.PeerCertificates) != 1 || !bytes.Equal(s.PeerCertificates[0].Raw, cert.Raw) {
					return errPeer
				}
				return nil
			},
		}
		incoming := tc.Clone()
		incoming.ClientAuth, incoming.ClientCAs = tls.RequireAndVerifyClientCert, trust
		n.clients[ip] = incoming
		tc.ServerName, tc.RootCAs = name, trust
		d := net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(cfg.Listen.Addr(), 0)),
			Timeout: 3 * time.Second, KeepAlive: -1}
		transport := &http.Transport{
			TLSClientConfig: tc, TLSHandshakeTimeout: 4 * time.Second, DisableCompression: true,
			MaxResponseHeaderBytes: 4096, IdleConnTimeout: 4 * time.Minute, MaxConnsPerHost: 1,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return d.DialContext(ctx, "tcp", p.Address.String())
			},
		}
		n.peers = append(n.peers, peer{origin: "https://" + name, client: &http.Client{
			Transport: transport, Timeout: 7 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return errPeer },
		}})
	}
	return n, nil
}

func unicast(addr netip.Addr) bool {
	return addr.Zone() == "" && !addr.Is4In6() && (pilot.PublicIP(addr) || addr.IsLoopback())
}

func (n *Node) serve(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.Host != r.TLS.ServerName ||
		r.Method != http.MethodGet || r.ContentLength != 0 || r.RequestURI != r.URL.Path ||
		!strings.HasPrefix(r.URL.Path, prefix) {
		http.Error(w, "unavailable", http.StatusBadRequest)
		return
	}
	c := n.catalogs[strings.TrimPrefix(r.URL.Path, prefix)]
	if c == nil {
		http.NotFound(w, r)
		return
	}
	item := c.get(time.Now())
	if item.raw == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("ETag", item.tag)
	w.Header().Set("Cache-Control", "private, no-store")
	if r.Header.Get("If-None-Match") == item.tag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=us-ascii")
	_, _ = w.Write(item.raw)
}

func (n *Node) server() *http.Server {
	cfg := &tls.Config{MinVersion: tls.VersionTLS13,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			source, ok := hello.Conn.RemoteAddr().(*net.TCPAddr)
			if !ok || hello.ServerName != n.identity.Leaf.DNSNames[0] {
				return nil, errPeer
			}
			peer := n.clients[source.AddrPort().Addr().Unmap()]
			if peer == nil {
				return nil, errPeer
			}
			return peer, nil
		}}
	return &http.Server{Handler: http.HandlerFunc(n.serve), TLSConfig: cfg, ReadHeaderTimeout: 4 * time.Second,
		ReadTimeout: 6 * time.Second, WriteTimeout: 6 * time.Second, IdleTimeout: 4 * time.Minute,
		MaxHeaderBytes: 4096, ErrorLog: log.New(io.Discard, "", 0)}
}

func (p peer) pull(ctx context.Context, c *catalog) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.origin+prefix+c.id, nil)
	if err != nil {
		return false, err
	}
	current := c.get(time.Now())
	if current.raw != nil {
		req.Header.Set("If-None-Match", current.tag)
	}
	res, err := p.client.Do(req)
	if err != nil {
		return false, err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNoContent ||
		(res.StatusCode == http.StatusNotModified && current.tag != "" && res.Header.Get("ETag") == current.tag) {
		return false, nil
	}
	if res.StatusCode != http.StatusOK {
		return false, errPeer
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxRecord+1))
	if err != nil || len(raw) > maxRecord || res.Header.Get("ETag") != `"`+digest(raw)+`"` {
		return false, errRecord
	}
	return c.accept(raw, time.Now(), true)
}

// Each adjacent peer has at most one connection. A silent neighbor never
// prevents a healthy one from delivering a newer signed record.
func (n *Node) sync(ctx context.Context, seeds string) (updated, failed int) {
	for _, c := range n.catalogs {
		raw, err := readRecord(filepath.Join(seeds, c.id+".pool"))
		if os.IsNotExist(err) || (err == nil && bytes.Equal(raw, c.get(time.Now()).raw)) {
			continue
		}
		if err == nil {
			var changed bool
			changed, err = c.accept(raw, time.Now(), true)
			if changed {
				updated++
			}
		}
		if err != nil {
			failed++
		}
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, p := range n.peers {
		wg.Go(func() {
			for _, c := range n.catalogs {
				changed, err := p.pull(ctx, c)
				mu.Lock()
				if changed {
					updated++
				}
				if err != nil {
					failed++
				}
				mu.Unlock()
				if err != nil && !errors.Is(err, errRecord) {
					return
				}
			}
		})
	}
	wg.Wait()
	return updated, failed
}

// Run exposes only the fixed catalog API. Wake requests are coalesced.
func (n *Node) Run(ctx context.Context, seeds string, wake <-chan os.Signal) error {
	cfg := net.ListenConfig{KeepAlive: -1}
	listener, err := cfg.Listen(ctx, "tcp", n.listen.String())
	if err != nil {
		return err
	}
	s := n.server()
	defer s.Close()
	defer listener.Close()
	for _, p := range n.peers {
		defer p.client.CloseIdleConnections()
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve(tls.NewListener(netutil.LimitListener(listener, 12), s.TLSConfig)) }()
	timer := time.NewTimer(0)
	defer timer.Stop()
	lastFailures := -1
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-done:
			return err
		case <-timer.C:
		case _, ok := <-wake:
			if !ok {
				wake = nil
				continue
			}
		}
		changed, failures := n.sync(ctx, seeds)
		if changed > 0 || failures != lastFailures {
			log.Printf("catalogs updated=%d failed_checks=%d", changed, failures)
			lastFailures = failures
		}
		timer.Reset(110*time.Second + rand.N(20*time.Second))
	}
}
