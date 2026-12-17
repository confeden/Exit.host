package gateway

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

const (
	registryPath     = "/community/registry"
	registryProtocol = "exit-registry-v1"
)

// Reached only after validating the peer source, separate TLS credential,
// request shape and both gateways in the current signed directory.
func (l *meshLink) serveRegistry(w http.ResponseWriter, r *http.Request) {
	if l.registry == nil || r.Header.Get("Sec-WebSocket-Protocol") != registryProtocol {
		http.NotFound(w, r)
		return
	}
	select {
	case l.permits <- struct{}{}:
		defer func() { <-l.permits }()
	default:
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	expiry, err := l.registry.current()
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{registryProtocol}})
	if err != nil {
		return
	}
	defer ws.CloseNow()
	if ws.Subprotocol() != registryProtocol {
		return
	}
	ctx, stop := context.WithDeadline(r.Context(), expiry)
	defer stop()
	stream := websocket.NetConn(ctx, ws, websocket.MessageBinary)
	ws.SetReadLimit(64 << 10)
	l.registry.bridge(ctx, stream)
}

type registryConn struct {
	net.Conn
	ws *websocket.Conn
}

func (c *registryConn) Close() error { return c.ws.CloseNow() }

func (m *communityMesh) registryStream(ctx context.Context, l *meshLink) (net.Conn, error) {
	if !l.standby {
		return nil, errUnavailable
	}
	if _, err := l.offer.current(); err != nil {
		return nil, errUnavailable
	}
	conf, err := l.remote.TLS(m.identity)
	if err != nil {
		return nil, errUnavailable
	}
	tr := &http.Transport{TLSClientConfig: conf, DisableKeepAlives: true, MaxResponseHeaderBytes: 4096,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{KeepAlive: -1}
			return d.DialContext(ctx, "tcp", l.target.String())
		}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ws, _, err := websocket.Dial(ctx, "wss://"+l.remote.Host+registryPath, &websocket.DialOptions{
		HTTPClient: client, Subprotocols: []string{registryProtocol},
	})
	if err != nil {
		return nil, errUnavailable
	}
	if ws.Subprotocol() != registryProtocol {
		_ = ws.CloseNow()
		return nil, errUnavailable
	}
	conn := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
	ws.SetReadLimit(64 << 10)
	return &registryConn{conn, ws}, nil
}

// Change paths only while opening a socket. Never replay a signed request.
// The registry TLS session ends here, even when a fixed peer carries it.
func registryTLS() *tls.Config {
	return &tls.Config{ServerName: registryHost, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}}
}

func (m *communityMesh) backupTLS(ctx context.Context, l *meshLink) (net.Conn, error) {
	pipe, err := m.registryStream(ctx, l)
	if err != nil {
		return nil, err
	}
	conn := tls.Client(pipe, registryTLS())
	if err = conn.HandshakeContext(ctx); err != nil {
		_ = pipe.Close()
		return nil, errUnavailable
	}
	return conn, nil
}

// ConfigureRegistryBackups is called once before Listen. Only operators
// that explicitly provisioned standby peers opt into this dial policy.
func (c *Community) ConfigureRegistryBackups(node string, key []byte, check bool) error {
	m := c.mesh
	if m == nil {
		return errMesh
	}
	var links []*meshLink
	for _, l := range m.links {
		if !l.standby {
			continue
		}
		links = append(links, l)
		if check {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			conn, err := m.backupTLS(ctx, l)
			cancel()
			if err != nil {
				return errors.New("registry backup TLS check failed")
			}
			_ = conn.Close()
		}
	}
	if len(links) == 0 {
		if check {
			return errors.New("no registry backups configured")
		}
		return nil
	}
	var viaPeer atomic.Bool
	var next atomic.Uint32
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" || addr != registryHost+":443" {
			return nil, errUnavailable
		}
		all, stop := context.WithTimeout(ctx, 3500*time.Millisecond)
		defer stop()
		d := tls.Dialer{Config: registryTLS()}
		direct, cancel := context.WithTimeout(all, 1200*time.Millisecond)
		conn, err := d.DialContext(direct, network, addr)
		cancel()
		if err == nil {
			if viaPeer.Swap(false) {
				log.Print("Primary registry connection recovered")
			}
			return conn, nil
		}
		start := int(next.Add(1)-1) % len(links)
		for i := range links {
			l := links[(start+i)%len(links)]
			if !l.ready(time.Now()) || all.Err() != nil {
				continue
			}
			attempt, cancel := context.WithTimeout(all, 1250*time.Millisecond)
			conn, err := m.backupTLS(attempt, l)
			cancel()
			if err == nil {
				if !viaPeer.Swap(true) {
					log.Print("Registry connected through an approved peer")
				}
				return conn, nil
			}
		}
		return nil, errUnavailable
	}
	lease, err := authority(node, key, dial)
	if err != nil {
		return err
	}
	c.lease = lease
	return nil
}
