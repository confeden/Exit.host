// Package gateway implements isolated device hubs for private and community gateways.
package gateway

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"exit.host/pilot"
	"github.com/coder/websocket"
	connectip "github.com/quic-go/connect-ip-go"
)

// A single forwarding stack outlives connections. Already-open TCP and
// connected UDP sockets therefore do not belong to an individual transport.
type Hub struct {
	Resolve    Resolve
	Input      func([]byte)
	Directory  func() ([]byte, int64, error)
	Continuity *Continuity
	// Shared listeners obtain a device lease after preflight and before any
	// public data is forwarded. Existing single-device listeners use nil.
	authorize func() error
	revoked   context.Context
	active    atomic.Pointer[session]
	draining  atomic.Pointer[session]
	promote   sync.Mutex
	slots     chan struct{}
}

type session struct {
	link       pilot.Link
	mu         sync.Mutex
	once       sync.Once
	activation []byte // Immutable first token, guarded by Hub.promote.
}

func (s *session) close() { s.once.Do(func() { _ = s.link.Close() }) }

func NewHub(resolve Resolve) *Hub { return &Hub{Resolve: resolve, slots: make(chan struct{}, 6)} }

func (s *session) send(b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.link.Write(b)
}

// Keep exactly one return route. The previous uplink may finish packets
// already sent by this same authenticated device before it received the ACK.
func (h *Hub) activate(s *session, token []byte) error {
	h.promote.Lock()
	defer h.promote.Unlock()
	// Serialize the ACK ahead of data on the new downlink.
	s.mu.Lock()
	defer s.mu.Unlock()
	old := h.active.Load()
	// QUIC DATAGRAM can lose either leg of the activation exchange.
	// A repeated token can only obtain the same acknowledgement while
	// this session still owns the return route. Never promote it twice.
	if s.activation != nil {
		if old == s && bytes.Equal(s.activation, token) {
			return s.link.Write(pilot.Control(token, true))
		}
		return nil
	}
	s.activation = bytes.Clone(token)
	if older := h.draining.Swap(old); older != nil && older != old {
		go older.close()
	}
	h.active.Store(s)
	if old != nil {
		time.AfterFunc(pilot.DrainWindow, func() {
			if h.draining.CompareAndSwap(old, nil) {
				old.close()
			}
		})
	}
	return s.link.Write(pilot.Control(token, true))
}

func (h *Hub) Output(b []byte) {
	s := h.active.Load()
	if s == nil {
		return
	}
	if err := s.send(b); err != nil {
		h.active.CompareAndSwap(s, nil)
		s.close()
	}
}

type deviceAuthContextKey struct{}

func withDeviceAuth(ctx context.Context) context.Context {
	return context.WithValue(ctx, deviceAuthContextKey{}, true)
}

func hasDeviceAuth(ctx context.Context) bool {
	ok, _ := ctx.Value(deviceAuthContextKey{}).(bool)
	return ok
}

func (h *Hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || (len(r.TLS.PeerCertificates) != 1 && !hasDeviceAuth(r.Context())) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Host != r.TLS.ServerName || !pilot.ValidName(r.Host) {
		http.Error(w, "invalid authority", http.StatusMisdirectedRequest)
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == pilot.DirectoryPath && h.Directory != nil:
		raw, revision, err := h.Directory()
		if err != nil || len(raw) > pilot.MaxProfile {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		tag := pilot.RevisionTag(revision)
		w.Header().Set("ETag", tag)
		w.Header().Set("Cache-Control", "private, no-store")
		if r.Header.Get("If-None-Match") == tag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if bytes.HasPrefix(raw, []byte("{")) {
			w.Header().Set("Content-Type", "application/json")
		} else {
			w.Header().Set("Content-Type", "text/plain; charset=us-ascii")
		}
		_, _ = w.Write(raw)
	case r.URL.Path == pilot.ContinuityPath && ((r.ProtoMajor == 1 && r.Method == http.MethodGet) ||
		(r.ProtoMajor == 3 && r.Method == http.MethodConnect)):
		h.Continuity.serve(w, r)
	case r.ProtoMajor == 3 && r.URL.Path == pilot.IPPath:
		template, err := pilot.Template(r.TLS.ServerName)
		if err != nil {
			http.Error(w, "invalid gateway", http.StatusBadRequest)
			return
		}
		req, err := connectip.ParseProxyRequest(r, template)
		if err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		h.Continuity.advertise(w)
		conn, err := new(connectip.Proxy).Proxy(w, req)
		if err != nil {
			return
		}
		defer conn.Close()
		if conn.AssignAddresses([]netip.Prefix{pilot.ClientPrefix}) != nil || conn.AdvertiseRoute([]connectip.IPRoute{pilot.DefaultRoute}) != nil {
			return
		}
		h.serve(r.Context(), pilot.MasqueLink(conn))
	case r.ProtoMajor == 1 && r.Method == http.MethodGet && r.URL.Path == pilot.StreamPath:
		h.Continuity.advertise(w)
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{pilot.StreamProtocol}})
		if err != nil {
			return
		}
		defer ws.CloseNow()
		if ws.Subprotocol() != pilot.StreamProtocol {
			return
		}
		h.serve(r.Context(), pilot.WebSocketLink(ws))
	default:
		http.NotFound(w, r)
	}
}

func (h *Hub) serve(ctx context.Context, link pilot.Link) {
	s := &session{link: link}
	if h.revoked != nil {
		stop := context.AfterFunc(h.revoked, s.close)
		defer stop()
	}
	defer h.active.CompareAndSwap(s, nil)
	defer h.draining.CompareAndSwap(s, nil)
	// A radio can disappear between a successful handshake and activation.
	// Bound unfinished candidates without sending periodic keepalives.
	preflight := time.AfterFunc(12*time.Second, s.close)
	defer preflight.Stop()
	b := make([]byte, pilot.MTU+1)
	var checked, dnsOK, committed bool
	for {
		n, err := link.Read(b)
		if err != nil {
			return
		}
		packet := b[:n]
		src, dst, ok := pilot.IPv4(packet)
		if !ok || src != pilot.ClientIP {
			continue
		}
		if dst == pilot.ControlIP {
			body := pilot.ControlBody(packet, false)
			if len(body) < 1+pilot.TokenLength {
				continue
			}
			switch body[0] {
			case pilot.Check:
				if len(packet) != pilot.MTU {
					continue
				}
				checked = true
			case pilot.Activate:
				if !checked || !dnsOK || len(body) != 1+pilot.TokenLength || (!committed && !preflight.Stop()) {
					continue
				}
				if !committed && h.authorize != nil && h.authorize() != nil {
					return
				}
				committed = true
				if h.activate(s, body) != nil {
					return
				}
				continue
			case pilot.Pulse:
				if h.active.Load() != s || len(body) != 1+pilot.TokenLength {
					continue
				}
			default:
				continue
			}
			if s.send(pilot.Control(body, true)) != nil {
				return
			}
			continue
		}
		// Before promotion only a fixed lookup is accepted. An unpublished
		// candidate cannot send arbitrary traffic or steal the return route.
		if !committed {
			if !checked || (dst != pilot.DNS[0] && dst != pilot.DNS[1]) {
				continue
			}
			ans, err := h.checkDNS(ctx, dst, pilot.DNSProbeBody(packet, false))
			if err != nil {
				return
			}
			dnsOK = true
			if s.send(pilot.DNSProbePacket(dst, ans, true)) != nil {
				return
			}
			continue
		}
		if owner := h.active.Load(); owner != nil && (owner == s || h.draining.Load() == s) && h.Input != nil {
			h.Input(packet)
		}
	}
}

func (h *Hub) checkDNS(ctx context.Context, dst netip.Addr, q []byte) ([]byte, error) {
	if len(q) < 12 || !bytes.Equal(q, pilot.DNSQuestion(binary.BigEndian.Uint16(q))) {
		return nil, errors.New("invalid path check")
	}
	first := 0
	if dst == pilot.DNS[1] {
		first = 1
	}
	return resolvePair(ctx, h.Resolve, first, bytes.Clone(q))
}
