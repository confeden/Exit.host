package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"exit.host/pilot"
	"github.com/coder/websocket"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// Continuity is one operator-provisioned pair in one device's gateway.
// The exit advertises it. The entry can connect to just one fixed socket.
// Neither the phone nor the public directory can specify a dial address.
type Continuity struct {
	pair      string
	h3Pair    string
	target    netip.AddrPort
	localPort uint16
	current   func() (time.Time, error)
	busy      atomic.Bool
}

var errPair = errors.New("continuity pair unavailable")

// NewContinuity accepts only named paths from a verified directory.
// Changing either certificate or port requires a fresh operator decision.
func NewContinuity(pair, h3ID string, target netip.AddrPort, self []byte, read func() (pilot.Directory, error)) (*Continuity, error) {
	left, right, ok := strings.Cut(pair, "/")
	if !ok || left == right || left == "" || right == "" || read == nil {
		return nil, errPair
	}
	resolve := func() (pilot.Path, pilot.Path, time.Time, error) {
		d, err := read()
		if err != nil || !time.Now().Before(d.Expires) {
			return pilot.Path{}, pilot.Path{}, time.Time{}, errPair
		}
		var a, b, h3 pilot.Path
		for _, path := range d.Paths {
			if h3ID != "" && path.ID == h3ID && path.Protocol == pilot.Masque {
				h3 = path
			}
			if path.Host == "" || path.Protocol != pilot.WebSocket || len(path.Pin) != sha256.Size {
				continue
			}
			switch path.ID {
			case left:
				a = path
			case right:
				b = path
			}
		}
		if a.Port == 0 || b.Port == 0 || a.Host == b.Host || bytes.Equal(a.Pin, b.Pin) {
			return pilot.Path{}, pilot.Path{}, time.Time{}, errPair
		}
		if h3ID != "" && (h3.Host != b.Host || h3.Port != b.Port || !bytes.Equal(h3.Pin, b.Pin)) {
			return pilot.Path{}, pilot.Path{}, time.Time{}, errPair
		}
		return a, b, d.Expires, nil
	}
	owner, entry, _, err := resolve()
	if err != nil {
		return nil, err
	}
	pin := sha256.Sum256(self)
	c := &Continuity{pair: pair, target: target}
	if h3ID != "" {
		c.h3Pair = left + "/" + h3ID
	}
	if target == (netip.AddrPort{}) {
		if !bytes.Equal(owner.Pin, pin[:]) {
			return nil, errPair
		}
	} else {
		if !bytes.Equal(entry.Pin, pin[:]) || !pilot.PublicIP(target.Addr()) || target.Port() != owner.Port {
			return nil, errPair
		}
		c.localPort = entry.Port
	}
	c.current = func() (time.Time, error) {
		a, b, expiry, err := resolve()
		if err != nil || !owner.Equal(a) || !entry.Equal(b) {
			return time.Time{}, errPair
		}
		return expiry, nil
	}
	return c, nil
}

func (c *Continuity) advertise(w http.ResponseWriter) {
	if c != nil && !c.target.IsValid() {
		if _, err := c.current(); err == nil {
			w.Header().Set(pilot.ContinuityHeader, c.pair)
			if c.h3Pair != "" {
				w.Header().Set(pilot.ContinuityH3Header, c.h3Pair)
			}
		}
	}
}

func (c *Continuity) acceptsRequest(r *http.Request) bool {
	return c != nil && c.target.IsValid() && r.RequestURI == pilot.ContinuityPath &&
		len(r.Header.Values(pilot.ContinuityHeader)) == 1 && c.accepts(r)
}

func (c *Continuity) serve(w http.ResponseWriter, r *http.Request) {
	if !c.acceptsRequest(r) || !c.busy.CompareAndSwap(false, true) {
		http.NotFound(w, r)
		return
	}
	defer c.busy.Store(false)
	c.serveApproved(w, r)
}

// The private hub admits one bridge globally. Community callers apply
// that guard independently per authenticated device.
func (c *Continuity) serveApproved(w http.ResponseWriter, r *http.Request) {
	expiry, err := c.current()
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), expiry)
	defer cancel()
	if r.ProtoMajor == 3 {
		streamer, ok := w.(http3.HTTPStreamer)
		if !ok {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set(pilot.ContinuityHeader, c.h3Pair)
		w.WriteHeader(http.StatusOK)
		if err := http.NewResponseController(w).Flush(); err != nil {
			return
		}
		stream := streamer.HTTPStream()
		defer stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
		defer stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeNoError))
		c.bridge(ctx, stream)
		return
	}
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{pilot.ContinuityProtocol}})
	if err != nil {
		return
	}
	defer ws.CloseNow()
	if ws.Subprotocol() != pilot.ContinuityProtocol {
		return
	}
	down := websocket.NetConn(ctx, ws, websocket.MessageBinary)
	ws.SetReadLimit(64 << 10)
	c.bridge(ctx, down)
}

func (c *Continuity) accepts(r *http.Request) bool {
	pair := r.Header.Get(pilot.ContinuityHeader)
	switch addr := r.Context().Value(http.LocalAddrContextKey).(type) {
	case *net.TCPAddr:
		return addr.Port == int(c.localPort) && r.ProtoMajor == 1 && r.Method == http.MethodGet &&
			r.ContentLength == 0 && pair == c.pair && r.Header.Get("Sec-WebSocket-Protocol") == pilot.ContinuityProtocol
	case *net.UDPAddr:
		return addr.Port == int(c.localPort) && r.ProtoMajor == 3 && r.Method == http.MethodConnect &&
			r.Proto == pilot.ContinuityProtocol && r.ContentLength <= 0 && c.h3Pair != "" && pair == c.h3Pair
	}
	return false
}

func (c *Continuity) bridge(ctx context.Context, down io.ReadWriter) {
	d := net.Dialer{Timeout: time.Second, KeepAlive: -1}
	up, err := d.DialContext(ctx, "tcp", c.target.String())
	if err != nil {
		return
	}
	defer up.Close()
	// Only the enrolled device can start an inner TLS handshake. The exit
	// authenticates it again before any IP packet can reach a forwarding stack.
	ended := make(chan struct{}, 2)
	var activity atomic.Int64
	start := time.Now()
	copyStream := func(to io.Writer, from io.Reader) {
		defer func() { ended <- struct{}{} }()
		buf := make([]byte, 16<<10)
		for {
			n, err := from.Read(buf)
			if n > 0 {
				if written, e := to.Write(buf[:n]); e != nil || written != n {
					return
				}
				activity.Store(int64(time.Since(start)))
			}
			if err != nil || n == 0 {
				return
			}
		}
	}
	go copyStream(up, down)
	go copyStream(down, up)
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ended:
			return
		case <-ticker.C:
			if _, err := c.current(); err != nil || time.Since(start)-time.Duration(activity.Load()) >= 2*time.Minute {
				return
			}
		}
	}
}
