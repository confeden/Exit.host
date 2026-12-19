package pilot

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

const (
	ContinuityHeader   = "Exit-Continuity"
	ContinuityH3Header = "Exit-Continuity-H3"
	BackupHeader       = "Exit-Backup"
	BackupH3Header     = "Exit-Backup-H3"
	LoadHeader         = "Exit-Load"
	ContinuityPath     = "/continuity"
	ContinuityProtocol = "exit-continuity-v1"
	entrySetupLimit    = 1500 * time.Millisecond
)

// An authenticated exit may nominate two other listed gateways. Each
// offer contains only path IDs, never a new address or key.
type entryOffers struct {
	tls, h3, backup, backupH3 string
	load                      int
	measured                  bool
}

// Only an early attempt on the interrupted radio can briefly postpone
// borrowing cellular. The peer must have accepted the authenticated
// entry stream. This signal never authorizes or activates a route.
type entrySetup struct {
	network  int64
	until    time.Time
	accepted atomic.Bool
}

type entrySetupKey struct{}

func entryAccepted(ctx context.Context) {
	if setup, ok := ctx.Value(entrySetupKey{}).(*entrySetup); ok {
		setup.accepted.Store(true)
	}
}

// EntryWait reports time left in the original setup budget for the
// interrupted network. Reading it cannot start or extend an attempt.
func (c *Client) EntryWait(network int64) time.Duration {
	setup := c.entryProof.Load()
	if setup == nil || setup.network != network || !setup.accepted.Load() || c.ctx.Err() != nil {
		return 0
	}
	return max(0, time.Until(setup.until))
}

func readOffers(h http.Header) entryOffers {
	one := func(key string) string {
		if v := h.Values(key); len(v) == 1 && len(v[0]) <= 128 {
			return v[0]
		}
		return ""
	}
	value, err := strconv.Atoi(one(LoadHeader))
	return entryOffers{tls: one(ContinuityHeader), h3: one(ContinuityH3Header),
		backup: one(BackupHeader), backupH3: one(BackupH3Header), load: value,
		measured: err == nil && value >= 0 && value <= 100}
}

func offers(l Link) entryOffers {
	switch link := l.(type) {
	case *datagrams:
		return link.offer
	case *stream:
		return link.offer
	default:
		return entryOffers{}
	}
}

// On a new network, try the stream over QUIC first. Keep the existing
// TLS entry available for networks that cannot carry datagrams. Require
// both offers to reference the same signed exit and entry socket.
func (c cooldown) handoverEntries(d Directory, owner Path, network int64, hints entryOffers, now time.Time) []Route {
	entries := c.pairedEntries(d, owner, network, hints.tls, hints.h3, now)
	if len(entries) == 0 && hints.backup != "" {
		entries = c.pairedEntries(d, owner, network, hints.backup, hints.backupH3, now)
	}
	return entries
}

func (c cooldown) pairedEntries(d Directory, owner Path, network int64, streamID, datagramID string, now time.Time) []Route {
	p, ok := continuityPath(d, owner, streamID)
	if !ok || p.via.Protocol != WebSocket {
		return nil
	}
	var result []Route
	if q, ok := c.entryRoute(d, owner, network, datagramID, now); ok &&
		q.Path.via.Protocol == Masque && q.Path.ID == p.ID && q.Path.via.gatewayID() == p.via.gatewayID() &&
		q.Path.via.Host == p.via.Host && q.Path.via.Port == p.via.Port && q.Path.via.Address == p.via.Address {
		result = append(result, q)
	}
	if !c[pathKey{network, p.via.ID}].After(now) {
		result = append(result, Route{p, network})
	}
	return result
}

// On the network that just failed, prefer a different outer transport.
// Leave the other slot for a direct attempt on the same exit.
func (c cooldown) recoveryEntry(d Directory, owner Path, network int64, hints entryOffers, now time.Time) (Route, bool) {
	entries := c.handoverEntries(d, owner, network, hints, now)
	if len(entries) == 0 {
		return Route{}, false
	}
	if len(entries) == 2 && owner.Protocol == Masque {
		return entries[1], true
	}
	return entries[0], true
}

func (c cooldown) planHandover(choices []Route, d Directory, owner Path, hints entryOffers, now time.Time) []Route {
	network := choices[0].Network
	entries := c.handoverEntries(d, owner, network, hints, now)
	if len(entries) == 0 {
		return choices
	}
	// With two entry transports, let the first two attempts use different
	// protocols as well as different hosts. QUIC migration runs before this.
	if len(entries) == 2 && choices[0].Path.Protocol == Masque {
		for i, r := range choices {
			if r.Network == network && r.Path.Protocol == WebSocket && r.Path.gatewayID() == owner.gatewayID() {
				choices[0], choices[i] = choices[i], choices[0]
				break
			}
		}
	}
	return slices.Insert(choices, 1, entries...)
}

func continuityPath(d Directory, previous Path, offer string) (Path, bool) {
	owner, entry, ok := strings.Cut(offer, "/")
	if !ok || previous.via != nil || !label.MatchString(owner) || !label.MatchString(entry) {
		return Path{}, false
	}
	var a, b Path
	for _, p := range d.Paths {
		if p.via != nil {
			continue
		}
		switch p.ID {
		case owner:
			a = p
		case entry:
			b = p
		}
	}
	if a.Protocol != WebSocket || (b.Protocol != WebSocket && b.Protocol != Masque) ||
		a.gatewayID() != previous.gatewayID() || a.gatewayID() == b.gatewayID() {
		return Path{}, false
	}
	if (a.Host == "" || b.Host == "") && !(a.Address.Addr().IsLoopback() && b.Address.Addr().IsLoopback()) {
		return Path{}, false
	}
	a.via = &b
	return a, true
}

func (c cooldown) entryRoute(d Directory, owner Path, network int64, offer string, now time.Time) (Route, bool) {
	p, ok := continuityPath(d, owner, offer)
	if !ok || c[pathKey{network, p.via.ID}].After(now) {
		return Route{}, false
	}
	return Route{p, network}, true
}

// Never extend the queue lifetime for a radio change. An active stream
// can be between two writes when Android withdraws its only network.
// A new connection or pending DNS query still needs prompt recovery.
func (f tcpFlight) continuityDeadline(requested, lastPayload, dnsDue time.Time) time.Time {
	if dnsDue.IsZero() {
		if !requested.IsZero() && f.length > 0 && f.flags == 0 {
			return requested.Add(queuedLifetime)
		}
		if requested.IsZero() && !lastPayload.IsZero() {
			return lastPayload.Add(queuedLifetime)
		}
	}
	return time.Time{}
}

func establishedPayload(b []byte) bool {
	if len(b) <= 40 || b[9] != 6 || b[33]&0x17 != 0x10 {
		return false
	}
	header := 20 + int(b[32]>>4)*4
	return header >= 40 && header < len(b)
}

// A paired entry can fail just after an elective move. Recheck the
// previous direct route first if that radio is still eligible. The
// preference can only reorder an exact path in the current signed plan.
func (c cooldown) recoverEntry(choices []Route, previous *Route, preferred map[int64]Path, now time.Time) {
	if previous == nil || previous.Path.via == nil {
		return
	}
	for i, r := range choices {
		if r.Network == previous.Network || r.Path.via != nil ||
			r.Path.gatewayID() != previous.Path.gatewayID() ||
			c[pathKey{r.Network, r.Path.ID}].After(now) {
			continue
		}
		if known, ok := preferred[r.Network]; ok && r.Path.Equal(known) {
			copy(choices[1:i+1], choices[:i])
			choices[0] = r
			return
		}
	}
}

// Keep the direct attempt and its designated entry ahead of an independent
// exit while there is still time to preserve an outstanding TCP payload.
func (c cooldown) withContinuity(choices []Route, d Directory, previous *Route, offer entryOffers, until, now time.Time, probing bool) []Route {
	if previous == nil || len(choices) < 2 || until.Sub(now) < time.Second ||
		choices[0].Path.gatewayID() != previous.Path.gatewayID() {
		return choices
	}
	if probing && choices[0].Network != previous.Network {
		// This plan runs only after a direct QUIC migration fails. Do not
		// spend a second slot repeating that same attempt. Both entries
		// share the old deadline and the next free slot goes to the
		// independent exit. A successful migration cancels the entire plan.
		entries := c.handoverEntries(d, previous.Path, choices[0].Network, offer, now)
		if len(entries) == 2 {
			choices[0], choices[1] = choices[1], choices[0]
			return slices.Insert(choices, 0, entries...)
		}
	}
	r, ok := c.recoveryEntry(d, previous.Path, choices[0].Network, offer, now)
	if !ok {
		return choices
	}
	if offer.backup != "" && until.Sub(now) > entrySetupLimit+time.Second {
		backup := entryOffers{tls: offer.backup, h3: offer.backupH3}
		if spare, ok := c.recoveryEntry(d, previous.Path, choices[0].Network, backup, now); ok &&
			spare.Path.via.gatewayID() != r.Path.via.gatewayID() {
			return slices.Insert(choices, 1, r, spare)
		}
	}
	return slices.Insert(choices, 1, r)
}

// Retry a different signed transport or port on each opportunity. A
// persistently unavailable UDP path must not trap a transfer on the entry.
func nextDirect(d Directory, active Route, last string) (Route, bool) {
	start := 0
	for i, path := range d.Paths {
		if path.ID == last {
			start = i + 1
			break
		}
	}
	for i := range d.Paths {
		p := d.Paths[(start+i)%len(d.Paths)]
		if p.gatewayID() == active.Path.gatewayID() && p.via == nil {
			return Route{p, active.Network}, true
		}
	}
	return Route{}, false
}

func (c *candidate) directReview(now time.Time) time.Time {
	if c.route.Path.via == nil {
		return time.Time{}
	}
	if c.returnBaseline > 0 {
		return now.Add(comparisonInterval)
	}
	return now.Add(20 * time.Second)
}

// Use a single checked direct attempt without interrupting the working
// entry. There is no background timer or radio request to force a return.
func (c *Client) tryDirect(ctx context.Context, route Route, gen int, baseline time.Duration) {
	if baseline > 0 {
		c.compare(ctx, []Route{route}, baseline, c.t.on(route.Network).attempt, gen)
		return
	}
	limited, stop := context.WithTimeout(ctx, c.t.on(route.Network).attempt)
	defer stop()
	backup, err := prepare(limited, route, c.open, &c.overhead)
	result := outcome{generation: gen, candidate: backup, comparison: true}
	if err != nil {
		result.stage = "direct"
	}
	select {
	case c.results <- result:
	case <-ctx.Done():
		if backup != nil {
			backup.close()
		}
	}
}

// The outer connection authenticates the ingress and the enrolled device.
// The inner TLS stream independently authenticates the original gateway
// and the same device. No private key or IP packet is handed to the entry.
func (d Dialer) continueSession(ctx context.Context, p Path, network int64, owner *tls.Config) (Link, error) {
	entry := *p.via
	if entry.via != nil || (entry.Protocol != WebSocket && entry.Protocol != Masque) ||
		p.Protocol != WebSocket || p.gatewayID() == entry.gatewayID() {
		return nil, errors.New("invalid continuity pair")
	}
	conf, err := entry.TLS(d.Identity)
	if err != nil {
		return nil, err
	}
	destination, record, err := d.destination(ctx, entry, conf.ServerName, network)
	if err != nil {
		return nil, err
	}
	pair := p.ID + "/" + entry.ID
	var pipe net.Conn
	if entry.Protocol == Masque {
		pipe, err = d.openH3Entry(ctx, destination, network, conf, pair)
	} else {
		pipe, err = d.openTLSEntry(ctx, destination, network, conf, pair)
	}
	if err != nil {
		record(false)
		return nil, err
	}
	record(true)
	entryAccepted(ctx)
	// A connection which wins outlives the attempt context. Abort any
	// unfinished inner TLS handshake immediately if the race is canceled.
	abort := context.AfterFunc(ctx, func() { _ = pipe.Close() })
	var used atomic.Bool
	var headers http.Header
	var client *http.Client
	if d.useInBandAuth(p) {
		ownerNoCert := owner.Clone()
		ownerNoCert.Certificates = nil
		ownerNoCert.NextProtos = []string{"http/1.1"}
		tlsConn := tls.Client(pipe, ownerNoCert)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = abort()
			_ = pipe.Close()
			return nil, errors.New("continuity owner unavailable")
		}
		st := tlsConn.ConnectionState()
		auth, err := SignDeviceAuth(d.Identity, st.ExportKeyingMaterial, ownerNoCert.ServerName, StreamPath)
		if err != nil {
			_ = abort()
			_ = tlsConn.Close()
			return nil, errors.New("continuity owner unavailable")
		}
		headers = make(http.Header)
		headers.Set(DeviceAuthHeader, auth)
		client = &http.Client{Transport: &http.Transport{
			DisableCompression: true, DisableKeepAlives: true,
			MaxResponseHeaderBytes: 8192,
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				if used.Swap(true) {
					return nil, errors.New("continuity stream already used")
				}
				return tlsConn, nil
			},
		}, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect refused") }}
	} else {
		client = &http.Client{Transport: &http.Transport{
			TLSClientConfig: owner, DisableCompression: true, DisableKeepAlives: true,
			MaxResponseHeaderBytes: 8192,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				if used.Swap(true) {
					return nil, errors.New("continuity stream already used")
				}
				return pipe, nil
			},
		}, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect refused") }}
	}
	inner, _, err := websocket.Dial(ctx, "wss://"+owner.ServerName+StreamPath, &websocket.DialOptions{
		HTTPClient: client, HTTPHeader: headers, Subprotocols: []string{StreamProtocol},
	})
	if !abort() || err != nil || inner.Subprotocol() != StreamProtocol {
		_ = pipe.Close()
		if inner != nil {
			_ = inner.CloseNow()
		}
		return nil, errors.New("continuity owner unavailable")
	}
	return &continued{Link: WebSocketLink(inner), outer: pipe}, nil
}

type continued struct {
	Link
	outer net.Conn
}

func (c *continued) Close() error {
	_ = c.outer.Close()
	return c.Link.Close()
}

type tlsEntry struct {
	net.Conn
	ws *websocket.Conn
}

func (p *tlsEntry) Close() error { return p.ws.CloseNow() }

func (d Dialer) openTLSEntry(ctx context.Context, dest Path, network int64, conf *tls.Config, pair string) (net.Conn, error) {
	headers := make(http.Header)
	headers.Set(ContinuityHeader, pair)
	ws, _, err := websocket.Dial(ctx, "wss://"+conf.ServerName+ContinuityPath, &websocket.DialOptions{
		HTTPClient: d.httpClient(dest, network, conf), HTTPHeader: headers,
		Subprotocols: []string{ContinuityProtocol},
	})
	if err != nil {
		return nil, err
	}
	if ws.Subprotocol() != ContinuityProtocol {
		_ = ws.CloseNow()
		return nil, errors.New("entry rejected continuity")
	}
	pipe := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
	ws.SetReadLimit(64 << 10)
	return &tlsEntry{Conn: pipe, ws: ws}, nil
}
