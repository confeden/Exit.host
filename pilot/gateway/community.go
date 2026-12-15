package gateway

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"log"
	jitter "math/rand/v2"
	"net/http"
	"sync"
	"time"

	"exit.host/pilot"
	"golang.org/x/time/rate"
)

// Each device owns its hub, virtual network stack, DNS sockets and quota.
// Only the issuer knows the relationship between a public key and an account.
type DeviceID = [sha256.Size]byte
type LeaseFunc func(context.Context, DeviceID, string, string) (time.Duration, error)

var ErrDenied = errors.New("device unavailable")

type Community struct {
	mu       sync.Mutex
	peers    map[DeviceID]*tenant
	closed   bool
	retiring sync.WaitGroup
	lease    LeaseFunc
	resolve  Resolve
	dir      func() ([]byte, int64, error)
	attempts *rate.Limiter
	registry *rate.Limiter
	pending  chan struct{}
	grace    time.Duration
}

func NewCommunity(lease LeaseFunc, resolve Resolve, dir func() ([]byte, int64, error)) *Community {
	return &Community{peers: make(map[DeviceID]*tenant), lease: lease, resolve: resolve,
		dir: dir, attempts: rate.NewLimiter(6, 24), grace: 7 * time.Second,
		registry: rate.NewLimiter(4, 8), pending: make(chan struct{}, 8)}
}

type tenant struct {
	owner  *Community
	device DeviceID
	ticket string
	ctx    context.Context
	cancel context.CancelFunc
	hub    *Hub
	// Protected by Community.mu.
	users int
	idle  *time.Timer
	// Probe, lease acquisition and expiry are serialized per public key.
	mu       sync.Mutex
	verified bool
	fwd      *Forwarder
	until    time.Time
	expiry   *time.Timer
}

func validDevice(s tls.ConnectionState) error {
	if len(s.PeerCertificates) != 1 {
		return ErrDenied
	}
	leaf := s.PeerCertificates[0]
	pk, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || pk.Curve != elliptic.P256() || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return ErrDenied
	}
	return nil
}

// Require the client to prove possession during the TLS handshake before
// attempting any account lookup. The private key never leaves the client.
func (c *Community) Listen(addr string, cert tls.Certificate) (*Listener, error) {
	if c.lease == nil || c.resolve == nil || c.dir == nil || len(cert.Certificate) == 0 {
		return nil, ErrDenied
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAnyClientCert, SessionTicketsDisabled: true, VerifyConnection: validDevice}
	return listenHandler(addr, cfg, c)
}

func (c *Community) enter(key DeviceID) *tenant {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	if t := c.peers[key]; t != nil {
		if t.users >= 6 || t.ctx.Err() != nil {
			return nil
		}
		if t.idle != nil {
			t.idle.Stop()
			t.idle = nil
		}
		t.users++
		return t
	}
	// Includes candidates still proving their account. The authoritative
	// online limit is shared across servers and applied on promotion.
	if len(c.peers) >= 40 || !c.attempts.Allow() {
		return nil
	}
	var ticket [24]byte
	rand.Read(ticket[:])
	ctx, cancel := context.WithCancel(context.Background())
	t := &tenant{owner: c, device: key, ticket: base64.RawURLEncoding.EncodeToString(ticket[:]),
		users: 1, ctx: ctx, cancel: cancel, hub: NewHub(c.resolve)}
	t.hub.Directory, t.hub.authorize, t.hub.revoked = c.dir, t.activate, ctx
	c.peers[key] = t
	return t
}

func (t *tenant) call(action string) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(t.ctx, 4*time.Second)
	defer cancel()
	return t.request(ctx, action)
}

const (
	expiryMargin   = 2 * time.Second
	releaseTimeout = 3 * time.Second
)

// HTTP/2 multiplexes many requests on a single connection. Bound both
// outstanding requests and their start rate across the node. Wait before
// signing so queued operations keep fresh timestamps and nonces.
func (t *tenant) request(ctx context.Context, action string) (time.Duration, error) {
	c := t.owner
	select {
	case c.pending <- struct{}{}:
		defer func() { <-c.pending }()
	case <-ctx.Done():
		return 0, errUnavailable
	}
	if err := c.registry.Wait(ctx); err != nil || ctx.Err() != nil {
		return 0, errUnavailable
	}
	if action == "release" {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, releaseTimeout)
		defer cancel()
	}
	return c.lease(ctx, t.device, t.ticket, action)
}

func (t *tenant) probe() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ctx.Err() != nil {
		return ErrDenied
	}
	if !t.verified {
		if _, err := t.call("probe"); err != nil {
			return err
		}
		t.verified = true
	}
	return nil
}

func (c *Community) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || validDevice(*r.TLS) != nil || r.Host != r.TLS.ServerName ||
		!pilot.ValidName(r.Host) || (r.URL.Path != pilot.IPPath && r.URL.Path != pilot.StreamPath &&
		r.URL.Path != pilot.DirectoryPath) {
		http.Error(w, "unavailable", http.StatusForbidden)
		return
	}
	key := sha256.Sum256(r.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
	t := c.enter(key)
	if t == nil {
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	defer t.leave()
	if t.probe() != nil {
		http.Error(w, "unavailable", http.StatusForbidden)
		return
	}
	t.hub.ServeHTTP(w, r)
}

func (t *tenant) activate() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ctx.Err() != nil || !t.verified {
		return ErrDenied
	}
	if t.fwd != nil {
		if !time.Now().Before(t.until) {
			return ErrDenied
		}
		return nil
	}
	start := time.Now()
	ttl, err := t.call("acquire")
	if err != nil || ttl < 10*time.Second || ttl > 5*time.Minute {
		return ErrDenied
	}
	t.arm(start, ttl)
	f, err := NewForwarder(t.hub)
	if err != nil {
		t.cancel()
		go t.dispose()
		return err
	}
	t.fwd = f
	go t.maintain(ttl)
	return nil
}

// Anchor expiry before sending the request. A stalled renew call cannot
// extend a reservation or keep an expired forwarding stack alive.
func (t *tenant) arm(start time.Time, ttl time.Duration) {
	if t.expiry != nil {
		t.expiry.Stop()
	}
	deadline := start.Add(ttl - expiryMargin)
	t.until = deadline
	t.expiry = time.AfterFunc(time.Until(deadline), func() {
		t.mu.Lock()
		current := t.until == deadline
		if current {
			t.cancel()
		}
		t.mu.Unlock()
		if current {
			t.dispose()
		}
	})
}

func (t *tenant) maintain(ttl time.Duration) {
	timer := time.NewTimer(ttl / 3)
	defer timer.Stop()
	for {
		select {
		case <-t.ctx.Done():
			return
		case start := <-timer.C:
			span, err := t.call("renew")
			if errors.Is(err, ErrDenied) {
				t.dispose()
				return
			}
			if err != nil || span < 10*time.Second || span > 5*time.Minute {
				timer.Reset(8 * time.Second)
				continue
			}
			t.mu.Lock()
			if t.ctx.Err() != nil || !time.Now().Before(t.until) {
				t.mu.Unlock()
				t.dispose()
				return
			}
			t.arm(start, span)
			t.mu.Unlock()
			timer.Reset(span / 3)
		}
	}
}

func (t *tenant) leave() {
	c := t.owner
	delay := c.grace
	t.mu.Lock()
	if t.fwd == nil {
		delay = 0
	}
	t.mu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	t.users--
	if t.users != 0 || c.peers[t.device] != t {
		return
	}
	t.idle = time.AfterFunc(delay, func() {
		c.mu.Lock()
		if t.users != 0 || c.peers[t.device] != t {
			c.mu.Unlock()
			return
		}
		t.cancel()
		c.mu.Unlock()
		t.dispose()
	})
}

func (t *tenant) dispose() {
	t.cancel()
	c := t.owner
	c.mu.Lock()
	if c.peers[t.device] != t {
		c.mu.Unlock()
		return
	}
	if t.idle != nil {
		t.idle.Stop()
	}
	// Close must also await a disposal that has already left the map.
	c.retiring.Add(1)
	defer c.retiring.Done()
	delete(c.peers, t.device)
	c.mu.Unlock()
	t.mu.Lock()
	leased := t.expiry != nil
	until := t.until
	if leased {
		t.expiry.Stop()
	}
	f := t.fwd
	t.mu.Unlock()
	if f != nil {
		f.Close()
	}
	if leased {
		t.release(until)
	}
}

// Retry a lost release once, outside all locks. The issuer signs each request
// afresh. The registry only removes the original device, node and ticket, so
// a late retry cannot remove a new reservation after a lost acknowledgement.
func (t *tenant) release(until time.Time) {
	// A full node takes up to ten seconds to start forty releases with
	// an empty burst allowance. The network timeout starts after queuing.
	deadline := time.Now().Add(12 * time.Second)
	if end := until.Add(expiryMargin); end.Before(deadline) {
		deadline = end
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	send := func() error {
		_, err := t.request(ctx, "release")
		return err
	}
	err := send()
	if err == nil {
		return
	}
	delay := 200*time.Millisecond + jitter.N(400*time.Millisecond)
	if errors.Is(err, errUnavailable) && ctx.Err() == nil && time.Until(until) > delay+releaseTimeout {
		time.Sleep(delay)
		if ctx.Err() == nil && time.Now().Before(until) && send() == nil {
			log.Print("Lease release recovered on retry.")
			return
		}
	}
	log.Print("Lease release failed. Reservation will expire.")
}

func (c *Community) Close() {
	c.mu.Lock()
	c.closed = true
	list := make([]*tenant, 0, len(c.peers))
	for _, t := range c.peers {
		list = append(list, t)
	}
	c.mu.Unlock()
	var wg sync.WaitGroup
	for _, t := range list {
		wg.Go(t.dispose)
	}
	wg.Wait()
	// Admission has stopped and each peer in the snapshot has passed
	// the removal lock. No further disposals can join the wait group.
	c.retiring.Wait()
}
