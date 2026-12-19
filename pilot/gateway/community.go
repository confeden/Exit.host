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
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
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
	mesh        *communityMesh
	mu          sync.Mutex
	peers       map[DeviceID]*tenant
	closed      bool
	retiring    sync.WaitGroup
	drainBudget atomic.Int64
	lease       LeaseFunc
	forward     func(*Hub) (*Forwarder, error)
	resolve     Resolve
	dir         func() ([]byte, int64, error)
	attempts    *rate.Limiter
	registry    *rate.Limiter
	pending     chan struct{}
	grace       time.Duration
	resources   atomic.Int64 // Highest sampled cgroup memory or file descriptor percentage.
	renewals    atomic.Int64 // Estimated registry operations per second, in millionths.
}

const registryRate = 4

// SetResourceUse does not evict an owner. A new device can try a different
// signed gateway while this one needs headroom for its existing sessions.
func (c *Community) SetResourceUse(percent int64) {
	c.resources.Store(min(int64(100), max(int64(0), percent)))
}

func (c *Community) pressure() int64 {
	// Leave at least one quarter of the registry budget for probes,
	// promotions, retries and release. A shorter lease costs more to keep.
	renew := c.renewals.Load() * 100 / (registryRate * 1_000_000)
	return max(c.resources.Load()*100/80, renew*100/75)
}

func (c *Community) loadLevel() int64 {
	// Quantize renewal demand and only include memory/FD pressure once
	// headroom is low. An idle process may retain a reusable heap.
	used := c.renewals.Load() * 100 / (registryRate * 750_000)
	if c.resources.Load() >= 60 {
		used = max(used, c.pressure())
	}
	return min(int64(100), used/5*5)
}

func NewCommunity(lease LeaseFunc, resolve Resolve, dir func() ([]byte, int64, error)) *Community {
	return &Community{peers: make(map[DeviceID]*tenant), lease: lease, resolve: resolve, forward: NewForwarder,
		dir: dir, attempts: rate.NewLimiter(6, 24), grace: 7 * time.Second,
		registry: rate.NewLimiter(registryRate, 8), pending: make(chan struct{}, 8)}
}

type tenant struct {
	bridging atomic.Bool
	owner    *Community
	device   DeviceID
	ticket   string
	ctx      context.Context
	cancel   context.CancelFunc
	hub      *Hub
	// Protected by Community.mu.
	users int
	idle  *time.Timer
	// Probe, lease acquisition and expiry are serialized per public key.
	mu          sync.Mutex
	verified    bool
	fwd         *Forwarder
	until       time.Time
	expiry      *time.Timer
	renewalCost int64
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

// Allow TLS 1.3 without a client certificate so active probers receive a
// normal HTTPS cover response and upgraded clients authenticate in-band via
// the TLS exporter. Legacy mTLS clients (0.5.1-0.5.4) remain supported.
func (c *Community) Listen(addr string, cert tls.Certificate) (*Listener, error) {
	if c.lease == nil || c.resolve == nil || c.dir == nil || len(cert.Certificate) == 0 {
		return nil, ErrDenied
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequestClientCert, SessionTicketsDisabled: true}
	return listenHandler(addr, cfg, c)
}

func authenticateDevice(r *http.Request) (DeviceID, bool) {
	if r.TLS == nil {
		return DeviceID{}, false
	}
	if key, ok := pilot.VerifyDeviceAuth(r.Header.Get(pilot.DeviceAuthHeader), r.TLS, r.Host, r.URL.Path); ok {
		return key, true
	}
	if validDevice(*r.TLS) == nil {
		return sha256.Sum256(r.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo), true
	}
	return DeviceID{}, false
}

const coverHTML = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Index</title></head><body><main><p>OK</p></main></body></html>"

func serveCover(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.NotFound(w, r)
		return
	}
	switch r.URL.Path {
	case "/", "/index.html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(coverHTML))
		}
	case "/robots.txt":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte("User-agent: *\nDisallow: /\n"))
		}
	default:
		http.NotFound(w, r)
	}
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
	// Existing sessions above keep their own hub even under pressure.
	// Limit unverified work separately from the cost of live devices.
	if c.pressure() >= 100 || len(c.pending) == cap(c.pending) || !c.attempts.Allow() {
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
	if r.TLS == nil {
		http.NotFound(w, r)
		return
	}
	exactHost := r.Host == r.TLS.ServerName && pilot.ValidName(r.Host)
	if !exactHost {
		host, _, err := net.SplitHostPort(r.Host)
		if err == nil && host == r.TLS.ServerName && pilot.ValidName(host) {
			serveCover(w, r)
			return
		}
		http.NotFound(w, r)
		return
	}
	var entry *Continuity
	switch r.URL.Path {
	case meshPath, registryPath:
		if c.mesh == nil || validDevice(*r.TLS) != nil {
			http.NotFound(w, r)
			return
		}
		c.peerStatus(w, r)
		return
	case pilot.ContinuityPath:
		if c.mesh == nil {
			http.NotFound(w, r)
			return
		}
		entry = c.mesh.match(r)
		if entry == nil {
			http.NotFound(w, r)
			return
		}
	case pilot.IPPath, pilot.StreamPath, pilot.DirectoryPath:
	default:
		serveCover(w, r)
		return
	}
	key, ok := authenticateDevice(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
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
	if entry != nil {
		t.serveEntry(w, r, entry)
		return
	}
	if r.URL.Path != pilot.DirectoryPath {
		w.Header().Set(pilot.LoadHeader, strconv.FormatInt(c.loadLevel(), 10))
		if c.mesh != nil && c.mesh.source(r) == nil {
			c.mesh.advertise(w, key)
		}
	}
	t.hub.ServeHTTP(w, r.WithContext(withDeviceAuth(r.Context())))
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
	if t.owner.pressure() >= 100 {
		return errUnavailable
	}
	start := time.Now()
	ttl, err := t.call("acquire")
	if err != nil || ttl < 10*time.Second || ttl > 5*time.Minute {
		return ErrDenied
	}
	t.arm(start, ttl)
	f, err := t.owner.forward(t.hub)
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
	cost := int64(time.Second * 1_000_000 / (ttl / 3))
	t.owner.renewals.Add(cost - t.renewalCost)
	t.renewalCost = cost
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
		c.renewals.Add(-t.renewalCost)
		t.renewalCost = 0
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
	// A large simultaneous shutdown needs extra time for the paced queue.
	// Individual releases and small outages keep their short deadline.
	deadline := time.Now().Add(max(12*time.Second, time.Duration(t.owner.drainBudget.Load())))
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
	budget := time.Duration(len(c.peers))*time.Second/registryRate + 2*time.Second
	c.drainBudget.Store(int64(min(30*time.Second, budget)))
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
