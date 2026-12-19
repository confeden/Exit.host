package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"log"
	jitter "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"exit.host/pilot"
)

// The dial address and the independent peer credential are operator inputs.
// A catalog alone cannot make a node connect to a new address or trust a peer.
type MeshConfig struct {
	Local string
	Peers []MeshPeer
}

type MeshPeer struct {
	Path    string
	Target  netip.AddrPort
	PeerPin []byte
	// Optional, explicitly directional registry redundancy. The receiving
	// side fixes its own destination. It never accepts a caller's address.
	RegistryTarget netip.AddrPort
	UseRegistry    bool
}

const (
	meshPath    = "/community/peer"
	meshFresh   = 40 * time.Second
	bridgeProbe = 25 * time.Second
)

var errMesh = errors.New("invalid community peer configuration")

type meshLink struct {
	remote            pilot.Path
	target            netip.AddrPort
	pin               [sha256.Size]byte
	offer, entry      *Continuity
	received, checked atomic.Int64
	load              atomic.Int64
	registry          *Continuity
	standby           bool
	permits           chan struct{}
}

type communityMesh struct {
	identity tls.Certificate
	local    pilot.Path
	links    []*meshLink
}

func signedSocket(d pilot.Directory, id string) (pilot.Path, string, error) {
	for _, a := range d.Paths {
		if a.ID != id || a.Protocol != pilot.WebSocket || a.Host == "" || len(a.Pin) != sha256.Size {
			continue
		}
		for _, b := range d.Paths {
			if b.Host == a.Host && b.Port == a.Port && b.Protocol == pilot.Masque && bytes.Equal(a.Pin, b.Pin) {
				return a, b.ID, nil
			}
		}
	}
	return pilot.Path{}, "", errMesh
}

// ConfigureMesh must run before Listen. The peer key is used only for
// outbound control requests. Data sessions still authenticate the device
// twice and are forwarded only by the gateway that owns its reservation.
func (c *Community) ConfigureMesh(config MeshConfig, peer tls.Certificate, server []byte, read func() (pilot.Directory, error)) error {
	if read == nil || len(peer.Certificate) != 1 || peer.PrivateKey == nil || len(config.Peers) == 0 || len(config.Peers) > 31 {
		return errMesh
	}
	d, err := read()
	if err != nil || d.Region != "community" || d.Tier != "FREE" {
		return errMesh
	}
	local, h3, err := signedSocket(d, config.Local)
	if err != nil || sha256.Sum256(server) != [32]byte(local.Pin) || bytes.Equal(peer.Certificate[0], server) {
		return errMesh
	}
	m := &communityMesh{identity: peer, local: local}
	seenPins := map[[32]byte]bool{sha256.Sum256(peer.Certificate[0]): true}
	seenHosts := map[string]bool{local.Host: true}
	seenIPs := map[netip.Addr]bool{}
	for _, cfg := range config.Peers {
		remote, other, err := signedSocket(d, cfg.Path)
		if err != nil || len(cfg.PeerPin) != 32 || seenPins[[32]byte(cfg.PeerPin)] || seenHosts[remote.Host] ||
			!cfg.Target.Addr().Is4() || seenIPs[cfg.Target.Addr()] || bytes.Equal(remote.Pin, cfg.PeerPin) ||
			sha256.Sum256(server) == [32]byte(cfg.PeerPin) {
			return errMesh
		}
		offer, err := NewContinuity(local.ID+"/"+remote.ID, other, netip.AddrPort{}, server, read)
		if err != nil {
			return errMesh
		}
		entry, err := NewContinuity(remote.ID+"/"+local.ID, h3, cfg.Target, server, read)
		if err != nil {
			return errMesh
		}
		link := &meshLink{remote: remote, target: cfg.Target, pin: [32]byte(cfg.PeerPin), offer: offer, entry: entry}
		if cfg.RegistryTarget != (netip.AddrPort{}) {
			if cfg.UseRegistry || cfg.RegistryTarget.Port() != 443 || !pilot.PublicIP(cfg.RegistryTarget.Addr()) {
				return errMesh
			}
			link.registry = &Continuity{target: cfg.RegistryTarget, current: entry.current}
			link.permits = make(chan struct{}, 6)
		}
		link.standby = cfg.UseRegistry
		m.links = append(m.links, link)
		seenPins[link.pin], seenHosts[remote.Host], seenIPs[cfg.Target.Addr()] = true, true, true
	}
	c.mesh = m
	return nil
}

func (l *meshLink) ready(now time.Time) bool {
	recent := func(stamp int64) bool {
		age := now.Sub(time.Unix(0, stamp))
		return stamp != 0 && age >= 0 && age < meshFresh
	}
	return recent(l.checked.Load()) && recent(l.received.Load())
}

func (m *communityMesh) source(r *http.Request) *meshLink {
	addr, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return nil
	}
	for _, l := range m.links {
		if l.target.Addr() == addr.Addr().Unmap() {
			return l
		}
	}
	return nil
}

// Only the pinned peer at its fixed address can read the coarse pressure
// level. No directory, device identifier, account or traffic data is sent.
func (c *Community) peerStatus(w http.ResponseWriter, r *http.Request) {
	m := c.mesh
	l := m.source(r)
	if l == nil || len(r.TLS.PeerCertificates) != 1 || r.Host != m.local.Host || r.ProtoMajor != 1 || r.Method != http.MethodGet ||
		(r.RequestURI != meshPath && r.RequestURI != registryPath) || r.ContentLength != 0 || sha256.Sum256(r.TLS.PeerCertificates[0].Raw) != l.pin {
		http.NotFound(w, r)
		return
	}
	if _, err := l.entry.current(); err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	if r.RequestURI == registryPath {
		l.serveRegistry(w, r)
		return
	}
	l.received.Store(time.Now().UnixNano())
	w.Header().Set(pilot.LoadHeader, strconv.FormatInt(c.loadLevel(), 10))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (m *communityMesh) poll(ctx context.Context, l *meshLink) bool {
	if _, err := l.offer.current(); err != nil {
		return false
	}
	conf, err := l.remote.TLS(m.identity)
	if err != nil {
		return false
	}
	limited, stop := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer stop()
	req, err := http.NewRequestWithContext(limited, http.MethodGet, "https://"+l.remote.Host+meshPath, nil)
	if err != nil {
		return false
	}
	transport := &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 4096,
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := tls.Dialer{Config: conf, NetDialer: &net.Dialer{KeepAlive: -1}}
			return d.DialContext(ctx, "tcp", l.target.String())
		}}
	defer transport.CloseIdleConnections()
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	v, err := strconv.ParseInt(resp.Header.Get(pilot.LoadHeader), 10, 16)
	if resp.StatusCode != http.StatusNoContent || err != nil || v < 0 || v > 100 {
		return false
	}
	l.load.Store(v)
	l.checked.Store(time.Now().UnixNano())
	return true
}

// RunMesh is passive when no peer set was provisioned. One slow neighbor
// cannot hold up another neighbor or a device's handshake.
func (c *Community) RunMesh(ctx context.Context) {
	m := c.mesh
	if m == nil {
		return
	}
	var wg sync.WaitGroup
	for _, l := range m.links {
		wg.Go(func() {
			delay := time.Duration(0)
			for ctx.Err() == nil {
				select {
				case <-ctx.Done():
					return
				case <-time.After(delay):
				}
				if m.poll(ctx, l) {
					delay = 12*time.Second + jitter.N(3*time.Second)
				} else {
					l.checked.Store(0)
					delay = 6*time.Second + jitter.N(3*time.Second)
				}
			}
		})
	}
	last := -1
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case now := <-tick.C:
			active := 0
			for _, l := range m.links {
				if l.ready(now) {
					active++
				}
			}
			if active != last {
				log.Printf("Community neighbors ready: %d/%d", active, len(m.links))
				last = active
			}
		}
	}
}

func (m *communityMesh) advertise(w http.ResponseWriter, key DeviceID) {
	now := time.Now()
	type choice struct {
		link  *meshLink
		level int64
		tie   [32]byte
	}
	var choices []choice
	for _, l := range m.links {
		if !l.ready(now) || l.load.Load() >= 100 {
			continue
		}
		if _, err := l.offer.current(); err != nil {
			continue
		}
		choices = append(choices, choice{l, l.load.Load() / 10, sha256.Sum256(append(key[:], l.remote.Pin...))})
	}
	sort.Slice(choices, func(i, j int) bool {
		a, b := choices[i], choices[j]
		if a.level != b.level {
			return a.level < b.level
		}
		return bytes.Compare(a.tie[:], b.tie[:]) < 0
	})
	if len(choices) > 0 {
		w.Header().Set(pilot.ContinuityHeader, choices[0].link.offer.pair)
		w.Header().Set(pilot.ContinuityH3Header, choices[0].link.offer.h3Pair)
	}
	if len(choices) > 1 {
		w.Header().Set(pilot.BackupHeader, choices[1].link.offer.pair)
		w.Header().Set(pilot.BackupH3Header, choices[1].link.offer.h3Pair)
	}
}

func (m *communityMesh) match(r *http.Request) *Continuity {
	if m.source(r) != nil || r.Host != m.local.Host {
		return nil
	}
	for _, l := range m.links {
		if l.ready(time.Now()) && l.entry.acceptsRequest(r) {
			return l.entry
		}
	}
	return nil
}

func (t *tenant) serveEntry(w http.ResponseWriter, r *http.Request, entry *Continuity) {
	if !t.bridging.CompareAndSwap(false, true) {
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	defer t.bridging.Store(false)
	ctx, cancel := context.WithCancel(r.Context())
	stop := context.AfterFunc(t.ctx, cancel)
	defer stop()
	// The outer device must stay enrolled even if its own gateway is
	// serving only the bridge. The inner owner alone holds an online lease.
	cost := int64(time.Second * 1_000_000 / bridgeProbe)
	t.owner.renewals.Add(cost)
	defer t.owner.renewals.Add(-cost)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(bridgeProbe)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				check, finish := context.WithTimeout(ctx, 4*time.Second)
				_, err := t.request(check, "probe")
				finish()
				if err != nil {
					cancel()
					return
				}
			}
		}
	}()
	defer func() { cancel(); <-done }()
	entry.serveApproved(w, r.WithContext(ctx))
}
