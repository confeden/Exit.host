package pilot

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"time"

	"exit.host/pilot/internal/doh"
	"golang.org/x/net/dns/dnsmessage"
)

// DNS only suggests another address. It never authorizes a key, a port, a
// protocol, or a new hostname. Legacy profiles try their signed literal first.
type lookupKey struct {
	network int64
	name    string
	v6      bool
}

type lookupEntry struct {
	ip           netip.Addr
	until        time.Time
	busy, failed bool
}

type discovery struct {
	mu        sync.Mutex
	entries   map[lookupKey]*lookupEntry
	named     map[lookupKey]*poolAddress
	hints     map[string]addressHint
	resolvers map[int64]doh.Resolve
	lookup    func(context.Context, lookupKey) (netip.Addr, time.Duration)
	now       func() time.Time
}

func (d Dialer) WithDiscovery() Dialer {
	d.book = &discovery{entries: make(map[lookupKey]*lookupEntry), named: make(map[lookupKey]*poolAddress),
		hints: make(map[string]addressHint), resolvers: make(map[int64]doh.Resolve), now: time.Now}
	d.book.lookup = d.lookup
	return d
}

// DNS for the catalog and its signed names can share a short-lived TLS
// connection on the same radio. Never carry it over to another network.
func (d Dialer) resolver(network int64) doh.Resolve {
	b := d.book
	if b == nil {
		return doh.Discovery(d.control(network))
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if existing := b.resolvers[network]; existing != nil {
		return existing
	}
	if len(b.resolvers) >= 2 {
		for old := range b.resolvers {
			delete(b.resolvers, old)
			break
		}
	}
	resolve := doh.Discovery(d.control(network))
	b.resolvers[network] = resolve
	return resolve
}

var excluded = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001:db8::/32"),
}
var globalV6 = netip.MustParsePrefix("2000::/3")

func PublicIP(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is4In6() || ip.Zone() != "" || (ip.Is6() && !globalV6.Contains(ip)) {
		return false
	}
	for _, p := range excluded {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func (d Dialer) lookup(ctx context.Context, k lookupKey) (netip.Addr, time.Duration) {
	return lookupPublic(ctx, k, d.resolver(k.network))
}

func lookupPublic(ctx context.Context, k lookupKey, resolve doh.Resolve) (netip.Addr, time.Duration) {
	name, err := dnsmessage.NewName(k.name + ".")
	if err != nil {
		return netip.Addr{}, 0
	}
	kind := dnsmessage.TypeA
	if k.v6 {
		kind = dnsmessage.TypeAAAA
	}
	m := dnsmessage.Message{
		Header:    dnsmessage.Header{RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: kind, Class: dnsmessage.ClassINET}},
	}
	q, err := m.Pack()
	if err != nil {
		return netip.Addr{}, 0
	}
	// Only the enrolled gateway names use this logic. A negative cache or
	// a non-public answer must not mask a valid update from the peer.
	answer, err := doh.Pair(ctx, func(ctx context.Context, provider int, request []byte) ([]byte, error) {
		raw, err := resolve(ctx, provider, request)
		if err != nil {
			return nil, err
		}
		if ip, _ := publicAnswer(raw, m.Questions[0]); !ip.IsValid() {
			return nil, doh.ErrDNS
		}
		return raw, nil
	}, 0, q)
	if err != nil {
		return netip.Addr{}, 0
	}
	return publicAnswer(answer, m.Questions[0])
}

func publicAnswer(answer []byte, question dnsmessage.Question) (netip.Addr, time.Duration) {
	var response dnsmessage.Message
	if response.Unpack(answer) != nil || !response.Response || response.ID != 0 || response.OpCode != 0 ||
		response.RCode != dnsmessage.RCodeSuccess || response.Truncated ||
		len(response.Questions) != 1 || response.Questions[0] != question {
		return netip.Addr{}, 0
	}
	for _, r := range response.Answers {
		if r.Header.Name != question.Name || r.Header.Class != dnsmessage.ClassINET || r.Header.Type != question.Type {
			continue
		}
		var ip netip.Addr
		switch v := r.Body.(type) {
		case *dnsmessage.AResource:
			ip = netip.AddrFrom4(v.A)
		case *dnsmessage.AAAAResource:
			ip = netip.AddrFrom16(v.AAAA)
		}
		if PublicIP(ip) {
			return ip, time.Duration(r.Header.TTL) * time.Second
		}
	}
	return netip.Addr{}, 0
}

func (b *discovery) address(ctx context.Context, p Path, name string, network int64) (Path, func(bool)) {
	none := func(bool) {}
	if b == nil || network == 0 || !PublicIP(p.Address.Addr()) || strings.HasSuffix(name, ".invalid") ||
		strings.HasSuffix(name, ".test") || strings.HasSuffix(name, ".local") {
		return p, none
	}
	key := lookupKey{network, name, p.Address.Addr().Is6()}
	b.mu.Lock()
	e := b.entries[key]
	if e == nil {
		if len(b.entries) >= 24 {
			for k, old := range b.entries {
				if !old.busy {
					delete(b.entries, k)
					break
				}
			}
		}
		e = &lookupEntry{}
		b.entries[key] = e
	}
	now := b.now()
	if e.failed && !e.busy && !now.Before(e.until) {
		e.busy = true
		b.mu.Unlock()
		// Concurrent candidates continue using the signed literal. A slow
		// resolver cannot hold both slots or trigger parallel DNS lookups.
		limited, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		ip, ttl := b.lookup(limited, key)
		cancel()
		b.mu.Lock()
		e.busy = false
		if ctx.Err() == nil && e.failed {
			e.ip = netip.Addr{}
			if PublicIP(ip) && ip.Is6() == key.v6 {
				e.ip = ip
			}
			e.until = b.now().Add(min(5*time.Minute, max(time.Minute, ttl)))
		}
	}
	original := p.Address.Addr()
	if e.ip.IsValid() && e.failed && b.now().Before(e.until) {
		p.Address = netip.AddrPortFrom(e.ip, p.Address.Port())
	}
	b.mu.Unlock()
	return p, func(ok bool) {
		b.mu.Lock()
		defer b.mu.Unlock()
		if ok {
			// A successful changed address is retained only for the DNS TTL.
			e.failed = p.Address.Addr() != original
			if e.failed {
				e.ip = p.Address.Addr()
			} else {
				e.ip = netip.Addr{}
			}
		} else if ctx.Err() != context.Canceled {
			e.failed = true
			if p.Address.Addr() != original && e.ip == p.Address.Addr() {
				e.ip = netip.Addr{}
			}
		}
	}
}
