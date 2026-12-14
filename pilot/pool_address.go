package pilot

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"time"
)

// The signed pool authorizes names, ports and certificates. These are only
// dial hints. Even a modified local cache cannot authorize a different peer.
type addressHint struct {
	IP netip.Addr
	At int64
}

const hintLifetime = 7 * 24 * time.Hour

func (h addressHint) usable(now time.Time) bool {
	age := now.Sub(time.Unix(h.At, 0))
	return PublicIP(h.IP) && age >= 0 && age < hintLifetime
}

type poolAddress struct {
	wait   chan struct{}
	ip     netip.Addr
	until  time.Time
	failed time.Time
}

func (d Dialer) AddressHints() ([]byte, error) {
	if d.book == nil {
		return nil, nil
	}
	b := d.book
	b.mu.Lock()
	defer b.mu.Unlock()
	for k, h := range b.hints {
		if !h.usable(b.now()) {
			delete(b.hints, k)
		}
	}
	return json.Marshal(b.hints)
}

func (d Dialer) RestoreHints(raw []byte, dir Directory) error {
	var hints map[string]addressHint
	if d.book == nil || len(raw) > 4096 || decode(raw, &hints) != nil || len(hints) > maxPaths {
		return errors.New("invalid endpoint cache")
	}
	b := d.book
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, p := range dir.Paths {
		key := p.hintKey()
		if h, ok := hints[key]; ok && h.usable(b.now()) {
			b.hints[key] = h
		}
	}
	return nil
}

func (p Path) hintKey() string {
	pin := p.gatewayID()
	return hex.EncodeToString(pin[:])
}

func (b *discovery) rememberLocked(key string, ip netip.Addr) {
	if !PublicIP(ip) {
		return
	}
	if _, ok := b.hints[key]; !ok && len(b.hints) >= maxPaths {
		var oldest string
		for k, h := range b.hints {
			if oldest == "" || h.At < b.hints[oldest].At {
				oldest = k
			}
		}
		delete(b.hints, oldest)
	}
	b.hints[key] = addressHint{IP: ip, At: b.now().Unix()}
}

// A lookup is shared only by attempts on the same physical network. The
// caller owning the lookup may lose the race, so a waiter retries on cancellation.
func (b *discovery) resolveOne(ctx context.Context, k lookupKey, hint addressHint) netip.Addr {
	for ctx.Err() == nil {
		b.mu.Lock()
		now := b.now()
		e := b.named[k]
		if e == nil {
			if len(b.named) >= 2*maxPaths {
				for key, old := range b.named {
					if old.wait == nil {
						delete(b.named, key)
						break
					}
				}
			}
			e = &poolAddress{}
			b.named[k] = e
			if hint.usable(now) && hint.IP.Is6() == k.v6 {
				e.ip = hint.IP
				e.until = time.Unix(hint.At, 0).Add(2 * time.Minute)
			}
		}
		if wait := e.wait; wait != nil {
			b.mu.Unlock()
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return netip.Addr{}
			}
		}
		if now.Before(e.until) {
			ip := e.ip
			b.mu.Unlock()
			return ip
		}
		e.wait = make(chan struct{})
		limit := 1600 * time.Millisecond
		if hint.usable(now) && hint.IP.Is6() == k.v6 && !e.failed.After(now) {
			// A recently authenticated fallback is preferable to a full DNS
			// timeout. Give both resolvers a chance before using it.
			limit = 900 * time.Millisecond
		}
		b.mu.Unlock()
		limited, cancel := context.WithTimeout(ctx, limit)
		ip, ttl := b.lookup(limited, k)
		cancel()
		b.mu.Lock()
		if ctx.Err() == nil {
			e.ip = netip.Addr{}
			e.until = b.now().Add(20 * time.Second)
			if PublicIP(ip) && ip.Is6() == k.v6 {
				e.ip = ip
				e.until = b.now().Add(min(5*time.Minute, max(15*time.Second, ttl)))
			}
		}
		close(e.wait)
		e.wait = nil
		result := e.ip
		b.mu.Unlock()
		return result
	}
	return netip.Addr{}
}

func (d Dialer) destination(ctx context.Context, p Path, name string, network int64) (Path, func(bool), error) {
	b := d.book
	if p.Host == "" {
		dest, report := b.address(ctx, p, name, network)
		return dest, func(ok bool) {
			report(ok)
			if ok && b != nil && validPoolName(name) {
				b.mu.Lock()
				b.rememberLocked(p.hintKey(), dest.Address.Addr())
				b.mu.Unlock()
			}
		}, nil
	}
	if b == nil || network == 0 || name != p.Host || !validPoolName(name) {
		return Path{}, nil, errors.New("named path needs a physical DNS binding")
	}
	key := p.hintKey()
	b.mu.Lock()
	now := b.now()
	hint := b.hints[key]
	if !hint.usable(now) {
		hint = addressHint{}
	}
	k := lookupKey{network, name, hint.IP.Is6()}
	e := b.named[k]
	failed := e != nil && e.failed.After(now)
	if failed {
		k.v6 = !k.v6
	}
	b.mu.Unlock()
	ip := b.resolveOne(ctx, k, hint)
	if !ip.IsValid() && !failed && hint.IP.IsValid() {
		// During a DNS outage an authenticated previous destination is more
		// useful than waiting for another DNS timeout on the other family.
		ip = hint.IP
		k.v6 = ip.Is6()
	}
	if !ip.IsValid() {
		k.v6 = !k.v6
		ip = b.resolveOne(ctx, k, hint)
	}
	if !ip.IsValid() && hint.IP.IsValid() {
		ip, k.v6 = hint.IP, hint.IP.Is6()
	}
	if !PublicIP(ip) || ctx.Err() != nil {
		return Path{}, nil, errors.New("no public gateway address")
	}
	p.Address = netip.AddrPortFrom(ip, p.Port)
	return p, func(ok bool) {
		b.mu.Lock()
		defer b.mu.Unlock()
		e := b.named[k]
		if ok {
			b.rememberLocked(key, ip)
			if e != nil && (e.ip == ip || !e.ip.IsValid()) {
				e.failed = time.Time{}
			}
		} else if ctx.Err() != context.Canceled && e != nil && !e.failed.After(b.now()) &&
			(e.ip == ip || (!e.ip.IsValid() && hint.IP == ip)) {
			e.failed = b.now().Add(time.Minute)
			// A stale address should not strand every port until the TTL.
			// Preserve the short negative TTL during an actual DNS outage.
			if e.ip == ip {
				e.until = time.Time{}
			}
		}
	}, nil
}
