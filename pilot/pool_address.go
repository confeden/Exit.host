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
	if d.book == nil || len(raw) > 16384 || decode(raw, &hints) != nil || len(hints) > maxPaths {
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

// A radio with a native IPv6 route can use a dual-stack gateway on its
// first attempt. Only the encrypted DNS questions can overlap here. The
// caller still owns one socket attempt, with its original deadline and pin.
func (b *discovery) firstAddress(ctx context.Context, k lookupKey) netip.Addr {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	answers := make(chan netip.Addr, 2)
	ask := func(key lookupKey) { answers <- b.resolveOne(ctx, key, addressHint{}) }
	go ask(k)
	delay := time.NewTimer(120 * time.Millisecond)
	defer delay.Stop()
	k.v6 = false
	select {
	case <-ctx.Done():
		return netip.Addr{}
	case ip := <-answers:
		if ip.IsValid() {
			return ip
		}
		return b.resolveOne(ctx, k, addressHint{})
	case <-delay.C:
	}
	// A silent AAAA response must not consume the IPv4 attempt. Conversely,
	// a negative A response is not a reason to drop a late IPv6 answer.
	go ask(k)
	for range 2 {
		select {
		case <-ctx.Done():
			return netip.Addr{}
		case ip := <-answers:
			if ip.IsValid() {
				return ip
			}
		}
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
	// The platform may need IPC. Do not hold the discovery lock across it.
	preferV6 := d.HasIPv6 != nil && d.HasIPv6(network)
	b.mu.Lock()
	now := b.now()
	hint := b.hints[key]
	if !hint.usable(now) {
		hint = addressHint{}
	}
	coldV6 := preferV6 && !hint.IP.IsValid()
	k := lookupKey{network, name, coldV6 || hint.IP.Is6()}
	e := b.named[k]
	failed := e != nil && e.failed.After(now)
	other := lookupKey{network, name, !k.v6}
	alt := b.named[other]
	first := coldV6 && !failed && (alt == nil || !alt.failed.After(now))
	if failed {
		// If both families failed, retry the less recently failed one.
		// One lost handshake must not strand every transport on the
		// other family for the entire failure window.
		if alt == nil || alt.failed.Before(e.failed) {
			k = other
		}
	}
	b.mu.Unlock()
	var ip netip.Addr
	if first {
		ip = b.firstAddress(ctx, k)
		k.v6 = ip.Is6()
	} else {
		ip = b.resolveOne(ctx, k, hint)
	}
	if !ip.IsValid() && !failed && hint.IP.IsValid() {
		// During a DNS outage an authenticated previous destination is more
		// useful than waiting for another DNS timeout on the other family.
		ip = hint.IP
		k.v6 = ip.Is6()
	}
	if !ip.IsValid() && !first {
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
		} else if ctx.Err() != context.Canceled && e != nil &&
			(e.ip == ip || (!e.ip.IsValid() && hint.IP == ip)) {
			now := b.now()
			next := now.Add(time.Minute)
			// Refresh on the first failure. A still-failing positive answer
			// gets at most one more minute, even across repeated retries.
			// Keep the short negative TTL during an actual DNS outage.
			if e.ip == ip {
				if !e.failed.After(now) {
					e.until = time.Time{}
				} else if e.until.After(next) {
					e.until = next
				}
			}
			e.failed = next
		}
	}, nil
}
