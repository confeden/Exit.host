package pilot

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sort"
	"sync"
	"time"
)

// Only evidence about a signed transport is durable. A network handle is
// meaningful for this process only. Neither it nor a network name is saved.
const (
	maxRouteHints = 3 * maxPaths
	routeHintSize = 64 << 10
)

type routeSample struct {
	At      int64
	Quality int // EWMA of completed attempts, in thousandths.
	SetupMS int64
	Failed  bool
}

func (s routeSample) valid(now time.Time) bool {
	age := now.Sub(time.Unix(s.At, 0))
	return age >= 0 && age < hintLifetime && s.Quality >= 0 && s.Quality <= 1000 &&
		s.SetupMS >= 0 && s.SetupMS <= 30000 && (s.Failed || s.SetupMS > 0)
}

type routeHistory struct {
	mu       sync.Mutex
	seed     [sha256.Size]byte
	previous string
	radios   map[int64]string
	samples  map[string]routeSample
}

func (d Dialer) WithRouteHistory(previous string) Dialer {
	if d.Identity.Leaf != nil {
		d.history = &routeHistory{seed: sha256.Sum256(d.Identity.Leaf.RawSubjectPublicKeyInfo),
			previous: previous, samples: make(map[string]routeSample)}
	}
	return d
}

func (d Dialer) RadioClasses(first int64, primary string, second int64, spare string) {
	h := d.history
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.radios = make(map[int64]string, 2)
	for id, class := range map[int64]string{first: primary, second: spare} {
		if id != 0 && (class == "wifi" || class == "cellular" || class == "other") {
			h.radios[id] = class
		}
	}
}

func routeKey(class string, p Path) string {
	// Path IDs encode the port and transport, but also bind both explicitly.
	sum := sha256.New()
	sum.Write(p.Pin)
	sum.Write([]byte(p.Host + "\x00" + p.ID + "\x00" + p.Protocol))
	sum.Write([]byte{byte(p.Port >> 8), byte(p.Port)})
	return class + "/" + base64.RawURLEncoding.EncodeToString(sum.Sum(nil))
}

func (d Dialer) RouteHints() ([]byte, error) {
	h := d.history
	if h == nil {
		return nil, nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	for k, s := range h.samples {
		if !s.valid(now) {
			delete(h.samples, k)
		}
	}
	return json.Marshal(h.samples)
}

func (d Dialer) RestoreRouteHints(raw []byte, dir Directory) error {
	var samples map[string]routeSample
	h := d.history
	if h == nil || len(raw) > routeHintSize || decode(raw, &samples) != nil ||
		samples == nil || len(samples) > maxRouteHints {
		return errors.New("invalid route history")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	allowed := make(map[string]routeSample)
	for _, p := range dir.Paths {
		if p.Host == "" || p.via != nil {
			continue
		}
		for _, class := range []string{"wifi", "cellular", "other"} {
			k := routeKey(class, p)
			if s, ok := samples[k]; ok && s.valid(now) {
				allowed[k] = s
			}
		}
	}
	h.samples = allowed
	return nil
}

// A success includes activation. A slow loser, cancellation, radio removal
// or a failed lease promotion provides no evidence about the port.
func (h *routeHistory) record(r Route, setup time.Duration, ok bool) {
	if h == nil || r.Path.via != nil || r.Path.Host == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	class := h.radios[r.Network]
	if class == "" {
		return
	}
	now := time.Now()
	k := routeKey(class, r.Path)
	s, exists := h.samples[k]
	if !exists && len(h.samples) >= maxRouteHints {
		oldest := ""
		for name, other := range h.samples {
			if oldest == "" || other.At < h.samples[oldest].At {
				oldest = name
			}
		}
		delete(h.samples, oldest)
	}
	if !s.valid(now) {
		s = routeSample{Quality: 500}
	}
	s.At, s.Failed = now.Unix(), !ok
	s.Quality = 3 * s.Quality / 4
	if ok {
		h.previous = ""
		s.Quality += 250
		ms := min(int64(30000), max(int64(1), setup.Milliseconds()))
		if s.SetupMS == 0 {
			s.SetupMS = ms
		} else {
			s.SetupMS = (3*s.SetupMS + ms) / 4
		}
	}
	h.samples[k] = s
}

// Spread equal choices by gateway, independent of how many ports it has.
// Interleave the first usable path from each gateway before its next port.
// The signed slice is never modified. The caller still gives live owners
// and the current session's working route precedence.
func (h *routeHistory) order(group []Route, now time.Time, cold bool) map[string]bool {
	if h == nil || len(group) < 2 || group[0].Path.Host == "" {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	class := h.radios[group[0].Network]
	type rank struct {
		quality int
		setup   int64
		lot     [sha256.Size]byte
		round   int
	}
	ranks := make(map[string]rank, len(group))
	failed := make(map[string]bool)
	for _, r := range group {
		p := r.Path
		score := rank{lot: sha256.Sum256(append(h.seed[:], p.Pin...))}
		s, found := h.samples[routeKey(class, p)]
		if found && s.valid(now) {
			if s.Failed && now.Sub(time.Unix(s.At, 0)) < 10*time.Minute {
				failed[p.ID] = true
			} else if s.SetupMS > 0 {
				score.quality = s.Quality / 50
				score.setup = s.SetupMS / 100
			}
		}
		if cold && p.ID == h.previous {
			score.quality = 100
			delete(failed, p.ID)
		}
		ranks[p.ID] = score
	}
	less := func(i, j int) bool {
		a, b := group[i].Path.ID, group[j].Path.ID
		x, y := ranks[a], ranks[b]
		switch {
		case failed[a] != failed[b]:
			return !failed[a]
		case x.round != y.round:
			return x.round < y.round
		case x.quality != y.quality:
			return x.quality > y.quality
		case x.setup != y.setup:
			return x.setup < y.setup
		default:
			return bytes.Compare(x.lot[:], y.lot[:]) < 0
		}
	}
	sort.SliceStable(group, less)
	rounds := make(map[[sha256.Size]byte]int)
	for _, r := range group {
		p := r.Path
		score := ranks[p.ID]
		score.round = rounds[p.gatewayID()]
		rounds[p.gatewayID()]++
		ranks[p.ID] = score
	}
	sort.SliceStable(group, less)
	if cold {
		// In the first round, alternate transport on untried gateways.
		// Keep learned successes, recent failures and gateway order intact.
		for i := 1; i < len(group); i++ {
			p := group[i].Path
			if ranks[p.ID].round != 0 || failed[p.ID] {
				break
			}
			if ranks[p.ID].quality != 0 || p.Protocol != group[i-1].Path.Protocol {
				continue
			}
			for j := i + 1; j < len(group); j++ {
				q := group[j].Path
				if p.gatewayID() == q.gatewayID() && p.Protocol != q.Protocol &&
					!failed[q.ID] && ranks[q.ID].quality == 0 {
					group[i], group[j] = group[j], group[i]
					break
				}
			}
		}
	}
	return failed
}

const coldAttempt = 2 * time.Second

// Always give a previous owner and known slow links the regular budget.
// A recent successful reconnect also need not wait for a load comparison.
func (h *routeHistory) startPolicy(r Route, now time.Time) (full, sticky bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.previous == r.Path.ID {
		return true, true
	}
	s := h.samples[routeKey(h.radios[r.Network], r.Path)]
	if !s.valid(now) || s.Failed {
		return false, h.previous != ""
	}
	return s.SetupMS >= 1500, h.previous != "" || now.Sub(time.Unix(s.At, 0)) < 2*time.Minute
}

func lessLoaded(first, second *candidate) *candidate {
	a, b := offers(first.conn), offers(second.conn)
	if preferStandby(a, b, first.route, second.route) {
		first.close()
		return second
	}
	second.close()
	return first
}

func preferStandby(a, b entryOffers, first, second Route) bool {
	return a.measured && b.measured && a.load >= b.load+15 && first.Network == second.Network &&
		first.Path.gatewayID() != second.Path.gatewayID()
}
