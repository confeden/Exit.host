package pilot

import (
	"context"
	"slices"
	"time"
)

const comparisonInterval = 2 * time.Minute

// A slow website is not evidence that a different VPN path would be faster.
// Compare equal-size authenticated challenges only after sustained demand.
// Require two poor incumbent samples and two materially better backup samples.
type comparison struct {
	armed bool
	sent  time.Time
	first time.Duration
}

func (c *comparison) sample(now time.Time) (again bool, baseline time.Duration) {
	if !c.armed || c.sent.IsZero() {
		return false, 0
	}
	rtt := now.Sub(c.sent)
	if rtt < 350*time.Millisecond {
		*c = comparison{}
		return false, 0
	}
	if c.first == 0 {
		c.first = rtt
		c.sent = time.Time{}
		return true, 0
	}
	baseline = min(c.first, rtt)
	*c = comparison{}
	return false, baseline
}

func faster(incumbent, first, second time.Duration) bool {
	worst := max(first, second)
	// Both calls must have succeeded. A local reply can finish in a single
	// clock tick, producing a legitimate zero duration on Windows.
	return incumbent >= 350*time.Millisecond && first >= 0 && second >= 0 &&
		worst*2 <= incumbent && incumbent-worst >= 150*time.Millisecond
}

// A latency improvement alone cannot justify changing a user's exit IP.
// Prefer the other protocol first, then rotate across the remaining ports
// on later comparisons. Do not spend a second slot on an alias.
func (c cooldown) comparisonRoutes(d Directory, active Route, after string, now time.Time, constrained bool) []Route {
	var paths []Path
	same := func(p, q Path) bool {
		return p.Protocol == q.Protocol && p.Address == q.Address && p.Host == q.Host && p.Port == q.Port
	}
	for _, p := range d.Paths {
		if p.gatewayID() != active.Path.gatewayID() || (active.Path.via == nil && same(p, active.Path)) ||
			c[pathKey{active.Network, p.ID}].After(now) ||
			slices.ContainsFunc(paths, func(q Path) bool { return same(p, q) }) {
			continue
		}
		paths = append(paths, p)
	}
	if len(paths) == 0 {
		return nil
	}
	slices.SortStableFunc(paths, func(a, b Path) int {
		if (a.Protocol == active.Path.Protocol) == (b.Protocol == active.Path.Protocol) {
			return 0
		}
		if a.Protocol == active.Path.Protocol {
			return 1
		}
		return -1
	})
	start := 1 + slices.IndexFunc(paths, func(p Path) bool { return p.ID == after })
	count := min(2, len(paths))
	if constrained {
		count = 1
	}
	routes := make([]Route, count)
	for i := range routes {
		routes[i] = Route{paths[(start+i)%len(paths)], active.Network}
	}
	return routes
}

// Rotate direct ports and entry transports independently. A working
// direct alternative ends the search before it incurs an extra hop.
type comparisonCursor struct{ direct, entry string }

func (cursor *comparisonCursor) plan(d Directory, active Route, hints entryOffers, cooling cooldown, now time.Time, constrained bool) []Route {
	routes := cooling.comparisonRoutes(d, active, cursor.direct, now, constrained)
	if len(routes) != 0 {
		cursor.direct = routes[len(routes)-1].Path.ID
	}
	if constrained || active.Path.via != nil {
		return routes
	}
	entries := cooling.handoverEntries(d, active.Path, active.Network, hints, now)
	if len(entries) == 0 {
		return routes
	}
	entry := entries[0]
	if len(entries) == 2 && (entry.Path.via.ID == cursor.entry ||
		(cursor.entry == "" && entry.Path.via.Protocol == active.Path.Protocol)) {
		entry = entries[1]
	}
	cursor.entry = entry.Path.via.ID
	return append(routes, entry)
}

// The incumbent carries traffic throughout. Probe sequentially within a
// single setup budget. Split the remaining time among untried routes.
func (c *Client) compare(ctx context.Context, routes []Route, baseline, budget time.Duration, generation int) {
	limited, stop := context.WithTimeout(ctx, budget)
	defer stop()
	deadline, _ := limited.Deadline()
	var backup *candidate
	for i, route := range routes {
		if limited.Err() != nil {
			break
		}
		attempt, cancel := context.WithTimeout(limited, time.Until(deadline)/time.Duration(len(routes)-i))
		probe, err := prepare(attempt, route, c.open, &c.overhead)
		if err != nil {
			cancel()
			continue
		}
		start := time.Now()
		err = probe.command(attempt, Check)
		better := err == nil && attempt.Err() == nil && faster(baseline, probe.probeRTT, time.Since(start))
		cancel()
		if better {
			backup = probe
			if route.Path.via != nil {
				// An entry selected for speed needs proof of improvement
				// before returning to the previously slow direct path.
				backup.returnBaseline = min(baseline, 500*time.Millisecond)
			}
			break
		}
		probe.close()
	}
	select {
	case c.results <- outcome{generation: generation, candidate: backup, comparison: true}:
	case <-ctx.Done():
		if backup != nil {
			backup.close()
		}
	}
}
