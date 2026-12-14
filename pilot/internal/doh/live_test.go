package doh_test

import (
	"context"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"

	"exit.host/pilot"
	"exit.host/pilot/internal/doh"
)

// Explicit test only. Restrict just the test's own bootstrap sockets. The
// host firewall and its DNS settings stay untouched.
func TestLiveResolverFamilies(t *testing.T) {
	if os.Getenv("EXIT_PILOT_LIVE_DNS") != "1" {
		t.Skip("requires live IPv4 and IPv6 service")
	}
	for _, family := range []string{"IPv4", "IPv6"} {
		t.Run(family, func(t *testing.T) {
			resolve := doh.New(func(_, literal string, _ syscall.RawConn) error {
				addr, err := netip.ParseAddrPort(literal)
				if err != nil || addr.Addr().Is6() != (family == "IPv6") {
					return doh.ErrDNS
				}
				return nil
			})
			for i := range 2 {
				ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
				id := uint16(4100 + i)
				started := time.Now()
				data, err := resolve(ctx, i, pilot.DNSQuestion(id))
				stop()
				if err != nil || !pilot.ValidDNSAnswer(data, id) {
					t.Errorf("provider %d unavailable", i+1)
					continue
				}
				t.Logf("provider %d verified in %v", i+1, time.Since(started))
			}
		})
	}
}

// Unlike the individual family diagnostic, this measures the result that a
// user sees when only some of the physical routes work.
func TestLiveResolverPair(t *testing.T) {
	if os.Getenv("EXIT_PILOT_LIVE_DNS") != "1" {
		t.Skip("requires live encrypted DNS service")
	}
	resolve := doh.New(nil)
	for first := range 2 {
		ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
		id := uint16(4200 + first)
		start := time.Now()
		data, err := doh.Pair(ctx, resolve, first, pilot.DNSQuestion(id))
		stop()
		if err != nil || !pilot.ValidDNSAnswer(data, id) {
			t.Errorf("no valid response starting with provider %d", first+1)
			continue
		}
		t.Logf("pair starting with provider %d verified in %v", first+1, time.Since(start))
	}
}
