package gateway

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/time/rate"
)

func TestCommunityAdmissionTracksCostAndKeepsOwners(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := NewCommunity(func(context.Context, DeviceID, string, string) (time.Duration, error) {
			return 90 * time.Second, nil
		}, answer, nil)
		defer c.Close()
		c.attempts = rate.NewLimiter(rate.Inf, 1)
		var first *tenant
		for i := range 64 {
			p := c.enter(DeviceID{byte(i)})
			if p == nil {
				t.Fatalf("idle device %d refused", i)
			}
			p.arm(time.Now(), 90*time.Second)
			if i == 0 {
				first = p
			}
		}
		c.SetResourceUse(80)
		if c.enter(DeviceID{100}) != nil || c.enter(first.device) != first {
			t.Fatal("resource pressure must affect only new peers")
		}
		c.SetResourceUse(20)
		p := c.enter(DeviceID{100})
		if p == nil {
			t.Fatal("did not recover from pressure")
		}
		p.arm(time.Now(), 90*time.Second)
		for _, p := range c.peers {
			p.arm(time.Now(), 30*time.Second)
		}
		if c.enter(DeviceID{101}) != nil || c.enter(first.device) != first {
			t.Fatal("expensive short leases must retain their renewals")
		}
		for _, p := range c.peers {
			p.arm(time.Now(), 90*time.Second)
		}
		if c.enter(DeviceID{101}) == nil {
			t.Fatal("new leases did not recover")
		}
		c.Close()
		if c.renewals.Load() != 0 || len(c.peers) > 0 {
			t.Fatal("retained a resource charge")
		}
	})
}

func TestCommunityStillBoundsUnverifiedRequests(t *testing.T) {
	c := NewCommunity(nil, answer, nil)
	defer c.Close()
	c.attempts = rate.NewLimiter(0, 2)
	if c.enter(DeviceID{1}) == nil || c.enter(DeviceID{2}) == nil ||
		c.enter(DeviceID{3}) != nil {
		t.Fatal("admission burst is unbounded")
	}
	for i := range 5 {
		if c.enter(DeviceID{1}) == nil {
			t.Fatalf("connection %d refused", i+2)
		}
	}
	if c.enter(DeviceID{1}) != nil {
		t.Fatal("per-key preflight limit lost")
	}
}
