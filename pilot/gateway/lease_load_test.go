package gateway

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// Register a full node under the normal candidate arrival limit. Use only
// the lease lifecycle here, without network sockets or a real registry.
func leasedNode(t *testing.T, fn LeaseFunc) (*Community, []*tenant) {
	t.Helper()
	c := NewCommunity(fn, answer, nil)
	peers := make([]*tenant, 40)
	for i := range peers {
		if i == 20 {
			time.Sleep(4 * time.Second)
		}
		peers[i] = c.enter(DeviceID{byte(i)})
		if peers[i] == nil {
			t.Fatal("fixture admission failed")
		}
	}
	for _, p := range peers {
		p.arm(time.Now(), 90*time.Second)
	}
	return c, peers
}

func TestCommunityPacesFullDrain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		var starts []time.Time
		var peak, active int
		seen := make(map[DeviceID]string)
		c, peers := leasedNode(t, func(ctx context.Context, key DeviceID, ticket, action string) (time.Duration, error) {
			mu.Lock()
			starts = append(starts, time.Now())
			active++
			peak = max(peak, active)
			if action != "release" || seen[key] != "" || ctx.Err() != nil {
				t.Error("duplicate, cancelled or unexpected registry call")
			}
			seen[key] = ticket
			mu.Unlock()
			time.Sleep(100 * time.Millisecond)
			mu.Lock()
			active--
			mu.Unlock()
			return 0, nil
		})
		start := time.Now()
		c.Close()
		if len(starts) != len(peers) || active != 0 || peak > 8 || time.Since(start) > 10*time.Second {
			t.Fatalf("drain sent %d, peak %d, active %d, elapsed %v", len(starts), peak, active, time.Since(start))
		}
		for i, at := range starts {
			if i >= 8 && at.Before(start.Add(time.Duration(i-7)*250*time.Millisecond)) {
				t.Fatal("the initial burst was followed by an unpaced release")
			}
		}
		for _, p := range peers {
			if seen[p.device] != p.ticket || p.ctx.Err() == nil {
				t.Fatal("missing or mismatched release")
			}
		}
		t.Logf("released %d distinct tickets, peak %d outstanding, elapsed %v", len(seen), peak, time.Since(start))
	})
}

func TestCommunityWaitsForDetachedRelease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		began, ready := make(chan struct{}), make(chan struct{})
		c := NewCommunity(func(ctx context.Context, key DeviceID, ticket, action string) (time.Duration, error) {
			close(began)
			<-ready
			return 0, nil
		}, answer, nil)
		x := c.enter(DeviceID{1})
		x.arm(time.Now(), 90*time.Second)
		go x.dispose()
		<-began
		closed := make(chan struct{})
		go func() { c.Close(); close(closed) }()
		synctest.Wait()
		select {
		case <-closed:
			t.Error("close returned while another goroutine was releasing a removed tenant")
		default:
		}
		close(ready)
		<-closed
		c.Close()
	})
}

func TestCommunityDrainDuringRegistryOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var active, calls atomic.Int32
		c, _ := leasedNode(t, func(ctx context.Context, _ DeviceID, _ string, action string) (time.Duration, error) {
			if active.Add(1) > 8 {
				t.Error("unbounded pending registry operations")
			}
			defer active.Add(-1)
			calls.Add(1)
			<-ctx.Done()
			return 0, errUnavailable
		})
		start := time.Now()
		c.Close()
		if calls.Load() < 1 || calls.Load() > 80 || active.Load() != 0 || time.Since(start) > 13*time.Second {
			t.Fatalf("unbounded drain: %d attempts over %v", calls.Load(), time.Since(start))
		}
	})
}

func TestCommunityRecoversSynchronizedRenewals(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		renewed := make(map[DeviceID]bool)
		c, peers := leasedNode(t, func(ctx context.Context, key DeviceID, _ string, action string) (time.Duration, error) {
			if action == "renew" {
				mu.Lock()
				renewed[key] = true
				mu.Unlock()
			}
			return 90 * time.Second, nil
		})
		for _, p := range peers {
			go p.maintain(90 * time.Second)
		}
		time.Sleep(45 * time.Second)
		synctest.Wait()
		if len(renewed) != len(peers) {
			t.Errorf("only %d of %d synchronized peers renewed", len(renewed), len(peers))
		}
		c.Close()
	})
}

func TestCommunityRequestCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var calls atomic.Int32
		c := NewCommunity(func(ctx context.Context, _ DeviceID, _ string, _ string) (time.Duration, error) {
			calls.Add(1)
			return 90 * time.Second, nil
		}, answer, nil)
		defer c.Close()
		x := c.enter(DeviceID{4})
		for range 8 {
			if _, err := x.call("probe"); err != nil {
				t.Fatal(err)
			}
		}
		if time.Now() != start {
			t.Fatal("added delay to an ordinary burst")
		}
		done := make(chan error, 1)
		go func() { _, err := x.call("probe"); done <- err }()
		synctest.Wait()
		x.cancel()
		if err := <-done; err == nil || calls.Load() != 8 || time.Now() != start || len(c.pending) != 0 {
			t.Fatal("cancelled request was sent or retained capacity")
		}
	})
}
