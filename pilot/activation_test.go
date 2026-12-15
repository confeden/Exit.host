package pilot

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type admissionLink struct {
	*scriptedLink
	onActivate func() error
}

func (l *admissionLink) Write(b []byte) error {
	if body := ControlBody(b, false); len(body) > 0 && body[0] == Activate {
		if err := l.onActivate(); err != nil {
			return err
		}
	}
	return l.scriptedLink.Write(b)
}

// After package replacement both gateways can pass transport and DNS checks.
// Only the previous gateway can renew the device's still-live reservation.
func TestColdActivationTriesIndependentGateway(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := testDirectory(t)
		anotherPort := dir.Paths[0]
		anotherPort.ID, anotherPort.Protocol = "alternate", WebSocket
		owner := testDirectory(t).Paths[0]
		owner.ID = "owner"
		dir.Paths = append(dir.Paths, anotherPort, owner)
		tun := &quietTun{in: make(chan []byte), closed: make(chan struct{})}
		events := make(chan Status, 32)
		attempts := make(chan Route, 16)
		open := func(_ context.Context, p Path, network int64) (Link, error) {
			return &admissionLink{&scriptedLink{in: make(chan []byte, 4), closed: make(chan struct{})}, func() error {
				attempts <- Route{p, network}
				if p.gatewayID() != owner.gatewayID() {
					return errors.New("already reserved")
				}
				return nil
			}}, nil
		}
		c, err := start(tun, open, dir, func(s Status) { events <- s }, defaults)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.Networks(7, 0); err != nil {
			t.Fatal(err)
		}
		deadline := time.After(1500 * time.Millisecond)
		for {
			select {
			case s := <-events:
				if s.Phase != "online" {
					continue
				}
				if s.Path != owner.ID || s.Network != 7 || len(attempts) != 2 {
					t.Fatalf("unexpected recovery on %s after %d activations", s.Path, len(attempts))
				}
				return
			case <-deadline:
				var ids []string
				for len(attempts) > 0 {
					ids = append(ids, (<-attempts).Path.ID)
				}
				t.Fatalf("could not resume on the original radio, attempted %v", ids)
			}
		}
	})
}

type activationLoss struct {
	*scriptedLink
	requests [][]byte
	drop     int
}

func (l *activationLoss) Write(b []byte) error {
	l.requests = append(l.requests, bytes.Clone(b))
	if len(l.requests) <= l.drop {
		return nil
	}
	return l.scriptedLink.Write(b)
}

func TestActivationRetry(t *testing.T) {
	for _, tc := range []struct {
		name, protocol string
		drop, writes   int
		success        bool
	}{
		{"healthy", Masque, 0, 1, true},
		{"lost-ack", Masque, 1, 2, true},
		{"no-ack", Masque, 2, 2, false},
		{"reliable-stream", WebSocket, 1, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				link := &activationLoss{scriptedLink: &scriptedLink{
					in: make(chan []byte, 2), closed: make(chan struct{}),
				}, drop: tc.drop}
				c := &candidate{route: Route{Path: Path{Protocol: tc.protocol}}, conn: link,
					overhead: new(atomic.Int64), probeRTT: 50 * time.Millisecond}
				ctx, cancel := context.WithTimeout(context.Background(), defaults.commit)
				defer cancel()
				start := time.Now()
				err := c.command(ctx, Activate)
				if (err == nil) != tc.success {
					t.Fatalf("unexpected activation result: %v", err)
				}
				if tc.success && time.Since(start) >= defaults.commit {
					t.Fatal("acknowledgement came after the commit deadline")
				}
				if tc.success {
					want := responseTime(400 * time.Millisecond)
					if tc.drop > 0 {
						want = responseTime(c.probeRTT)
					}
					if got := c.initialRTT(400 * time.Millisecond); got != want {
						t.Fatalf("ambiguous retry contaminated RTT: got %v, want %v", got, want)
					}
				}
				time.Sleep(2 * defaults.commit)
				synctest.Wait()
				if got := len(link.requests); got != tc.writes {
					t.Fatalf("want %d activation requests, got %d", tc.writes, got)
				}
				first := link.requests[0]
				for _, b := range link.requests {
					if !bytes.Equal(b, first) {
						t.Fatal("a retry changed the activation token")
					}
				}
				count := tc.writes
				if tc.success {
					count++
				}
				if c.overhead.Load() != int64(count*len(first)) {
					t.Fatal("incorrect control traffic accounting")
				}
				c.close()
			})
		})
	}
}
