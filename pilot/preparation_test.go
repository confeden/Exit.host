package pilot

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// Model 100 ms of round trip and an additional 20 ms of resolver time.
// The two requests and both replies remain separate IP packets.
type preparationLink struct {
	*scriptedLink
	fault  string
	writes []time.Time
}

func (l *preparationLink) Write(b []byte) error {
	l.writes = append(l.writes, time.Now())
	delay := 100 * time.Millisecond
	step := "mtu"
	switch len(l.writes) {
	case 1:
		if body := ControlBody(b, false); len(b) != MTU || len(body) == 0 || body[0] != Check {
			return errors.New("expected full check")
		}
	case 2:
		if DNSProbeBody(b, false) == nil {
			return errors.New("expected DNS question")
		}
		step = "dns"
		delay += 20 * time.Millisecond
	default:
		return errors.New("unexpected activation or retry")
	}
	if l.fault == "write-"+step {
		return io.ErrClosedPipe
	}
	if l.fault == "drop-"+step {
		return nil
	}
	peer := scriptedLink{in: make(chan []byte, 1)}
	if err := peer.Write(b); err != nil {
		return err
	}
	reply := <-peer.in
	if l.fault == "wrong-"+step {
		reply[29] ^= 1 // Challenge token or DNS transaction ID.
	}
	time.AfterFunc(delay, func() {
		select {
		case <-l.closed:
		case l.in <- reply:
		}
	})
	return nil
}

func TestPreparationOrder(t *testing.T) {
	for _, tc := range []struct {
		name string
		path Path
		wait time.Duration
	}{
		{"stream", Path{Protocol: WebSocket}, 0},
		{"inner-stream", Path{Protocol: WebSocket, via: &Path{Protocol: Masque}}, 0},
		{"datagram", Path{Protocol: Masque}, 100 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := &preparationLink{scriptedLink: &scriptedLink{in: make(chan []byte, 2), closed: make(chan struct{})}}
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				start := time.Now()
				var overhead atomic.Int64
				c, err := prepare(ctx, Route{tc.path, 7}, func(context.Context, Path, int64) (Link, error) {
					return l, nil
				}, &overhead)
				cancel()
				synctest.Wait()
				if err != nil {
					t.Fatal(err)
				}
				defer c.close()
				if len(l.writes) != 2 || l.writes[1].Sub(l.writes[0]) != tc.wait ||
					time.Since(start) != tc.wait+120*time.Millisecond || c.probeRTT != 100*time.Millisecond {
					t.Fatalf("writes %d, preparation %v, check RTT %v", len(l.writes), time.Since(start), c.probeRTT)
				}
				if overhead.Load() != 2*MTU+57+73 {
					t.Fatalf("unexpected control traffic: %d bytes", overhead.Load())
				}
				select {
				case <-l.closed:
					t.Fatal("attempt cancellation closed a verified link")
				default:
				}
			})
		})
	}
}

func TestPreparationRequiresBothReplies(t *testing.T) {
	for _, tc := range []struct {
		fault, stage string
		writes       int
	}{
		{"write-mtu", "mtu", 1}, {"write-dns", "dns", 2},
		{"drop-mtu", "mtu", 2}, {"wrong-mtu", "mtu", 2},
		{"drop-dns", "dns", 2}, {"wrong-dns", "dns", 2},
		{"cancel", "dns", 2},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := &preparationLink{scriptedLink: &scriptedLink{in: make(chan []byte, 2), closed: make(chan struct{})}, fault: tc.fault}
				ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
				defer cancel()
				if tc.fault == "cancel" {
					time.AfterFunc(110*time.Millisecond, cancel)
				}
				c, err := prepare(ctx, Route{Path{Protocol: WebSocket}, 7}, func(context.Context, Path, int64) (Link, error) {
					return l, nil
				}, new(atomic.Int64))
				var problem *attemptError
				if c != nil || !errors.As(err, &problem) || problem.stage != tc.stage || len(l.writes) != tc.writes {
					t.Fatalf("unexpected candidate %v, failure %v, writes %d", c != nil, err, len(l.writes))
				}
				select {
				case <-l.closed:
				default:
					t.Fatal("rejected probe still open")
				}
			})
		})
	}
}
