package doh

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestBoundedBootstrap(t *testing.T) {
	for _, mode := range []string{"fast", "failed", "silent", "both-fail", "cancel", "late-success"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var calls, alive atomic.Int32
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if mode == "cancel" {
					time.AfterFunc(50*time.Millisecond, cancel)
				}
				start := time.Now()
				first, a := net.Pipe()
				defer first.Close()
				defer a.Close()
				second, b := net.Pipe()
				defer second.Close()
				defer b.Close()
				dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
					calls.Add(1)
					alive.Add(1)
					defer alive.Add(-1)
					if network != "tcp" {
						t.Error("unexpected bootstrap protocol")
					}
					if addr == "v4" {
						switch mode {
						case "fast":
							return first, nil
						case "silent", "cancel":
							<-ctx.Done()
							return nil, ctx.Err()
						case "late-success":
							<-ctx.Done()
							return first, nil
						}
						return nil, ErrDNS
					}
					if mode == "both-fail" {
						return nil, ErrDNS
					}
					return second, nil
				}
				got, err := bootstrap(ctx, "v4", "v6", dial)
				elapsed := time.Since(start)
				synctest.Wait()
				if alive.Load() != 0 {
					t.Fatal("leaked bootstrap work")
				}
				switch mode {
				case "fast":
					if got != first || err != nil || calls.Load() != 1 {
						t.Fatal("healthy IPv4 opened an unnecessary socket")
					}
				case "cancel":
					if got != nil || !errors.Is(err, context.Canceled) || calls.Load() != 1 {
						t.Fatal("cancelled bootstrap continued")
					}
				case "both-fail":
					if got != nil || !errors.Is(err, ErrDNS) || calls.Load() != 2 {
						t.Fatal("expected a bounded failure")
					}
				default:
					if got != second || err != nil || calls.Load() != 2 {
						t.Fatal("failed to use the IPv6 alternative")
					}
					if mode == "failed" && elapsed != 0 || mode != "failed" && elapsed != 250*time.Millisecond {
						t.Fatalf("unexpected fallback delay %v", elapsed)
					}
					if mode == "late-success" {
						if err := first.SetDeadline(time.Now()); err == nil {
							t.Fatal("losing TLS connection was not closed")
						}
					}
				}
			})
		})
	}
}
