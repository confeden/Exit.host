package doh

import (
	"context"
	"net"
	"time"
)

type tlsDial func(context.Context, string, string) (net.Conn, error)

// Race only the authenticated TLS handshakes, never the user's DNS request.
// The common case uses just one socket. A failed or silent IPv4 path cannot
// prevent access to the same provider over IPv6.
func bootstrap(ctx context.Context, v4, v6 string, dial tlsDial) (net.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		conn net.Conn
		err  error
	}
	out := make(chan result)
	try := func(address string) {
		conn, err := dial(ctx, "tcp", address)
		select {
		case out <- result{conn, err}:
		case <-ctx.Done():
			if conn != nil {
				_ = conn.Close()
			}
		}
	}
	go try(v4)
	delay := time.NewTimer(250 * time.Millisecond)
	defer delay.Stop()
	started, finished := 1, 0
	for finished < 2 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case r := <-out:
			if r.err == nil && r.conn != nil && ctx.Err() == nil {
				return r.conn, nil
			}
			if r.conn != nil {
				_ = r.conn.Close()
			}
			finished++
		case <-delay.C:
		}
		if started == 1 && ctx.Err() == nil {
			started++
			go try(v6)
		}
	}
	return nil, ErrDNS
}
