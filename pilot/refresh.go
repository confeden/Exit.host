package pilot

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const DirectoryPath = "/directory"

var errMirror = errors.New("no trusted directory update available")

// Prefer the actual working protocol and port, then one TLS endpoint per
// independent gateway. A single silent host never owns both initial slots.
func mirrorOrder(dir Directory, active string) []Path {
	var order, rest []Path
	seen := make(map[[32]byte]bool)
	for _, p := range dir.Paths {
		if p.ID == active {
			order = append(order, p)
			seen[p.gatewayID()] = true
			break
		}
	}
	for _, proto := range []string{WebSocket, Masque} {
		for _, p := range dir.Paths {
			if p.ID == active || p.Protocol != proto {
				continue
			}
			if !seen[p.gatewayID()] {
				order = append(order, p)
				seen[p.gatewayID()] = true
			} else {
				rest = append(rest, p)
			}
		}
	}
	return append(order, rest...)
}

func (d Dialer) refreshMirrors(ctx context.Context, current Directory, raw, root []byte, network int64, active string) ([]byte, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The second request may still be unwinding when the winner returns to JNI.
	raw, root = bytes.Clone(raw), bytes.Clone(root)
	paths := mirrorOrder(current, active)
	type result struct {
		data []byte
		err  error
	}
	out := make(chan result, 2)
	pending := 0
	start := func() {
		p := paths[0]
		paths = paths[1:]
		pending++
		go func() {
			timeout := 2300 * time.Millisecond
			if d.Constrained != nil && d.Constrained(network) {
				timeout = 5 * time.Second
			}
			attempt, stop := context.WithTimeout(ctx, timeout)
			defer stop()
			data, err := d.mirror(attempt, p, current, raw, root, network, false)
			out <- result{data, err}
		}()
	}
	if len(paths) == 0 {
		return nil, errMirror
	}
	start()
	delay := time.NewTimer(400 * time.Millisecond)
	defer delay.Stop()
	for pending > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case r := <-out:
			pending--
			if r.err == nil {
				return r.data, nil
			}
		case <-delay.C:
		}
		if len(paths) > 0 && ctx.Err() == nil && pending < 2 {
			start()
		}
	}
	return nil, errMirror
}

// ReadMirror explicitly verifies the full copy on the active endpoint. It
// cannot silently succeed by using another gateway or returning a 304.
func (d Dialer) ReadMirror(ctx context.Context, raw, root []byte, region string, floor, network int64, active string) ([]byte, error) {
	current, err := Verify(raw, root, region, floor, time.Now())
	if err != nil || network == 0 {
		return nil, errMirror
	}
	for _, p := range current.Paths {
		if p.ID == active {
			return d.mirror(ctx, p, current, raw, root, network, true)
		}
	}
	return nil, errMirror
}

func (d Dialer) mirror(ctx context.Context, p Path, current Directory, raw, root []byte, network int64, full bool) ([]byte, error) {
	conf, err := p.TLS(d.Identity)
	if err != nil {
		return nil, err
	}
	dest, record, err := d.destination(ctx, p, conf.ServerName, network)
	if err != nil {
		return nil, err
	}
	client := d.httpClient(dest, network, conf)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+conf.ServerName+DirectoryPath, nil)
	if err != nil {
		return nil, err
	}
	if p.Protocol == Masque {
		inBand := d.useInBandAuth(p)
		if inBand {
			conf = conf.Clone()
			conf.Certificates = nil
		}
		paths := &migration{dialer: d, ipv6: dest.Address.Addr().Is6()}
		defer paths.close()
		sock, err := paths.transport(ctx, network)
		if err != nil {
			return nil, err
		}
		tr := &http3.Transport{
			TLSClientConfig: conf, DisableCompression: true, MaxResponseHeaderBytes: 8192,
			Dial: func(ctx context.Context, _ string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
				q, err := sock.Dial(ctx, net.UDPAddrFromAddrPort(dest.Address), tc, qc)
				if err != nil {
					return nil, err
				}
				if inBand {
					st := q.ConnectionState().TLS
					auth, err := SignDeviceAuth(d.Identity, st.ExportKeyingMaterial, conf.ServerName, DirectoryPath)
					if err != nil {
						_ = q.CloseWithError(0, "")
						return nil, err
					}
					req.Header.Set(DeviceAuthHeader, auth)
				}
				return q, nil
			},
		}
		defer tr.Close()
		client.Transport = tr
	}
	tag := RevisionTag(current.Revision)
	if !full {
		req.Header.Set("If-None-Match", tag)
	}
	res, err := client.Do(req)
	record(err == nil)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if !full && res.StatusCode == http.StatusNotModified && res.Header.Get("ETag") == tag {
		return nil, nil
	}
	if res.StatusCode != http.StatusOK {
		return nil, errMirror
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, MaxProfile+1))
	if err != nil || len(body) > MaxProfile {
		return nil, errMirror
	}
	next, err := Verify(body, root, current.Region, current.Revision, time.Now())
	if err != nil || (next.Revision == current.Revision && !bytes.Equal(raw, body)) ||
		(bytes.HasPrefix(raw, []byte(poolPrefix)) && !bytes.HasPrefix(body, []byte(poolPrefix)) && len(next.Paths) > 0) {
		return nil, errMirror
	}
	if !full && next.Revision == current.Revision {
		return nil, nil
	}
	return body, nil
}

// Refresh checks trusted origins without a public DNS pool query.
func (d Dialer) Refresh(ctx context.Context, raw, root []byte, region string, floor, network int64) ([]byte, error) {
	current, err := Verify(raw, root, region, floor, time.Now())
	if err != nil {
		return nil, err
	}
	if network == 0 {
		return nil, errors.New("no physical network")
	}
	return d.refreshMirrors(ctx, current, raw, root, network, "")
}

func RevisionTag(n int64) string { return `"rev-` + strconv.FormatInt(n, 10) + `"` }
