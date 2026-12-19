// Package mobile is the narrow gomobile bridge. Only public credentials and
// digests cross JNI; AndroidKeyStore holds the non-exportable signing key.
package mobile

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"exit.host/pilot"
)

func init() {
	// Malformed-packet diagnostics in connect-ip-go can contain IP addresses.
	log.SetOutput(io.Discard)
}

type Platform interface {
	Bind(fd int32, network int64) bool
	Constrained(network int64) bool
	HasIPv6(network int64) bool
	Sign(digest []byte) ([]byte, error)
	Report(status string)
}

type signer struct {
	pub      *ecdsa.PublicKey
	platform Platform
}

func (s signer) Public() crypto.PublicKey { return s.pub }
func (s signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != crypto.SHA256 || len(digest) != 32 {
		return nil, errors.New("unsupported TLS signature")
	}
	sig, err := s.platform.Sign(digest)
	if err != nil || !ecdsa.VerifyASN1(s.pub, digest, sig) {
		return nil, errors.New("keystore signature unavailable")
	}
	return sig, nil
}

func dialer(der []byte, platform Platform) (pilot.Dialer, error) {
	// Java's input slice is valid only for the current JNI call. TLS and
	// x509.Certificate.Raw both keep references beyond Start's return.
	der = bytes.Clone(der)
	c, err := x509.ParseCertificate(der)
	if err != nil || platform == nil {
		return pilot.Dialer{}, errors.New("device identity missing")
	}
	pub, ok := c.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return pilot.Dialer{}, errors.New("expected P-256 device key")
	}
	return pilot.Dialer{
		Identity:    tls.Certificate{Certificate: [][]byte{der}, PrivateKey: signer{pub, platform}, Leaf: c},
		Constrained: platform.Constrained,
		HasIPv6:     platform.HasIPv6,
		Bind: func(fd int, network int64) error {
			if network == 0 || !platform.Bind(int32(fd), network) {
				return errors.New("physical socket protection failed")
			}
			return nil
		},
	}, nil
}

func Validate(raw, root []byte, region string, floor int64) (int64, error) {
	d, err := pilot.Verify(raw, ed25519.PublicKey(root), region, floor, time.Now())
	return d.Revision, err
}

// RefreshDelayMS is a scheduling hint only. The client enforces expiry
// independently, even when Android defers a callback during sleep.
func RefreshDelayMS(raw, root []byte, region string, floor int64) (int64, error) {
	now := time.Now()
	d, err := pilot.Verify(raw, root, region, floor, now)
	if err != nil {
		return 0, err
	}
	return min(6*time.Hour, max(time.Minute, d.Expires.Sub(now)/2)).Milliseconds(), nil
}

// Domains exposes verified names only. Private lab aliases and literal IPs
// never appear in the user-visible catalog.
func Domains(raw, root []byte, region string, floor int64) (string, error) {
	d, err := pilot.Verify(raw, root, region, floor, time.Now())
	if err != nil {
		return "", err
	}
	seen := map[string]bool{}
	var names []string
	for _, p := range d.Paths {
		if p.Host != "" && !seen[p.Host] {
			seen[p.Host] = true
			names = append(names, p.Host)
		}
	}
	return strings.Join(names, "\n"), nil
}

func Bootstrap(root, der []byte, region string, floor, network int64, platform Platform) ([]byte, error) {
	client, err := dialer(der, platform)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return client.Bootstrap(ctx, root, region, floor, network)
}

func Check(raw, root, der []byte, region string, floor, network int64, platform Platform) (string, error) {
	d, err := pilot.Verify(raw, root, region, floor, time.Now())
	if err != nil {
		return "", err
	}
	client, err := dialer(der, platform)
	if err != nil {
		return "", err
	}
	timeout := 9 * time.Second
	if platform.Constrained(network) {
		timeout = 25 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return pilot.Probe(ctx, client.WithDiscovery(), d, network)
}

// Inspect is explicit, bounded and never promotes a session. It can only
// contact paths authenticated by the currently pinned directory.
func Inspect(raw, root, der []byte, region string, floor, network int64, platform Platform) (string, error) {
	d, err := pilot.Verify(raw, root, region, floor, time.Now())
	if err != nil {
		return "", err
	}
	client, err := dialer(der, platform)
	if err != nil {
		return "", err
	}
	if network == 0 || len(d.Paths) == 0 {
		return "", errors.New("no path to check")
	}
	client = client.WithDiscovery()
	type measurement struct {
		ID, Stage  string
		MS         int64
		PublicPath bool
	}
	out := make([]measurement, len(d.Paths))
	timeout := 25 * time.Second
	if platform.Constrained(network) {
		timeout = 45 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	sem := make(chan struct{}, 2)
	var wg sync.WaitGroup
	for i, path := range d.Paths {
		sem <- struct{}{}
		if ctx.Err() != nil {
			<-sem
			out[i] = measurement{path.ID, "skipped", 0, path.Public()}
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			one := d
			one.Paths = []pilot.Path{path}
			start := time.Now()
			stage := pilot.ProbeStage(ctx, client, one, network)
			out[i] = measurement{path.ID, stage, time.Since(start).Milliseconds(), path.Public()}
		}()
	}
	wg.Wait()
	b, err := json.Marshal(out)
	return string(b), err
}

type Engine struct {
	client *pilot.Client
	tun    *packetInterface
	dial   pilot.Dialer
	region string
	root   []byte
	ctx    context.Context
	cancel context.CancelFunc
}

// The update hint can only reorder paths in the freshly verified directory.
func preferPreviousExit(paths []pilot.Path, id string) {
	if id == "" {
		return
	}
	for i, path := range paths {
		if path.ID == id {
			copy(paths[1:i+1], paths[:i])
			paths[0] = path
			return
		}
	}
}

// Start owns a duplicate nonblocking TUN descriptor, including on failure.
// The service owns the original and keeps it open if the worker fails.
func Start(fd int32, raw, root, der []byte, region string, floor int64, previousExit string, platform Platform) (*Engine, error) {
	if fd < 0 {
		return nil, errors.New("invalid interface")
	}
	file := os.NewFile(uintptr(fd), "vpn")
	if file == nil {
		return nil, errors.New("missing interface")
	}
	return startEngine(&packetInterface{current: file}, raw, root, der, region, floor, previousExit, platform)
}

// StartPending verifies the route before a fresh manual connection takes
// over Android traffic. Supply its first descriptor through ReplaceInterface.
func StartPending(raw, root, der []byte, region string, floor int64, platform Platform) (*Engine, error) {
	return startEngine(pendingInterface(), raw, root, der, region, floor, "", platform)
}

func startEngine(tun *packetInterface, raw, root, der []byte, region string, floor int64, previousExit string, platform Platform) (*Engine, error) {
	d, err := pilot.Verify(raw, root, region, floor, time.Now())
	if err != nil {
		_ = tun.Close()
		return nil, err
	}
	dial, err := dialer(der, platform)
	if err != nil {
		_ = tun.Close()
		return nil, err
	}
	dial = dial.WithDiscovery()
	if region == "community" {
		dial = dial.WithRouteHistory(previousExit)
	}
	preferPreviousExit(d.Paths, previousExit)
	client, err := pilot.Start(tun, dial, d, func(s pilot.Status) {
		b, err := json.Marshal(s)
		if err != nil {
			platform.Report(`{"Phase":"interface-error"}`)
			return
		}
		platform.Report(string(b))
	})
	if err != nil {
		_ = tun.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Engine{client: client, tun: tun, dial: dial, root: append([]byte(nil), root...), region: region, ctx: ctx, cancel: cancel}, nil
}

func (e *Engine) Refresh(raw []byte, floor, network int64, active string, fullMirror bool) ([]byte, error) {
	ctx, cancel := context.WithTimeout(e.ctx, 10*time.Second)
	defer cancel()
	if fullMirror {
		return e.dial.ReadMirror(ctx, raw, e.root, e.region, floor, network, active)
	}
	return e.dial.RefreshPool(ctx, raw, e.root, e.region, floor, network, active)
}

func (e *Engine) Hints() ([]byte, error) { return e.dial.AddressHints() }
func (e *Engine) RestoreHints(raw, hints []byte, floor int64) error {
	d, err := pilot.Verify(raw, e.root, e.region, floor, time.Now())
	if err != nil {
		return err
	}
	return e.dial.RestoreHints(hints, d)
}

func (e *Engine) RouteHints() ([]byte, error) { return e.dial.RouteHints() }

func (e *Engine) RestoreRouteHints(raw, hints []byte, floor int64) error {
	d, err := pilot.Verify(raw, e.root, e.region, floor, time.Now())
	if err != nil {
		return err
	}
	return e.dial.RestoreRouteHints(hints, d)
}

func (e *Engine) Networks(preferred, spare int64) error { return e.client.Networks(preferred, spare) }
func (e *Engine) NetworkClasses(preferred int64, primary string, spare int64, secondary string) error {
	e.dial.RadioClasses(preferred, primary, spare, secondary)
	return e.client.Networks(preferred, spare)
}

func (e *Engine) Apply(raw []byte, minimum int64) error {
	d, err := pilot.Verify(raw, e.root, e.region, minimum, time.Now())
	if err != nil {
		return err
	}
	return e.client.Configure(d)
}
func (e *Engine) ControlBytes() int64 { return e.client.ControlBytes() }
func (e *Engine) DemandAgeMS() int64  { return e.client.DemandAge().Milliseconds() }
func (e *Engine) EntryWaitMS(network int64) int64 {
	return e.client.EntryWait(network).Milliseconds()
}
func (e *Engine) Park() error  { return e.client.Park() }
func (e *Engine) Close() error { e.cancel(); return e.client.Close() }
