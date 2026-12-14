package pilot

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testDirectory(t *testing.T) Directory {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{ServerName}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(2 * time.Hour)}
	leaf, err := x509.CreateCertificate(rand.Reader, &cert, &cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	p := Path{ID: "first", Address: netip.MustParseAddrPort("192.0.2.1:443"), Protocol: Masque, Certificate: leaf}
	return Directory{Tier: "FREE", Region: "test", Revision: 1, Expires: time.Now().Add(time.Hour), Paths: []Path{p}}
}

type quietTun struct {
	in     chan []byte
	closed chan struct{}
	once   sync.Once
}

func (t *quietTun) Read(p []byte) (int, error) {
	select {
	case data := <-t.in:
		return copy(p, data), nil
	case <-t.closed:
		return 0, io.EOF
	}
}
func (t *quietTun) Write(p []byte) (int, error) { return len(p), nil }
func (t *quietTun) Close() error                { t.once.Do(func() { close(t.closed) }); return nil }

func TestOfflineRetryParksUntilDemand(t *testing.T) {
	d := testDirectory(t)
	tun := &quietTun{in: make(chan []byte, 2), closed: make(chan struct{})}
	var attempts atomic.Int64
	dial := func(context.Context, Path, int64) (Link, error) {
		attempts.Add(1)
		return nil, errors.New("synthetic outage")
	}
	phases := make(chan string, 128)
	timing := defaults
	timing.retry = 5 * time.Millisecond
	timing.idle = 55 * time.Millisecond
	c, err := start(tun, dial, d, func(s Status) { phases <- s.Phase }, timing)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Networks(1, 0); err != nil {
		t.Fatal(err)
	}
	wait := func(target string) {
		deadline := time.After(2 * time.Second)
		for {
			select {
			case p := <-phases:
				if p == target {
					return
				}
			case <-deadline:
				t.Fatalf("missing phase %s", target)
			}
		}
	}
	wait("idle")
	before := attempts.Load()
	if before < 2 {
		t.Fatal("no retry")
	}
	if err := c.Networks(1, 2); err != nil {
		t.Fatal(err)
	}
	if err := c.Networks(1, 0); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if attempts.Load() != before {
		t.Fatal("background callback woke idle client")
	}
	select {
	case <-tun.closed:
		t.Fatal("idle released TUN")
	default:
	}
	tun.in <- UDP(ClientIP, netip.MustParseAddr("93.184.216.34"), 3000, 443, []byte("wake"))
	wait("waiting")
	if attempts.Load() <= before {
		t.Fatal("new demand did not wake client")
	}
}
