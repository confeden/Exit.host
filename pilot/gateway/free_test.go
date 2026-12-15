package gateway

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"exit.host/pilot"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

func TestFreeDestinations(t *testing.T) {
	f := Forwarder{free: newFreePolicy()}
	for _, port := range []uint16{6881, 6885, 6889, 6969, 51413} {
		if f.allowed(netip.AddrPortFrom(netip.MustParseAddr("93.184.216.34"), port)) {
			t.Errorf("admitted restricted port %d", port)
		}
	}
	for _, dst := range []string{"10.76.0.53:53", "10.76.0.54:53", "10.76.0.7:50443",
		"93.184.216.34:80", "93.184.216.34:443", "93.184.216.34:6880", "93.184.216.34:6890"} {
		if !f.allowed(netip.MustParseAddrPort(dst)) {
			t.Errorf("rejected %s", dst)
		}
	}
}

func TestFreePeerGreeting(t *testing.T) {
	for split := 1; split < len(peerGreeting); split++ {
		var s tcpScreen
		if s.blocked([]byte(peerGreeting[:split])) || !s.blocked([]byte(peerGreeting[split:]+"rest")) {
			t.Fatalf("missed greeting split at %d", split)
		}
	}
	var bytewise tcpScreen
	for i, b := range []byte(peerGreeting) {
		if bytewise.blocked([]byte{b}) != (i == len(peerGreeting)-1) {
			t.Fatal("bytewise greeting")
		}
	}
	for _, input := range []string{peerGreeting, "GET /announce?info_hash=abc&peer_id=def HTTP/1.1\r\n",
		"GET /t/scrape?info_hash=abc HTTP/1.1\r\n"} {
		if !new(tcpScreen).blocked([]byte(input)) {
			t.Errorf("missed recognizable message")
		}
	}
	for _, input := range []string{"\x16\x03\x01", "GET /?info_hash=a HTTP/1.1\r\n", "GET /\r\npeer_id=a&info_hash=b",
		"\x13Business protocol", "application data", "BitTorrent protocol"} {
		var s tcpScreen
		if s.blocked([]byte(input)) || s.blocked([]byte(peerGreeting)) {
			t.Errorf("rejected ordinary content")
		}
	}
}

func TestFreeDatagrams(t *testing.T) {
	connect := make([]byte, 16)
	binary.BigEndian.PutUint64(connect, 0x41727101980)
	header := make([]byte, 20)
	header[0] = 1
	utp := append(bytes.Clone(header), peerGreeting...)
	header[1] = 2
	withExtension := append(append(bytes.Clone(header), 0, 2, 0x11, 0x22), peerGreeting...)
	invalid := bytes.Clone(withExtension)
	invalid[21] = 255
	for _, msg := range [][]byte{connect, utp, withExtension,
		[]byte("d1:ad2:id20:01234567890123456789e1:q4:ping1:t2:bc1:y1:qe"),
		[]byte("d1:ad2:id20:012345678901234567899:info_hash20:01234567890123456789e1:q9:get_peers1:t2:bc1:y1:qe")} {
		if !torrentDatagram(msg) {
			t.Errorf("recognizable datagram of length %d passed", len(msg))
		}
		for n := range msg {
			_ = torrentDatagram(msg[:n]) // Every truncated prefix must be safe.
		}
	}
	connect[11] = 1
	for _, msg := range [][]byte{nil, connect, invalid, []byte("d1:q4:ping1:y1:qe"), pilot.DNSQuestion(561),
		bytes.Repeat([]byte{0xc3}, 1232), bytes.Repeat([]byte{1}, 1252)} {
		if torrentDatagram(msg) {
			t.Errorf("unexpected match on %d bytes", len(msg))
		}
	}
}

func TestFreeShortBurstRefillAndCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newFreePolicy()
		start := time.Now()
		for range 8 {
			if err := p.wait(t.Context(), freeBurst/8); err != nil {
				t.Fatal(err)
			}
		}
		if time.Since(start) != 0 {
			t.Fatal("short requests delayed")
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- p.wait(ctx, freeTCPChunk) }()
		synctest.Wait()
		cancel()
		if !errors.Is(<-done, context.Canceled) || time.Since(start) != 0 {
			t.Fatal("cancelled reservation stalled the flow")
		}
		if err := p.wait(t.Context(), freeBytesPerSecond/10); err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(start); elapsed != 100*time.Millisecond {
			t.Fatalf("unexpected refill interval %v", elapsed)
		}
		time.Sleep(time.Hour)
		if !p.budget.AllowN(time.Now(), freeBurst) || p.budget.AllowN(time.Now(), 1) {
			t.Fatal("idle credits exceeded one burst")
		}
	})
}

func TestFreeLargeTransfersDoNotBlockBrowsing(t *testing.T) {
	p := newFreePolicy()
	now := time.Now()
	host := netip.MustParseAddr("93.184.216.34")
	read := p.transfer(host, true)
	if read.charge(now, transferThreshold-10) != 0 || read.charge(now, 15) != 5 {
		t.Fatal("only bytes beyond the transfer threshold should count")
	}
	newRead, write := p.transfer(host, true), p.transfer(host, false)
	if newRead.charge(now, interactiveBytes) != 0 || newRead.charge(now, 17) != 17 ||
		write.charge(now, transferThreshold) != 0 {
		t.Fatal("small parallel requests and the reverse direction must remain interactive")
	}
	other := p.transfer(netip.MustParseAddr("93.184.216.35"), true)
	if other.charge(now, transferThreshold-1) != 0 {
		t.Fatal("unrelated browsing inherited the video budget")
	}
	// Force eviction of the aggregate lane and keep charging the active pipe.
	read.lane.tag ^= 1
	if read.charge(now, 1024) != 1024 {
		t.Fatal("lane eviction reset an active download")
	}
	if read.charge(now.Add(transferGap), transferThreshold) != 0 {
		t.Fatal("a reused connection did not recover after an idle gap")
	}
}

func TestFreeSegmentedStream(t *testing.T) {
	p := newFreePolicy()
	var billed int
	start := time.Now()
	for i := range 12 {
		segment := p.transfer(netip.MustParseAddr("93.184.216.34"), true)
		at := start.Add(time.Duration(i) * 4 * time.Second)
		for range (1 << 20) / freeTCPChunk {
			billed += segment.charge(at, freeTCPChunk)
		}
	}
	if want := 2 * (1<<20 - interactiveBytes); billed != want {
		t.Fatalf("segmented stream billed %d bytes, want %d", billed, want)
	}
}

func TestFreeBlockedPayloadDoesNotReachOrigin(t *testing.T) {
	tracker := make([]byte, 16)
	binary.BigEndian.PutUint64(tracker, 0x41727101980)
	for _, trial := range []struct {
		protocol string
		body     []byte
	}{
		{"tcp", []byte(peerGreeting + "rest")},
		{"tcp", []byte("GET /announce?info_hash=abcd&peer_id=example HTTP/1.1\r\n")},
		{"udp", tracker},
	} {
		t.Run(trial.protocol, func(t *testing.T) {
			app, local := net.Pipe()
			defer app.Close()
			out, origin := net.Pipe()
			defer origin.Close()
			f := &Forwarder{ctx: t.Context(), free: newFreePolicy(), slots: make(chan struct{}, 1),
				dial: func(context.Context, string, string) (net.Conn, error) { return out, nil }}
			f.slots <- struct{}{}
			done := make(chan struct{})
			go func() {
				defer close(done)
				f.forward(local, netip.MustParseAddrPort("93.184.216.34:443"), trial.protocol, nil)
			}()
			_ = app.SetDeadline(time.Now().Add(2 * time.Second))
			_ = origin.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := app.Write(trial.body); err != nil {
				t.Fatal(err)
			}
			if n, err := origin.Read(make([]byte, 64)); n != 0 || !errors.Is(err, io.EOF) {
				t.Fatalf("origin received %d bytes or failed to close: %v", n, err)
			}
			select {
			case <-done:
				if len(f.slots) != 0 {
					t.Fatal("blocked flow retained a slot")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("blocked flow did not release its resources")
			}
		})
	}
}

// Use the real forwarder's two copy loops, with only the packet endpoints
// replaced by deterministic pipes. Go's virtual clock makes rate assertions
// independent of CPU scheduling. Each test write is one datagram or TCP block.
func TestFreeSharedTCPAndUDP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		peers := make(chan net.Conn, 4)
		f := &Forwarder{ctx: ctx, free: newFreePolicy(), slots: make(chan struct{}, 4),
			dial: func(context.Context, string, string) (net.Conn, error) {
				a, b := net.Pipe()
				peers <- b
				return a, nil
			}}
		if err := f.free.wait(ctx, freeBurst); err != nil {
			t.Fatal(err)
		}
		for _, down := range []bool{false, true} {
			prologue := f.free.transfer(netip.MustParseAddr("93.184.216.34"), down)
			prologue.charge(time.Now(), transferThreshold)
		}
		const perStream = 250000
		var wg sync.WaitGroup
		start := time.Now()
		for i, protocol := range []string{"tcp", "tcp", "udp", "udp"} {
			f.slots <- struct{}{}
			app, local := net.Pipe()
			go f.forward(local, netip.MustParseAddrPort("93.184.216.34:443"), protocol, nil)
			src, dst := app, <-peers
			if i%2 == 1 {
				src, dst = dst, src
			}
			size := 1000
			if protocol == "tcp" {
				size = 10000
			}
			data := bytes.Repeat([]byte{byte(i + 49)}, size)
			wg.Go(func() {
				for range perStream / size {
					if n, err := src.Write(data); err != nil || n != size {
						t.Errorf("write %d: %v", n, err)
						return
					}
				}
			})
			wg.Go(func() {
				defer src.Close()
				defer dst.Close()
				got := make([]byte, size)
				for range perStream / size {
					if n, err := dst.Read(got); err != nil || n != size || !bytes.Equal(got, data) {
						t.Errorf("read %d: %v", n, err)
						return
					}
				}
			})
		}
		wg.Wait()
		elapsed := time.Since(start)
		want := time.Second * (4 * (perStream - interactiveBytes)) / freeBytesPerSecond
		if elapsed < want-time.Millisecond || elapsed > want+time.Millisecond {
			t.Fatalf("four directions did not share the cap: %v", elapsed)
		}
		t.Logf("4 mixed pipes, %d heavy bytes in %s", 4*(perStream-interactiveBytes), elapsed)
	})
}

// Exercise the shipping constructor, both encrypted transports, two inner
// TCP connections and the real rate clock. Only the public origin is local.
func TestFreeParallelDownloads(t *testing.T) {
	for index, protocol := range []string{pilot.Masque, pilot.WebSocket} {
		t.Run(protocol, func(t *testing.T) {
			l := buildLab(t, answer)
			l.d.Paths = l.d.Paths[index : index+1]
			f, err := NewForwarder(l.h)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(f.Close)
			const size = transferThreshold/2 + 768<<10
			payload := bytes.Repeat([]byte("download"), size/8)
			f.dial = func(_ context.Context, network, dst string) (net.Conn, error) {
				if network != "tcp" || dst != "93.184.216.34:443" {
					return nil, net.ErrClosed
				}
				a, b := net.Pipe()
				go func() {
					defer b.Close()
					var req [1]byte
					if _, err := io.ReadFull(b, req[:]); err == nil {
						_, _ = b.Write(payload)
					}
				}()
				return a, nil
			}
			h := newHost(t)
			_, events := l.start(t, h, nil)
			if first := waitFor(t, events, "online"); first.Protocol != protocol {
				t.Fatalf("unexpected route: %+v", first)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			deadline, _ := ctx.Deadline()
			var conns [2]net.Conn
			for i := range conns {
				c, err := gonet.DialContextTCP(ctx, h.s, address(netip.MustParseAddr("93.184.216.34"), 443), ipv4.ProtocolNumber)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				if err := c.SetDeadline(deadline); err != nil {
					t.Fatal(err)
				}
				conns[i] = c
			}
			var group sync.WaitGroup
			start := time.Now()
			for _, c := range conns {
				group.Go(func() {
					got := make([]byte, size)
					if _, err := c.Write([]byte{1}); err != nil {
						t.Error(err)
						return
					}
					if n, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, payload) {
						t.Errorf("invalid download after %d bytes: %v", n, err)
					}
				})
			}
			group.Wait()
			elapsed := time.Since(start)
			steady := float64(size*len(conns)-transferThreshold-freeBurst) * 8 / 1e6 / elapsed.Seconds()
			t.Logf("%d bytes, %s, %.3f Mbit/s above the shared allowance", size*len(conns), elapsed, steady)
			if steady > 5.02 {
				t.Fatalf("budget multiplied by opening more streams")
			}
			select {
			case event := <-events:
				t.Fatalf("route changed: %+v", event)
			default:
			}
		})
	}
}
