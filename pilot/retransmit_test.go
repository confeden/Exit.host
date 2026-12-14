package pilot

import (
	"context"
	"encoding/binary"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

func testSegment(seq uint32) []byte {
	b := UDP(ClientIP, netip.MustParseAddr("93.184.216.34"), 4026, 443, make([]byte, 52))
	b[9], b[10], b[11] = 6, 0, 0
	binary.BigEndian.PutUint16(b[10:], checksum(b[:20]))
	binary.BigEndian.PutUint32(b[24:], seq)
	b[32], b[33] = 5<<4, 0x18
	return b
}

func testReply(ack uint32) []byte {
	b := UDP(netip.MustParseAddr("93.184.216.34"), ClientIP, 443, 4026, make([]byte, 52))
	b[9], b[10], b[11] = 6, 0, 0
	binary.BigEndian.PutUint16(b[10:], checksum(b[:20]))
	binary.BigEndian.PutUint32(b[28:], ack)
	b[32], b[33] = 5<<4, 0x18
	return b
}

func TestOldTCPRepliesCannotHideUplinkLoss(t *testing.T) {
	for _, mode := range []string{"duplicate", "delayed", "progress", "newer-send", "wrap", "reset"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tun := &capturedTun{quietTun: quietTun{in: make(chan []byte), closed: make(chan struct{})}, out: make(chan []byte, 5)}
				l := &withheldProbes{scriptedLink: &scriptedLink{
					in: make(chan []byte, 4), sent: make(chan []byte, 4), closed: make(chan struct{}),
				}, probes: make(chan []byte, 4)}
				d := testDirectory(t)
				alt := d.Paths[0]
				alt.ID, alt.Protocol = "alternate", WebSocket
				d.Paths = append(d.Paths, alt)
				events := make(chan Status, 16)
				c, err := start(tun, func(_ context.Context, p Path, _ int64) (Link, error) {
					if p.ID == "first" {
						return l, nil
					}
					return &scriptedLink{in: make(chan []byte, 4), closed: make(chan struct{})}, nil
				}, d, func(s Status) { events <- s }, defaults)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				if err := c.Networks(1, 0); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				seq := uint32(400)
				if mode == "wrap" {
					seq = ^uint32(0) - 15
				}
				tun.in <- testSegment(seq)
				if mode == "newer-send" {
					tun.in <- testSegment(seq + 40)
				}
				time.Sleep(1 * time.Second)
				synctest.Wait()
				if len(l.probes) != 1 {
					t.Fatal("missing first control request")
				}
				reply := testReply(seq)
				switch mode {
				case "delayed":
					reply = testReply(seq - 100)
				case "progress", "newer-send", "wrap":
					reply = testReply(seq + 40)
				case "reset":
					reply[33] = 4
				}
				l.in <- reply
				time.Sleep(1150 * time.Millisecond)
				synctest.Wait()
				if len(tun.out) != 1 {
					t.Fatal("client filtered the incoming segment")
				}
				var last Status
				for len(events) > 0 {
					last = <-events
				}
				if mode == "duplicate" || mode == "delayed" {
					if last.Path != alt.ID || last.HandoverMS != 1950 {
						t.Fatalf("stale ACK reset uplink detection: %+v", last)
					}
				} else if last.Path != "first" || len(l.probes) != 1 {
					t.Fatal("ignored valid progress or a reset")
				}
			})
		})
	}
}

func TestTCPRetryCanAdvanceTheFirstProbe(t *testing.T) {
	for _, mode := range []string{"same-sequence", "other-sequence", "other-port", "slow-radio", "after-reply"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tun := &quietTun{in: make(chan []byte), closed: make(chan struct{})}
				l := &withheldProbes{scriptedLink: &scriptedLink{
					in: make(chan []byte, 4), sent: make(chan []byte, 4), closed: make(chan struct{}),
				}, probes: make(chan []byte, 3)}
				timing := defaults
				timing.constrained = func(int64) bool { return mode == "slow-radio" }
				c, err := start(tun, func(context.Context, Path, int64) (Link, error) {
					return l, nil
				}, testDirectory(t), func(Status) {}, timing)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				if err := c.Networks(1, 0); err != nil {
					t.Fatal(err)
				}
				tun.in <- testSegment(400)
				synctest.Wait()
				if mode == "after-reply" {
					l.in <- UDP(netip.MustParseAddr("93.184.216.34"), ClientIP, 443, 4026, []byte{1})
				}
				time.Sleep(220 * time.Millisecond)
				next := testSegment(400)
				switch mode {
				case "other-sequence":
					next = testSegment(440)
				case "other-port":
					next[21]++
				}
				tun.in <- next
				time.Sleep(15 * time.Millisecond)
				synctest.Wait()
				if len(l.sent) != 2 {
					t.Fatal("the VPN must not suppress or generate TCP segments before checking the path")
				}
				if mode != "same-sequence" {
					if len(l.probes) > 0 {
						t.Fatal("unrelated traffic accelerated the check")
					}
					return
				}
				if len(l.probes) != 1 {
					t.Fatal("a real retransmission did not advance the first liveness probe")
				}
				l.in <- <-l.probes
				time.Sleep(2 * time.Second)
				synctest.Wait()
				if len(l.probes) != 0 || !l.active || len(l.sent) != 2 {
					t.Fatal("one isolated packet loss caused unnecessary work")
				}
			})
		})
	}
}
