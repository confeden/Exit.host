package pilot

import (
	"context"
	"encoding/binary"
	"reflect"
	"testing"
	"testing/synctest"
	"time"
)

func bulkSegment(seq uint32, port uint16) []byte {
	b := append(testReply(40), make([]byte, 960)...)
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	b[10], b[11] = 0, 0
	binary.BigEndian.PutUint16(b[10:], checksum(b[:20]))
	binary.BigEndian.PutUint16(b[22:], port)
	binary.BigEndian.PutUint32(b[24:], seq)
	return b
}

func TestDownloadWindowBounds(t *testing.T) {
	now := time.Now()
	req := testSegment(40)
	binary.BigEndian.PutUint32(req[28:], 4000)
	var w downloadWindow
	for range 10 {
		w.waiting(bulkSegment(0, 4026), now)
	}
	if w.expect(req, now) {
		t.Fatal("duplicate segment became a burst")
	}
	for i := range 3 {
		w.waiting(bulkSegment(uint32(i+1)*1000, 4026), now)
	}
	trained := w
	if !w.expect(req, now) || w.expect(req, now) {
		t.Fatal("a recent burst should arm one pending check")
	}
	for _, mode := range []string{"old", "gap", "other", "behind", "no-data", "evicted"} {
		check, b, at := trained, append([]byte(nil), req...), now
		switch mode {
		case "old":
			at = now.Add(10 * time.Second)
		case "gap":
			at = now.Add(3 * time.Second)
			check.waiting(bulkSegment(4000, 4026), at)
			binary.BigEndian.PutUint32(b[28:], 5000)
		case "other":
			b[21]++
		case "behind":
			binary.BigEndian.PutUint32(b[28:], 3999)
		case "no-data":
			b = b[:40]
		case "evicted":
			for i := range 4 {
				check.waiting(bulkSegment(0, uint16(5000+i)), now.Add(time.Second))
			}
		}
		if check.expect(b, at) {
			t.Errorf("%s unexpectedly started a check", mode)
		}
	}
	for _, tc := range []struct {
		name        string
		seq         uint32
		flags       byte
		keepWaiting bool
	}{
		{"unrelated", 4000, 0x18, true},
		{"out of order", 5000, 0x18, true},
		{"duplicate", 3960, 0x18, true},
		{"partial overlap", 3990, 0x18, false},
		{"short reply", 4000, 0x18, false},
		{"ack", 4000, 0x10, true},
		{"finish", 4000, 0x11, false},
		{"finish after gap", 5000, 0x11, true},
		{"reset", 0, 4, false},
	} {
		next, b := w, testReply(80)
		binary.BigEndian.PutUint32(b[24:], tc.seq)
		b[33] = tc.flags
		if tc.flags != 0x18 {
			b = b[:40]
		}
		if tc.name == "unrelated" {
			b[23]++
		}
		if next.waiting(b, now) != tc.keepWaiting {
			t.Errorf("incorrect progress for %s", tc.name)
		}
	}
	if w.waiting(bulkSegment(0, 5000), now) || w.pending {
		t.Fatal("a large reply on the same path did not cancel the check")
	}
	var wrap downloadWindow
	for i := uint32(0); i < 4; i++ {
		wrap.waiting(bulkSegment(i*1000-4010, 4026), now)
	}
	binary.BigEndian.PutUint32(req[28:], ^uint32(0)-9)
	reply := testReply(80)
	binary.BigEndian.PutUint32(reply[24:], ^uint32(0)-19)
	if !wrap.expect(req, now) || wrap.waiting(reply, now) {
		t.Fatal("TCP sequence wrap lost valid progress")
	}
}

func BenchmarkDownloadWindow(b *testing.B) {
	var w downloadWindow
	now := time.Now()
	req, response := testSegment(40), bulkSegment(0, 4026)
	var seq uint32
	b.ReportAllocs()
	for b.Loop() {
		binary.BigEndian.PutUint32(req[28:], seq)
		w.expect(req, now)
		binary.BigEndian.PutUint32(response[24:], seq)
		w.waiting(response, now)
		seq += 1000
	}
	b.ReportMetric(float64(reflect.TypeOf(w).Size()), "B/window")
}

func TestDownloadProbeBudget(t *testing.T) {
	for _, mode := range []string{"healthy", "short", "unrelated", "stream"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := testDirectory(t)
				if mode == "stream" {
					d.Paths[0].Protocol = WebSocket
				}
				tun := &capturedTun{quietTun: quietTun{in: make(chan []byte), closed: make(chan struct{})}, out: make(chan []byte, 32)}
				l := &withheldProbes{scriptedLink: &scriptedLink{
					in: make(chan []byte, 8), sent: make(chan []byte, 4), closed: make(chan struct{}),
				}, probes: make(chan []byte, 4)}
				c, err := start(tun, func(context.Context, Path, int64) (Link, error) {
					return l, nil
				}, d, func(Status) {}, defaults)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				if err := c.Networks(1, 0); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				for i := range 4 {
					l.in <- bulkSegment(uint32(i)*1000, 4026)
				}
				time.Sleep(2 * time.Second)
				synctest.Wait()
				before := c.ControlBytes()
				if len(l.probes) != 0 {
					t.Fatal("inbound data alone generated a probe")
				}
				for i := range 2 {
					req := testSegment(40 + uint32(40*i))
					binary.BigEndian.PutUint32(req[28:], 4000)
					tun.in <- req
					<-l.sent
					reply := testReply(80 + uint32(40*i))
					binary.BigEndian.PutUint32(reply[24:], 4000)
					switch mode {
					case "healthy":
						reply = bulkSegment(4000, 4026)
						binary.BigEndian.PutUint32(reply[28:], 80+uint32(40*i))
					case "unrelated", "stream":
						reply[23]++
					}
					l.in <- reply
					time.Sleep(time.Second)
					synctest.Wait()
					if mode == "unrelated" && i == 0 {
						if len(l.probes) != 1 {
							t.Fatal("missing full-size check")
						}
						response := <-l.probes
						if len(response) != MTU {
							t.Fatal("short pulse cannot verify the downlink")
						}
						l.in <- response
						synctest.Wait()
					} else if len(l.probes) != 0 {
						t.Fatal("unexpected or repeated probe")
					}
				}
				time.Sleep(time.Minute)
				synctest.Wait()
				want := int64(0)
				if mode == "unrelated" {
					want = 2 * MTU
				}
				if len(tun.out) != 6 || len(l.probes) != 0 || c.ControlBytes()-before != want {
					t.Fatal("unexpected traffic, suppressed packets or idle probe")
				}
			})
		})
	}
}
