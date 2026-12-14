package gateway

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/maphash"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// One forwarder owns one device's heavy-transfer budget. Only sustained
// transfers share it. The origin window groups parallel and segmented reads
// without retaining addresses, host names or packet data.
const (
	freeBytesPerSecond = 5_000_000 / 8
	freeBurst          = 256 << 10
	freeTCPChunk       = 16 << 10
	transferThreshold  = 10 << 20
	interactiveBytes   = 128 << 10
	transferGap        = 15 * time.Second
)

type freePolicy struct {
	budget *rate.Limiter
	seed   maphash.Seed
	lanes  [2][128]transferLane
}

func newFreePolicy() *freePolicy {
	return &freePolicy{budget: rate.NewLimiter(freeBytesPerSecond, freeBurst), seed: maphash.MakeSeed()}
}

type transferWindow struct {
	last  time.Time
	bytes int
}

// Return the bytes above the threshold, including a partial crossing block.
func (w *transferWindow) add(now time.Time, n int) int {
	if now.Sub(w.last) >= transferGap {
		w.bytes = 0
	}
	w.last = now
	free := min(n, transferThreshold-w.bytes)
	w.bytes += free
	return n - free
}

type transferLane struct {
	mu   sync.Mutex
	tag  uint64
	span transferWindow
}

// Both directions have independent windows. A download must never delay
// requests on another connection or the return traffic of the same stream.
type transfer struct {
	flow transferWindow
	lane *transferLane
	tag  uint64
}

func (p *freePolicy) transfer(addr netip.Addr, down bool) transfer {
	tag := maphash.Comparable(p.seed, addr)
	dir := 0
	if down {
		dir = 1
	}
	return transfer{lane: &p.lanes[dir][tag%uint64(len(p.lanes[dir]))], tag: tag}
}

func (s *transfer) charge(now time.Time, n int) int {
	own := s.flow.add(now, n)
	l := s.lane
	l.mu.Lock()
	if l.tag != s.tag {
		l.tag, l.span = s.tag, transferWindow{}
	}
	group := l.span.add(now, n)
	l.mu.Unlock()
	// A small new request gets priority even while a download to the same
	// address is active. A hash collision can evict an aggregate window, but
	// can neither throttle an unrelated address nor reset a long-lived flow.
	aboveSmall := max(0, s.flow.bytes-interactiveBytes)
	return max(own, min(group, aboveSmall))
}

func (p *freePolicy) wait(ctx context.Context, n int) error {
	// No queue of payload copies. Each active pipe retains at most its current
	// buffer. A full UDP socket drops datagrams normally under overload.
	return p.budget.WaitN(ctx, n)
}

func torrentPort(port uint16) bool {
	return port >= 6881 && port <= 6889 || port == 6969 || port == 51413
}

const peerGreeting = "\x13BitTorrent protocol"

// Match the initial greeting across reads. Retain only the length of the
// matching prefix. Short application messages must not wait for another read.
// A fragmented peer greeting never reaches the other end in full.
type tcpScreen struct{ matched int }

func (s *tcpScreen) blocked(b []byte) bool {
	if s.matched < 0 {
		return false
	}
	if s.matched == 0 && bytes.HasPrefix(b, []byte("GET ")) {
		// Best effort when a tracker request line is visible in the first
		// chunk. Don't buffer arbitrary HTTP requests or decrypt HTTPS.
		s.matched = -1
		line, _, _ := bytes.Cut(b, []byte("\n"))
		target, _, _ := bytes.Cut(line[4:], []byte(" "))
		path, query, _ := bytes.Cut(target, []byte("?"))
		return bytes.Contains(query, []byte("info_hash=")) &&
			(bytes.Contains(query, []byte("peer_id=")) || bytes.HasSuffix(path, []byte("/scrape")))
	}
	rest := peerGreeting[s.matched:]
	n := min(len(rest), len(b))
	if string(b[:n]) != rest[:n] {
		s.matched = -1
		return false
	}
	s.matched += n
	return s.matched == len(peerGreeting)
}

// Recognizable public BitTorrent wire formats only. Encrypted or otherwise
// unrecognized traffic is still charged to the same sustained budget.
func torrentDatagram(b []byte) bool {
	// BEP 15 tracker connect, including protocol ID and action.
	if len(b) >= 16 && binary.BigEndian.Uint64(b) == 0x41727101980 &&
		binary.BigEndian.Uint32(b[8:]) == 0 {
		return true
	}
	// BEP 5 KRPC queries contain a bencoded arguments dictionary and node ID.
	if len(b) >= 40 && b[0] == 'd' && b[len(b)-1] == 'e' &&
		bytes.Contains(b, []byte("1:y1:q")) && bytes.Contains(b, []byte("1:ad")) &&
		bytes.Contains(b, []byte("2:id20:")) {
		return bytes.Contains(b, []byte("1:q9:get_peers")) ||
			bytes.Contains(b, []byte("1:q13:announce_peer")) ||
			bytes.Contains(b, []byte("1:q9:find_node")) ||
			bytes.Contains(b, []byte("1:q4:ping"))
	}
	// BEP 29 data packet. Bound the extension chain by the datagram length.
	if len(b) >= 20+len(peerGreeting) && b[0] == 1 {
		next, offset := b[1], 20
		for next != 0 && offset+2 <= len(b) {
			next, offset = b[offset], offset+2+int(b[offset+1])
		}
		return next == 0 && offset <= len(b) && bytes.HasPrefix(b[offset:], []byte(peerGreeting))
	}
	return false
}
