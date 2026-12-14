package pilot

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Measure only authenticated gateway replies. Waiting for an origin server
// must not teach the VPN that its uplink is slow. Increase tolerance at once,
// reduce it gradually, and never schedule probes without application demand.
type responseTime time.Duration

func (r *responseTime) sample(elapsed time.Duration) {
	*r = responseTime(max(elapsed, (7*time.Duration(*r)+elapsed)/8))
}

func (r responseTime) quiet() time.Duration {
	return min(2400*time.Millisecond, max(850*time.Millisecond, 4*time.Duration(r)+400*time.Millisecond))
}

func (r responseTime) pulse() time.Duration {
	return min(2500*time.Millisecond, max(550*time.Millisecond, 3*time.Duration(r)+250*time.Millisecond))
}

// Keep in-memory TCP header signatures while waiting for a reply. A
// repeated sequence in the same flow can advance a health check, never a
// handoff by itself. The application and its TCP stack own all data retries.
type tcpFlight struct {
	key    [12]byte // destination, both ports, sequence (fixed IPv4 source)
	length uint16
	flags  byte
}

func (f *tcpFlight) repeated(b []byte) bool {
	if len(b) < 40 || b[9] != 6 {
		return false
	}
	header := 20 + int(b[32]>>4)*4
	if header < 40 || header > len(b) || (header == len(b) && b[33]&3 == 0) || b[33]&4 != 0 {
		return false
	}
	next := tcpFlight{key: [12]byte(b[16:28]), length: uint16(len(b) - header), flags: b[33] & 3}
	same := *f == next
	*f = next
	return same
}

// On a one-way outage the peer can retransmit a previous response because
// our ACK never reached it. Deliver that packet, but do not let an old ACK
// on the same connection cancel the check for the first unanswered payload.
// Compare sequence numbers modulo 2^32, including wraparound.
func (f tcpFlight) staleACK(b []byte) bool {
	if f.length == 0 || f.flags != 0 || len(b) < 40 || b[9] != 6 || b[33]&0x14 != 0x10 ||
		!bytes.Equal(b[12:16], f.key[:4]) || !bytes.Equal(b[20:22], f.key[6:8]) ||
		!bytes.Equal(b[22:24], f.key[4:6]) {
		return false
	}
	return int32(binary.BigEndian.Uint32(b[28:32])-binary.BigEndian.Uint32(f.key[8:])) <= 0
}

// A small request can follow a bulk response on a reused TCP connection.
// Losing just the large downlink datagrams then leaves short exchanges on
// other sockets working. Remember only recent headers, never the payload.
type downloadBurst struct {
	key   [8]byte // Remote IPv4, local port, remote port.
	last  time.Time
	end   uint32
	count int
}

type downloadWindow struct {
	flows   [4]downloadBurst
	pending bool
	key     [8]byte
	next    uint32
}

func (d *downloadWindow) expect(b []byte, now time.Time) bool {
	if d.pending || !establishedPayload(b) {
		return false
	}
	key := [8]byte(b[16:24])
	next := binary.BigEndian.Uint32(b[28:32])
	for i := range d.flows {
		f := &d.flows[i]
		if f.count >= 4 && f.key == key && now.Sub(f.last) < 10*time.Second && int32(next-f.end) >= 0 {
			d.pending, d.key, d.next = true, key, next
			return true
		}
	}
	return false
}

// Return true only to keep the existing health deadline. The caller has
// already delivered the packet to Android. A full-size packet on any flow
// proves the downlink can carry one. A short in-order reply also satisfies
// the original request, unlike an ACK or a tail beyond a missing segment.
func (d *downloadWindow) waiting(b []byte, now time.Time) bool {
	if len(b) >= 900 {
		d.pending = false
	} else if !d.pending {
		return false
	}
	if len(b) < 40 || b[9] != 6 {
		return d.pending
	}
	key := [8]byte(b[12:20])
	copy(key[4:6], b[22:24])
	copy(key[6:], b[20:22])
	seq := binary.BigEndian.Uint32(b[24:28])
	header := 20 + int(b[32]>>4)*4
	if d.pending {
		if key == d.key {
			// A FIN consumes one sequence number. Even a FIN can arrive
			// beyond the hole. A reset terminates the connection outright.
			length := len(b) - header + int(b[33]&1)
			if b[33]&4 != 0 || (header >= 40 && header <= len(b) && b[33]&0x12 == 0x10 &&
				d.next-seq < uint32(length)) {
				d.pending = false
			}
		}
		return d.pending
	}
	if !establishedPayload(b) {
		return false
	}
	f := &d.flows[0]
	for i := range d.flows {
		other := &d.flows[i]
		if other.key == key {
			f = other
			break
		}
		if other.last.Before(f.last) {
			f = other
		}
	}
	if f.key != key || now.Sub(f.last) >= 3*time.Second {
		*f = downloadBurst{key: key}
	}
	end := seq + uint32(len(b)-header)
	if f.count == 0 || int32(end-f.end) > 0 {
		f.last, f.end, f.count = now, end, min(4, f.count+1)
	}
	return false
}

// Only examine actual demand. Slow transfers cannot be distinguished from
// a slow origin using packet counts alone. Two poor windows arm an in-band
// MTU check, never a switch by themselves. There is no periodic speed test.
type quality struct {
	since, last, nextSample       time.Time
	sent, received, requests, bad int
}

func (q *quality) observe(now time.Time, tx, rx int) bool {
	if now.Before(q.nextSample) {
		return false
	}
	if q.since.IsZero() || now.Sub(q.last) > 3*time.Second {
		*q = quality{since: now}
	}
	q.last = now
	q.sent += tx
	q.received += rx
	if tx > 0 {
		q.requests++
	}
	if now.Sub(q.since) < 4*time.Second {
		return false
	}
	if q.requests >= 4 && q.sent >= 2048 && q.received < 8192 {
		q.bad++
	} else {
		q.bad = 0
	}
	q.sent, q.received, q.requests = 0, 0, 0
	q.since = now
	if q.bad < 2 {
		return false
	}
	*q = quality{nextSample: now.Add(time.Minute)}
	return true
}

// Track a standard query, bounded by the TUN MTU. A lost request is retried
// through the other encrypted resolver. No periodic lookup or fallback to
// a physical network's system DNS is involved.
type dnsWatch struct {
	started, due time.Time
	probing      bool
	suspended    bool
	transferred  bool
	server       netip.Addr
	port         uint16
	query        []byte
	question     dnsmessage.Question
}

func question(b []byte, response bool) (dnsmessage.Question, bool) {
	var parser dnsmessage.Parser
	h, err := parser.Start(b)
	if err != nil || h.Response != response || h.OpCode != 0 || binary.BigEndian.Uint16(b[4:]) != 1 ||
		(h.RCode != dnsmessage.RCodeSuccess && (!response || h.RCode != dnsmessage.RCodeNameError)) {
		return dnsmessage.Question{}, false
	}
	q, err := parser.Question()
	return q, err == nil && q.Class == dnsmessage.ClassINET
}

func (d *dnsWatch) request(b []byte, now time.Time) {
	if !d.due.IsZero() || len(b) < 40 || b[9] != 17 || binary.BigEndian.Uint16(b[22:]) != 53 {
		return
	}
	_, dst, ok := IPv4(b)
	if !ok || (dst != DNS[0] && dst != DNS[1]) {
		return
	}
	port := binary.BigEndian.Uint16(b[20:])
	query := UDPBody(b, port, 53)
	q, ok := question(query, false)
	if !ok || port == 0 {
		return
	}
	*d = dnsWatch{started: now, due: now.Add(1500 * time.Millisecond), server: dst, port: port,
		query: bytes.Clone(query), question: q}
}

func (d *dnsWatch) answer(b []byte) []byte {
	if d.due.IsZero() || len(b) < 40 || b[9] != 17 {
		return b
	}
	src, _, ok := IPv4(b)
	if !ok || (src != d.server && (!d.probing || src != d.alternate())) {
		return b
	}
	a := UDPBody(b, 53, d.port)
	if len(a) < 12 || !bytes.Equal(a[:2], d.query[:2]) {
		return b
	}
	if q, valid := question(a, true); !valid || q != d.question {
		return b
	}
	if src != d.server {
		// Connected UDP clients accept replies only from their original
		// virtual resolver. Preserve the transaction ID and client port.
		b = UDP(d.server, ClientIP, 53, d.port, a)
	}
	*d = dnsWatch{}
	return b
}

func (d *dnsWatch) alternate() netip.Addr {
	if d.server == DNS[1] {
		return DNS[0]
	}
	return DNS[1]
}

func (d *dnsWatch) challenge(now time.Time) []byte {
	d.probing = true
	d.due = now.Add(3 * time.Second)
	return UDP(ClientIP, d.alternate(), d.port, 53, d.query)
}

// Keep a small, fixed allowance for concurrent A/AAAA lookups and bursts.
// Further questions still go through the tunnel, without speculative retries.
type dnsWindow struct {
	slots          [8]dnsWatch
	due, lastReply time.Time
}

func (d *dnsWindow) schedule() {
	d.due = time.Time{}
	for i := range d.slots {
		if next := d.slots[i].due; !next.IsZero() && (d.due.IsZero() || next.Before(d.due)) {
			d.due = next
		}
	}
}

func (d *dnsWindow) request(b []byte, now time.Time) {
	if len(b) < 40 || b[9] != 17 || binary.BigEndian.Uint16(b[22:]) != 53 {
		return
	}
	var next dnsWatch
	next.request(b, now)
	if next.due.IsZero() {
		return
	}
	var empty *dnsWatch
	for i := range d.slots {
		w := &d.slots[i]
		if w.due.IsZero() {
			if empty == nil {
				empty = w
			}
		} else if w.port == next.port && bytes.Equal(w.query[:2], next.query[:2]) && w.question == next.question {
			return // The application's own retry must not reset our deadline.
		}
	}
	if empty != nil {
		*empty = next
		d.schedule()
	}
}

func (d *dnsWindow) answer(b []byte) []byte {
	if d.due.IsZero() || len(b) < 40 || b[9] != 17 || binary.BigEndian.Uint16(b[20:]) != 53 {
		return b
	}
	for i := range d.slots {
		w := &d.slots[i]
		if w.due.IsZero() || w.port != binary.BigEndian.Uint16(b[22:]) {
			continue
		}
		reply := w.answer(b)
		if w.due.IsZero() {
			d.lastReply = time.Now()
			d.schedule()
			return reply
		}
	}
	return b
}

// Keep recent, unanswered DNS questions for one replacement transport.
// They expire even when no network returns. Ordinary UDP is never replayed.
func (d *dnsWindow) suspend(now time.Time) {
	for i := range d.slots {
		w := &d.slots[i]
		if w.due.IsZero() {
			continue
		}
		until := w.started.Add(queuedLifetime)
		if w.transferred || !now.Before(until) {
			*w = dnsWatch{}
			continue
		}
		w.suspended, w.due = true, until
	}
	d.schedule()
}

func (d *dnsWindow) resume(now time.Time) {
	for i := range d.slots {
		w := &d.slots[i]
		if !w.suspended {
			continue
		}
		if !now.Before(w.due) {
			*w = dnsWatch{}
			continue
		}
		w.suspended, w.probing, w.transferred, w.due = false, false, true, now
	}
	d.schedule()
}

// Handle one due question per actor turn. A later successful DNS response
// rules out a blanket resolver outage even if one specific lookup timed out.
func (d *dnsWindow) step(now time.Time) (retry []byte, failedSince time.Time) {
	for i := range d.slots {
		w := &d.slots[i]
		if w.due.IsZero() || now.Before(w.due) {
			continue
		}
		if w.suspended || w.probing {
			if !w.suspended && !w.transferred && !d.lastReply.After(w.started) {
				failedSince = w.started
			}
			*w = dnsWatch{}
		} else {
			retry = w.challenge(now)
		}
		d.schedule()
		break
	}
	return
}
