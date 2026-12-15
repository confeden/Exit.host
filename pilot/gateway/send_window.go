package gateway

import (
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// Each device has one packet queue. Independent multi-megabyte TCP send
// buffers can overflow it before the encrypted link drains the first burst.
// Share a window across active downloads and leave room for acknowledgments,
// short replies and datagrams. The separate transfer policy sets rates.
const (
	sendQueuePackets = 1024
	sendWindowBytes  = 1 << 20
	sendWarmup       = 64 << 10
	sendSample       = 250 * time.Millisecond
	sendQuiet        = time.Second
)

// Only the downstream copy loop touches this state. Qualify again after a
// quiet interval so occasional small replies on a reused socket stay cheap.
type sendActivity struct {
	bytes int
	last  time.Time
	next  time.Time
}

func (a *sendActivity) due(now time.Time, n int) bool {
	if now.Sub(a.last) >= sendQuiet {
		a.bytes = 0
	}
	a.last = now
	if a.bytes < sendWarmup {
		a.bytes += n
		if a.bytes < sendWarmup {
			return false
		}
	}
	if now.Before(a.next) {
		return false
	}
	a.next = now.Add(sendSample)
	return true
}

type sendWindows struct {
	mu     sync.Mutex
	active map[*tcpip.SocketOptions]time.Time
	sweep  time.Time
	share  int64
}

func (w *sendWindows) observe(socket *tcpip.SocketOptions, now time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.active == nil {
		w.active = make(map[*tcpip.SocketOptions]time.Time)
	}
	_, known := w.active[socket]
	w.active[socket] = now
	if !now.Before(w.sweep) {
		w.sweep = now.Add(sendSample)
		for other, last := range w.active {
			if now.Sub(last) >= sendQuiet {
				delete(w.active, other)
			}
		}
	}
	share := int64(max(tcp.MinBufferSize, sendWindowBytes/len(w.active)))
	if share != w.share {
		w.share = share
		for other := range w.active {
			other.SetSendBufferSize(share, true)
		}
	} else if !known {
		// A new socket may have taken the place of a quiet or closed one.
		socket.SetSendBufferSize(share, true)
	}
}

func (w *sendWindows) forget(socket *tcpip.SocketOptions) {
	w.mu.Lock()
	delete(w.active, socket)
	w.mu.Unlock()
}
