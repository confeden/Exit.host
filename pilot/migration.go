package pilot

import (
	"context"
	"errors"
	"net"
	"sync"

	"github.com/quic-go/quic-go"
)

// Keep at most two protected UDP sockets per authenticated connection. The
// original Transport remains registered with quic-go until the session ends.
// Neither socket requests its radio to stay awake. A third network handle
// uses the normal candidate race, so old interfaces cannot accumulate.
type migration struct {
	mu                     sync.Mutex
	dialer                 Dialer
	ipv6, closed, attached bool
	conn                   *quic.Conn
	sockets                map[int64]*quic.Transport
	current                *quic.Path
}

// QUIC can carry either direct IP datagrams or a single authenticated
// stream to an entry. In the latter case the exit-facing TLS socket stays
// inside that stream. Its inner WebSocket must never be dialed a second
// time just to change the outer radio.
func (c *candidate) mobility() *migration {
	if c == nil {
		return nil
	}
	switch link := c.conn.(type) {
	case *datagrams:
		return link.paths
	case *continued:
		if outer, ok := link.outer.(*h3Entry); ok {
			return outer.paths
		}
	}
	return nil
}

func (m *migration) transport(ctx context.Context, network int64) (*quic.Transport, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, net.ErrClosed
	}
	if tr := m.sockets[network]; tr != nil {
		return tr, nil
	}
	if len(m.sockets) >= 2 {
		return nil, errors.New("new QUIC connection required")
	}
	family, addr := "udp4", "0.0.0.0:0"
	if m.ipv6 {
		family, addr = "udp6", "[::]:0"
	}
	lc := net.ListenConfig{Control: m.dialer.control(network)}
	sock, err := lc.ListenPacket(ctx, family, addr)
	if err != nil {
		return nil, err
	}
	tr := &quic.Transport{Conn: sock}
	if m.sockets == nil {
		m.sockets = make(map[int64]*quic.Transport)
	}
	m.sockets[network] = tr
	return tr, nil
}

func (m *migration) probe(ctx context.Context, network int64) (*quic.Path, error) {
	tr, err := m.transport(ctx, network)
	if err != nil {
		return nil, err
	}
	path, err := m.conn.AddPath(tr)
	if err != nil {
		return nil, err
	}
	if err = path.Probe(ctx); err != nil {
		_ = path.Close()
		return nil, err
	}
	return path, nil
}

func (m *migration) use(path *quic.Path) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return net.ErrClosed
	}
	if err := path.Switch(); err != nil {
		return err
	}
	if m.current != nil {
		_ = m.current.Close()
	}
	m.current = path
	return nil
}

func (m *migration) close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	m.closed = true
	if m.conn != nil {
		_ = m.conn.CloseWithError(0, "")
	}
	for _, tr := range m.sockets {
		_ = tr.Close()
		_ = tr.Conn.Close()
	}
}
