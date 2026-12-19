package pilot

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/coder/websocket"
	connectip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
)

const (
	IPPath         = "/.well-known/masque/ip/*/*/"
	StreamPath     = "/ip"
	StreamProtocol = "exit-ip-v1"
	// Allow one predecessor to deliver packets already in flight. No
	// application packet is deliberately transmitted over two routes.
	DrainWindow = 350 * time.Millisecond
)

var (
	ClientPrefix = netip.PrefixFrom(ClientIP, 32)
	DefaultRoute = connectip.IPRoute{StartIP: netip.IPv4Unspecified(), EndIP: netip.MustParseAddr("255.255.255.255")}
)

func Template(name string) (*uritemplate.Template, error) {
	if !ValidName(name) {
		return nil, errors.New("invalid gateway authority")
	}
	return uritemplate.New("https://" + name + IPPath)
}

// Link carries whole IP packets. Read and Write may run concurrently.
// Write must neither retain the packet nor leave it modified on return.
type Link interface {
	Read([]byte) (int, error)
	Write([]byte) error
	Close() error
}

// BindSocket runs before connect. Android must both protect the fd and bind
// it to the selected physical Network. No unprotected retry is permitted.
type BindSocket func(fd int, network int64) error

type Dialer struct {
	Identity tls.Certificate
	Bind     BindSocket
	// An optional first-hop estimate. This only relaxes timing, never trust.
	Constrained func(network int64) bool
	// A physical IPv6 default route can change the first DNS question.
	// Only a handshake with a signed identity can confirm reachability.
	HasIPv6 func(network int64) bool
	// Opt-in uTLS + in-band TLS 1.3 exporter auth for tests on literal lab paths.
	// Named community pool paths always enable it automatically.
	InBandAuth bool
	book       *discovery
	history    *routeHistory
}

func (d Dialer) control(network int64) func(string, string, syscall.RawConn) error {
	return func(_, _ string, raw syscall.RawConn) error {
		if d.Bind == nil {
			return nil
		} // Host test client only.
		var bindErr error
		if err := raw.Control(func(fd uintptr) { bindErr = d.Bind(int(fd), network) }); err != nil {
			return err
		}
		return bindErr
	}
}

func (d Dialer) httpClient(p Path, network int64, config *tls.Config) *http.Client {
	if d.useInBandAuth(p) {
		return &http.Client{
			Transport: &inBandRoundTripper{
				dialer: d, path: p, network: network, conf: config, identity: d.Identity,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect refused") },
		}
	}
	dialer := net.Dialer{Control: d.control(network), KeepAlive: -1}
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: config, DisableKeepAlives: true, DisableCompression: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "tcp", p.Address.String())
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect refused") },
	}
}

func (d Dialer) Open(ctx context.Context, p Path, network int64) (linkResult Link, openErr error) {
	conf, err := p.TLS(d.Identity)
	if err != nil {
		return nil, err
	}
	if p.via != nil {
		return d.continueSession(ctx, p, network, conf)
	}
	p, record, err := d.destination(ctx, p, conf.ServerName, network)
	if err != nil {
		return nil, err
	}
	defer func() { record(openErr == nil) }()
	switch p.Protocol {
	case WebSocket:
		ws, res, err := websocket.Dial(ctx, "wss://"+conf.ServerName+StreamPath, &websocket.DialOptions{
			HTTPClient: d.httpClient(p, network, conf), Subprotocols: []string{StreamProtocol},
		})
		if err != nil {
			return nil, err
		}
		if ws.Subprotocol() != StreamProtocol {
			_ = ws.CloseNow()
			return nil, errors.New("missing IP subprotocol")
		}
		ws.SetReadLimit(MTU)
		return &stream{conn: ws, offer: readOffers(res.Header)}, nil
	case Masque:
		conf.NextProtos = []string{http3.NextProtoH3}
		inBand := d.useInBandAuth(p)
		if inBand {
			conf = conf.Clone()
			conf.Certificates = nil
		}
		paths := &migration{dialer: d, ipv6: p.Address.Addr().Is6()}
		physical, err := paths.transport(ctx, network)
		if err != nil {
			return nil, err
		}
		defer func() {
			if !paths.attached {
				paths.close()
			}
		}()
		// Abort both a silent QUIC handshake and a peer that stops after
		// completing TLS but before the extended CONNECT response.
		abort := context.AfterFunc(ctx, func() { _ = physical.Conn.Close() })
		qc := QUICConfig()
		if d.Constrained != nil && d.Constrained(network) {
			qc.HandshakeIdleTimeout = 8 * time.Second
		}
		template, err := Template(conf.ServerName)
		if err != nil {
			abort()
			return nil, err
		}
		req, err := connectip.NewRequest(ctx, template)
		if err != nil {
			abort()
			return nil, err
		}
		tr := connectip.Transport{
			TLSClientConfig: conf, QUICConfig: qc,
			DialAddr: func(ctx context.Context, _ string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
				q, err := physical.Dial(ctx, net.UDPAddrFromAddrPort(p.Address), tc, qc)
				if err != nil {
					return nil, err
				}
				if inBand {
					st := q.ConnectionState().TLS
					auth, err := SignDeviceAuth(d.Identity, st.ExportKeyingMaterial, conf.ServerName, IPPath)
					if err != nil {
						_ = q.CloseWithError(0, "")
						return nil, err
					}
					req.Header().Set(DeviceAuthHeader, auth)
				}
				paths.conn = q
				return q, err
			},
		}
		conn, res, err := tr.Dial(req)
		if err != nil {
			abort()
			return nil, err
		}
		paths.attached = true
		link := &datagrams{conn: conn, paths: paths, offer: readOffers(res.Header)}
		addrs, err := conn.ReceiveAddressAssignment(ctx)
		if err == nil && (len(addrs) != 1 || addrs[0].IPPrefix != ClientPrefix) {
			err = errors.New("unexpected address assignment")
		}
		if err == nil {
			var routes []connectip.IPRoute
			routes, err = conn.Routes(ctx)
			if err == nil && (len(routes) != 1 || routes[0] != DefaultRoute) {
				err = errors.New("unexpected route")
			}
		}
		if !abort() || err != nil {
			_ = link.Close()
			if err != nil {
				return nil, err
			}
			return nil, ctx.Err()
		}
		return link, nil
	default:
		return nil, errors.New("unknown transport")
	}
}

func QUICConfig() *quic.Config {
	return &quic.Config{EnableDatagrams: true, InitialPacketSize: 1350, MaxIdleTimeout: 2 * time.Minute,
		HandshakeIdleTimeout: 4 * time.Second, MaxIncomingStreams: 8, MaxIncomingUniStreams: 8}
}

type datagrams struct {
	conn  *connectip.Conn
	paths *migration
	offer entryOffers
	once  sync.Once
	err   error
}

func MasqueLink(c *connectip.Conn) Link         { return &datagrams{conn: c} }
func (l *datagrams) Read(b []byte) (int, error) { return l.conn.ReadPacket(b) }
func (l *datagrams) Write(b []byte) error {
	// connect-ip-go decrements the hop count and modifies the checksum in
	// place before copying the packet into a datagram. Keep the original
	// header for a bounded control retry or a failed TCP write.
	if len(b) < 20 || b[0] != 0x45 {
		return errors.New("expected a fixed-header IPv4 packet")
	}
	ttl, hi, lo := b[8], b[10], b[11]
	icmp, err := l.conn.WritePacket(b)
	b[8], b[10], b[11] = ttl, hi, lo
	if len(icmp) != 0 {
		return errors.New("insufficient datagram MTU")
	}
	return err
}
func (l *datagrams) Close() error {
	l.once.Do(func() {
		if l.paths != nil {
			l.paths.close()
		}
		l.err = l.conn.Close()
	})
	return l.err
}

type stream struct {
	conn  *websocket.Conn
	offer entryOffers
}

func WebSocketLink(c *websocket.Conn) Link { c.SetReadLimit(MTU); return &stream{conn: c} }
func (l *stream) Read(b []byte) (int, error) {
	kind, msg, err := l.conn.Reader(context.Background())
	if err != nil {
		return 0, err
	}
	if kind != websocket.MessageBinary || len(b) == 0 {
		return 0, errors.New("invalid IP message")
	}
	// Read fragments straight into the caller's packet buffer. Accept
	// only a complete message, even if a fragment exactly fills b.
	n := 0
	for {
		dst := b[n:]
		if len(dst) == 0 {
			dst = make([]byte, 1)
		}
		m, err := msg.Read(dst)
		n += m
		if n > len(b) || n > MTU {
			return 0, errors.New("oversized IP message")
		}
		if err == io.EOF && n != 0 {
			return n, nil
		}
		if err != nil {
			return 0, err
		}
	}
}
func (l *stream) Write(b []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return l.conn.Write(ctx, websocket.MessageBinary, b)
}
func (l *stream) Close() error { return l.conn.CloseNow() }
