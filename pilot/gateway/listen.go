package gateway

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"exit.host/pilot"
	"github.com/quic-go/quic-go/http3"
)

func listenTCP(addr string) (net.Listener, error) {
	// Go otherwise enables TCP keepalives on accepted sockets, even when
	// the Android dialer has explicitly disabled them. Let user demand
	// trigger liveness checks on either transport.
	config := net.ListenConfig{KeepAlive: -1}
	return config.Listen(context.Background(), "tcp", addr)
}

type Listener struct {
	Addr   string
	Errors chan error
	udp    net.PacketConn
	tcp    net.Listener
	quic   *http3.Server
	https  *http.Server
	once   sync.Once
}

// Listen serves both protocols on the same numeric port. Separate listeners
// may share a hub to provide additional addresses or ports.
func Listen(addr string, conf *tls.Config, h *Hub) (*Listener, error) {
	if conf == nil || conf.ClientAuth != tls.RequireAnyClientCert || conf.VerifyConnection == nil {
		return nil, errors.New("device authentication required")
	}
	return listenHandler(addr, conf, h)
}

func listenHandler(addr string, conf *tls.Config, h http.Handler) (*Listener, error) {
	if conf == nil || (conf.ClientAuth != tls.RequireAnyClientCert && conf.ClientAuth != tls.RequestClientCert) {
		return nil, errors.New("device authentication required")
	}
	tcp, err := listenTCP(addr)
	if err != nil {
		return nil, err
	}
	udp, err := net.ListenPacket("udp", tcp.Addr().String())
	if err != nil {
		_ = tcp.Close()
		return nil, err
	}
	q := &http3.Server{TLSConfig: conf.Clone(), Handler: h, EnableDatagrams: true, QUICConfig: pilot.QUICConfig(), MaxHeaderBytes: 8192}
	tc := conf.Clone()
	tc.NextProtos = []string{"http/1.1"}
	// No access log, handshake details, client addresses or query logging.
	s := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 8192,
		ErrorLog: log.New(io.Discard, "", 0)}
	l := &Listener{Addr: tcp.Addr().String(), Errors: make(chan error, 2), udp: udp, tcp: tcp, quic: q, https: s}
	go func() { l.Errors <- q.Serve(udp) }()
	go func() { l.Errors <- s.Serve(tls.NewListener(tcp, tc)) }()
	return l, nil
}

// StopUDP is also used to exercise abrupt transport loss in the local lab.
func (l *Listener) StopUDP() { _ = l.quic.Close(); _ = l.udp.Close() }
func (l *Listener) Close() {
	l.once.Do(func() { l.StopUDP(); _ = l.https.Close(); _ = l.tcp.Close() })
}
