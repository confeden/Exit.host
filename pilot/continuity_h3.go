package pilot

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"

	"github.com/quic-go/quic-go/http3"
)

// Each approved entry uses a single bidirectional HTTP/3 stream on its
// own protected socket. Closing it must also interrupt a blocked response
// header or inner TLS handshake. It never requests a keepalive.
type h3Entry struct {
	*http3.RequestStream
	paths *migration
}

func (s *h3Entry) LocalAddr() net.Addr  { return s.paths.conn.LocalAddr() }
func (s *h3Entry) RemoteAddr() net.Addr { return s.paths.conn.RemoteAddr() }
func (s *h3Entry) Close() error {
	s.paths.close()
	return nil
}

func (d Dialer) openH3Entry(ctx context.Context, dest Path, network int64, conf *tls.Config, pair string) (net.Conn, error) {
	paths := &migration{dialer: d, ipv6: dest.Address.Addr().Is6()}
	sock, err := paths.transport(ctx, network)
	if err != nil {
		return nil, err
	}
	defer func() {
		if !paths.attached {
			paths.close()
		}
	}()
	conf.NextProtos = []string{http3.NextProtoH3}
	inBand := d.useInBandAuth(dest)
	if inBand {
		conf = conf.Clone()
		conf.Certificates = nil
	}
	qc := QUICConfig()
	qc.EnableDatagrams = false
	q, err := sock.Dial(ctx, net.UDPAddrFromAddrPort(dest.Address), conf, qc)
	if err != nil {
		return nil, err
	}
	paths.conn = q
	abort := context.AfterFunc(ctx, paths.close)
	defer abort()
	tr := &http3.Transport{MaxResponseHeaderBytes: 8192, DisableCompression: true}
	client := tr.NewClientConn(q)
	req, err := http.NewRequestWithContext(ctx, http.MethodConnect, "https://"+conf.ServerName+ContinuityPath, nil)
	if err != nil {
		return nil, err
	}
	req.Proto = ContinuityProtocol
	req.Header.Set(ContinuityHeader, pair)
	if inBand {
		st := q.ConnectionState().TLS
		auth, err := SignDeviceAuth(d.Identity, st.ExportKeyingMaterial, conf.ServerName, ContinuityPath)
		if err != nil {
			return nil, err
		}
		req.Header.Set(DeviceAuthHeader, auth)
	}
	stream, err := client.OpenRequestStream(ctx)
	if err != nil {
		return nil, err
	}
	if err := stream.SendRequestHeader(req); err != nil {
		return nil, err
	}
	res, err := stream.ReadResponse()
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK || len(res.Header.Values(ContinuityHeader)) != 1 ||
		res.Header.Get(ContinuityHeader) != pair || !abort() {
		return nil, errors.New("HTTP/3 entry declined continuity")
	}
	paths.attached = true
	return &h3Entry{RequestStream: stream, paths: paths}, nil
}
