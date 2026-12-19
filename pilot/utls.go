package pilot

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sync/atomic"

	utls "github.com/refraction-networking/utls"
)

// useInBandAuth keeps legacy single-device lab paths (p.Host == "") on mTLS
// while all named community pool paths (or explicit test opt-in via InBandAuth)
// use uTLS (TCP) and in-band TLS 1.3 exporter authentication with no client cert.
func (d Dialer) useInBandAuth(p Path) bool { return d.InBandAuth || p.Host != "" }

func dialUTLS(ctx context.Context, raw net.Conn, conf *tls.Config) (*utls.UConn, error) {
	if conf == nil || conf.VerifyConnection == nil || conf.ServerName == "" {
		_ = raw.Close()
		return nil, errors.New("uTLS requires pinned server verification")
	}
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_Auto)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	for _, ext := range spec.Extensions {
		switch e := ext.(type) {
		case *utls.ALPNExtension:
			e.AlpnProtocols = []string{"http/1.1"}
		case *utls.RenegotiationInfoExtension:
			// Keep the empty renegotiation_info extension on the wire while
			// preventing utls from flagging config.Renegotiation, which disables
			// TLS 1.3 ExportKeyingMaterial.
			e.Renegotiation = utls.RenegotiateNever
		}
	}
	uconn := utls.UClient(raw, &utls.Config{
		ServerName:         conf.ServerName,
		InsecureSkipVerify: true, // Replaced by mandatory conf.VerifyConnection below.
		MinVersion:         tls.VersionTLS13,
		Renegotiation:      utls.RenegotiateNever,
	}, utls.HelloCustom)
	if err := uconn.ApplyPreset(&spec); err != nil {
		_ = uconn.Close()
		return nil, err
	}
	if err := uconn.HandshakeContext(ctx); err != nil {
		_ = uconn.Close()
		return nil, err
	}
	st := uconn.ConnectionState()
	stdState := tls.ConnectionState{
		Version:            st.Version,
		HandshakeComplete:  st.HandshakeComplete,
		ServerName:         st.ServerName,
		NegotiatedProtocol: st.NegotiatedProtocol,
		PeerCertificates:   st.PeerCertificates,
	}
	if stdState.Version != tls.VersionTLS13 {
		_ = uconn.Close()
		return nil, errors.New("gateway did not negotiate TLS 1.3")
	}
	if err := conf.VerifyConnection(stdState); err != nil {
		_ = uconn.Close()
		return nil, err
	}
	return uconn, nil
}

type inBandRoundTripper struct {
	dialer   Dialer
	path     Path
	network  int64
	conf     *tls.Config
	identity tls.Certificate
}

func (rt *inBandRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	nd := net.Dialer{Control: rt.dialer.control(rt.network), KeepAlive: -1}
	raw, err := nd.DialContext(req.Context(), "tcp", rt.path.Address.String())
	if err != nil {
		return nil, err
	}
	uconn, err := dialUTLS(req.Context(), raw, rt.conf)
	if err != nil {
		return nil, err
	}
	host := req.Host
	if host == "" {
		host = req.URL.Hostname()
	}
	st := uconn.ConnectionState()
	auth, err := SignDeviceAuth(rt.identity, st.ExportKeyingMaterial, host, req.URL.Path)
	if err != nil {
		_ = uconn.Close()
		return nil, err
	}
	cloned := req.Clone(req.Context())
	cloned.Header.Set(DeviceAuthHeader, auth)

	var used atomic.Bool
	tr := &http.Transport{
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 8192,
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			if used.Swap(true) {
				return nil, errors.New("uTLS connection already used")
			}
			return uconn, nil
		},
	}
	resp, err := tr.RoundTrip(cloned)
	if err != nil && !used.Load() {
		_ = uconn.Close()
	}
	return resp, err
}
