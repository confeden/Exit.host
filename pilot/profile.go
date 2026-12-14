// Package pilot implements a single-device, single-region transport pilot.
package pilot

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

const (
	Masque     = "h3"
	WebSocket  = "wss"
	ServerName = "edge.exit.invalid" // Non-resolvable identity for local labs.
	MTU        = 1280
	MaxProfile = 64 << 10
)

var (
	ClientIP  = netip.MustParseAddr("10.76.0.2")
	ControlIP = netip.MustParseAddr("10.76.0.1")
	DNS       = [2]netip.Addr{netip.MustParseAddr("10.76.0.53"), netip.MustParseAddr("10.76.0.54")}
	label     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
)

type Path struct {
	ID          string
	Protocol    string
	Address     netip.AddrPort
	Certificate []byte // Signed metadata pins both the leaf and its exact DNS SAN.
	// Compact directories carry no literal address or certificate body.
	// These fields are populated exclusively by the signed pool decoder.
	Host string `json:"-"`
	Port uint16 `json:"-"`
	Pin  []byte `json:"-"`
	// Only the recovery planner may join two already verified paths.
	via *Path
}

var hostnamePart = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func ValidName(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") {
		return false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	for _, part := range strings.Split(name, ".") {
		if !hostnamePart.MatchString(part) {
			return false
		}
	}
	return true
}

func (p Path) leaf() (*x509.Certificate, error) {
	c, err := x509.ParseCertificate(p.Certificate)
	if err != nil || c.IsCA || len(c.DNSNames) != 1 || !ValidName(c.DNSNames[0]) ||
		c.VerifyHostname(c.DNSNames[0]) != nil {
		return nil, errors.New("invalid gateway identity")
	}
	return c, nil
}

type Directory struct {
	Region   string
	Tier     string
	Revision int64
	Expires  time.Time
	Paths    []Path // Descending preference. A working path survives reordering.
}

type envelope struct {
	Payload   []byte
	Signature []byte
}

func decode(data []byte, out any) error {
	if len(data) == 0 || len(data) > MaxProfile {
		return errors.New("invalid profile size")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(out) != nil || dec.Decode(new(any)) != io.EOF {
		return errors.New("invalid profile encoding")
	}
	return nil
}

func (d Directory) validate(now time.Time) error {
	if !label.MatchString(d.Region) || d.Tier != "FREE" || d.Revision < 1 || len(d.Paths) > maxPaths ||
		!d.Expires.After(now) || d.Expires.After(now.Add(31*24*time.Hour)) {
		return errors.New("invalid or expired FREE directory")
	}
	seen := map[string]bool{}
	for _, p := range d.Paths {
		if !label.MatchString(p.ID) || seen[p.ID] || p.via != nil || (p.Protocol != Masque && p.Protocol != WebSocket) {
			return errors.New("invalid or duplicate path")
		}
		seen[p.ID] = true
		if p.Host != "" {
			if !validPoolName(p.Host) || p.Port == 0 || len(p.Pin) != sha256.Size ||
				p.Address != (netip.AddrPort{}) || len(p.Certificate) != 0 {
				return errors.New("invalid named path")
			}
			continue
		}
		ip := p.Address.Addr()
		if p.Port != 0 || len(p.Pin) != 0 || !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() ||
			ip.Zone() != "" || ip.Is4In6() || p.Address.Port() == 0 {
			return errors.New("invalid literal path")
		}
		c, err := p.leaf()
		if err != nil ||
			now.Before(c.NotBefore) || c.NotAfter.Before(d.Expires) {
			return errors.New("invalid or short-lived server certificate")
		}
	}
	return nil
}

func Sign(d Directory, key ed25519.PrivateKey, now time.Time) ([]byte, error) {
	if err := d.validate(now); err != nil {
		return nil, err
	}
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid signing key")
	}
	for _, p := range d.Paths {
		if p.Host != "" {
			return nil, errors.New("use SignPool for named paths")
		}
	}
	data, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(envelope{data, ed25519.Sign(key, data)})
	if len(raw) > MaxProfile {
		return nil, errors.New("directory too large")
	}
	return raw, err
}

// Verify authenticates the exact encoded payload before decoding endpoints.
// The trust root and revision floor come from outside the untrusted envelope.
func Verify(raw []byte, root ed25519.PublicKey, region string, floor int64, now time.Time) (Directory, error) {
	if bytes.HasPrefix(raw, []byte(poolPrefix)) {
		return verifyPool(raw, root, region, floor, now)
	}
	var e envelope
	var d Directory
	if len(root) != ed25519.PublicKeySize || decode(raw, &e) != nil || !ed25519.Verify(root, e.Payload, e.Signature) {
		return d, errors.New("directory signature rejected")
	}
	if err := decode(e.Payload, &d); err != nil {
		return Directory{}, err
	}
	if d.Region != region || d.Revision < floor {
		return Directory{}, errors.New("wrong region or directory rollback")
	}
	if err := d.validate(now); err != nil {
		return Directory{}, err
	}
	return d, nil
}

func (p Path) Equal(q Path) bool {
	if (p.via == nil) != (q.via == nil) || (p.via != nil && !p.via.Equal(*q.via)) {
		return false
	}
	return p.ID == q.ID && p.Protocol == q.Protocol && p.Address == q.Address &&
		p.Host == q.Host && p.Port == q.Port && bytes.Equal(p.Pin, q.Pin) && bytes.Equal(p.Certificate, q.Certificate)
}

func (p Path) gatewayID() [sha256.Size]byte {
	if len(p.Pin) == sha256.Size {
		return [sha256.Size]byte(p.Pin)
	}
	return sha256.Sum256(p.Certificate)
}

func (p Path) Public() bool { return p.Host != "" || PublicIP(p.Address.Addr()) }

func (p Path) TLS(identity tls.Certificate) (*tls.Config, error) {
	if p.Host != "" {
		if !validPoolName(p.Host) || len(p.Pin) != sha256.Size {
			return nil, errors.New("invalid named gateway")
		}
		// The signer publishes a digest instead of a self-signed leaf. Trust
		// only the exact leaf after the digest matches, then run normal X.509
		// checks including validity, exact DNS SAN and server key usage.
		pin := p.gatewayID()
		return &tls.Config{
			MinVersion: tls.VersionTLS13, ServerName: p.Host, Certificates: []tls.Certificate{identity},
			InsecureSkipVerify: true, // Replaced by the mandatory verification below.
			VerifyConnection: func(s tls.ConnectionState) error {
				if len(s.PeerCertificates) != 1 || sha256.Sum256(s.PeerCertificates[0].Raw) != pin {
					return errors.New("wrong gateway identity")
				}
				cert := s.PeerCertificates[0]
				if cert.IsCA || len(cert.DNSNames) != 1 || cert.DNSNames[0] != p.Host {
					return errors.New("wrong gateway hostname")
				}
				roots := x509.NewCertPool()
				roots.AddCert(cert)
				_, err := cert.Verify(x509.VerifyOptions{Roots: roots, DNSName: p.Host})
				return err
			},
		}, nil
	}
	cert, err := p.leaf()
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: cert.DNSNames[0],
		Certificates: []tls.Certificate{identity},
		VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) != 1 || !bytes.Equal(s.PeerCertificates[0].Raw, cert.Raw) {
				return errors.New("wrong gateway identity")
			}
			return nil
		},
	}, nil
}

// DeviceTLS authorizes one enrolled public key. TLS verifies proof of possession.
// This pilot has one virtual address and must never admit a second device.
func DeviceTLS(server tls.Certificate, device [sha256.Size]byte) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{server},
		MinVersion:   tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert,
		SessionTicketsDisabled: true,
		VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) != 1 {
				return errors.New("missing device identity")
			}
			c := s.PeerCertificates[0]
			if sha256.Sum256(c.RawSubjectPublicKeyInfo) != device || time.Now().Before(c.NotBefore) || time.Now().After(c.NotAfter) {
				return errors.New("device rejected")
			}
			return nil
		},
	}
}
