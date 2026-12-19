package pilot

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strings"
)

const (
	DeviceAuthHeader = "Authorization"
	deviceAuthPrefix = "Bearer "
	deviceAuthLabel  = "EXPORTER-exit-device-v1"
)

var errDeviceAuth = errors.New("invalid device proof")

// DeviceAuthDigest binds the device signature to the exact TLS 1.3 session
// exporter value, target host, and request path so a captured header cannot
// be replayed across connections or endpoints.
func DeviceAuthDigest(ekm []byte, host, path string) [sha256.Size]byte {
	h := sha256.New()
	h.Write(ekm)
	h.Write([]byte{0})
	h.Write([]byte(host))
	h.Write([]byte{0})
	h.Write([]byte(path))
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return sum
}

// SignDeviceAuth proves possession of the enrolled P-256 device key inside
// an already-encrypted TLS 1.3 channel, avoiding a client certificate on the wire.
func SignDeviceAuth(identity tls.Certificate, export func(label string, context []byte, length int) ([]byte, error), host, path string) (string, error) {
	if export == nil || host == "" || path == "" {
		return "", errDeviceAuth
	}
	signer, ok := identity.PrivateKey.(crypto.Signer)
	if !ok {
		return "", errDeviceAuth
	}
	pub, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return "", errDeviceAuth
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	ekm, err := export(deviceAuthLabel, nil, 32)
	if err != nil {
		return "", err
	}
	if len(ekm) != 32 {
		return "", errDeviceAuth
	}
	digest := DeviceAuthDigest(ekm, host, path)
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return "", err
	}
	return deviceAuthPrefix +
		base64.RawURLEncoding.EncodeToString(spki) + "." +
		base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyDeviceAuth validates an in-band Authorization proof against the
// server's TLS 1.3 exporter value and returns sha256(RawSubjectPublicKeyInfo).
func VerifyDeviceAuth(header string, state *tls.ConnectionState, host, path string) ([sha256.Size]byte, bool) {
	var zero [sha256.Size]byte
	if state == nil || state.Version != tls.VersionTLS13 || host == "" || path == "" ||
		!strings.HasPrefix(header, deviceAuthPrefix) {
		return zero, false
	}
	token := header[len(deviceAuthPrefix):]
	spkiB64, sigB64, ok := strings.Cut(token, ".")
	if !ok || spkiB64 == "" || sigB64 == "" || strings.Contains(sigB64, ".") {
		return zero, false
	}
	spki, err := base64.RawURLEncoding.Strict().DecodeString(spkiB64)
	if err != nil || len(spki) == 0 || len(spki) > 256 {
		return zero, false
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(sigB64)
	if err != nil || len(sig) == 0 || len(sig) > 128 {
		return zero, false
	}
	parsed, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return zero, false
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return zero, false
	}
	ekm, err := state.ExportKeyingMaterial(deviceAuthLabel, nil, 32)
	if err != nil || len(ekm) != 32 {
		return zero, false
	}
	digest := DeviceAuthDigest(ekm, host, path)
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		return zero, false
	}
	return sha256.Sum256(spki), true
}
