package pilot

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// One TXT RR, possibly split into several DNS character-strings, is one
// independently verifiable snapshot. Never join separate RRs or trust their order.
const (
	PoolName                = "_exit-free.nova-vpn.fun"
	CommunityPoolName       = "_s.in322.bond"
	LegacyCommunityPoolName = "_exit-community.nova-vpn.fun"
	poolPrefix              = "exit1|"
	maxPool                 = 4096
	maxPaths                = 64
)

var errPool = errors.New("invalid signed FREE pool")

// PoolServer is offline input. Only the exact SAN and leaf digest are published.
// Each named port supports both HTTP/3 and TLS on the same gateway process.
type PoolServer struct {
	ID          string
	Certificate []byte
	Ports       []uint16
}

func validPoolName(name string) bool {
	return ValidName(name) && !strings.HasSuffix(name, ".invalid") &&
		!strings.HasSuffix(name, ".local") && !strings.HasSuffix(name, ".localhost") &&
		!strings.HasSuffix(name, ".test") && !strings.HasSuffix(name, ".onion")
}

func SignPool(region string, revision int64, expires time.Time, servers []PoolServer, key ed25519.PrivateKey, now time.Time) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize || !label.MatchString(region) {
		return nil, errPool
	}
	var body strings.Builder
	fmt.Fprintf(&body, "%sFREE|%s|%d|%d", poolPrefix, region, revision, expires.Unix())
	for _, server := range servers {
		cert, err := (Path{Certificate: server.Certificate}).leaf()
		if err != nil || now.Before(cert.NotBefore) || cert.NotAfter.Before(expires) ||
			!label.MatchString(server.ID) || !validPoolName(cert.DNSNames[0]) {
			return nil, errPool
		}
		pin := sha256.Sum256(cert.Raw)
		fmt.Fprintf(&body, "|%s,%s,%s", server.ID, cert.DNSNames[0], base64.RawURLEncoding.EncodeToString(pin[:]))
		for _, port := range server.Ports {
			fmt.Fprintf(&body, ",%d", port)
		}
	}
	sig := ed25519.Sign(key, []byte(body.String()))
	raw := []byte(body.String() + "|" + base64.RawURLEncoding.EncodeToString(sig))
	if _, err := verifyPool(raw, key.Public().(ed25519.PublicKey), region, revision, now); err != nil {
		return nil, err
	}
	return raw, nil
}

func verifyPool(raw []byte, root ed25519.PublicKey, region string, floor int64, now time.Time) (Directory, error) {
	var zero Directory
	if len(raw) > maxPool || len(root) != ed25519.PublicKeySize || !bytes.HasPrefix(raw, []byte(poolPrefix)) {
		return zero, errPool
	}
	i := bytes.LastIndexByte(raw, '|')
	if i < len(poolPrefix) || len(raw)-i-1 != base64.RawURLEncoding.EncodedLen(ed25519.SignatureSize) {
		return zero, errPool
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(string(raw[i+1:]))
	if err != nil || !ed25519.Verify(root, raw[:i], sig) {
		return zero, errPool
	}
	fields := strings.Split(string(raw[:i]), "|")
	if len(fields) < 5 || len(fields) > 5+maxPaths/2 || fields[1] != "FREE" || fields[2] != region {
		return zero, errPool
	}
	rev, err := strconv.ParseInt(fields[3], 10, 64)
	if err != nil || rev < floor || strconv.FormatInt(rev, 10) != fields[3] {
		return zero, errPool
	}
	expires, err := strconv.ParseInt(fields[4], 10, 64)
	if err != nil || strconv.FormatInt(expires, 10) != fields[4] {
		return zero, errPool
	}
	d := Directory{Region: region, Tier: "FREE", Revision: rev, Expires: time.Unix(expires, 0).UTC()}
	names := make(map[string]bool)
	for _, field := range fields[5:] {
		f := strings.Split(field, ",")
		if len(f) < 4 || len(f) > 5 || !label.MatchString(f[0]) || !validPoolName(f[1]) || names[f[1]] {
			return zero, errPool
		}
		names[f[1]] = true
		pin, err := base64.RawURLEncoding.Strict().DecodeString(f[2])
		if err != nil || len(pin) != sha256.Size || base64.RawURLEncoding.EncodeToString(pin) != f[2] {
			return zero, errPool
		}
		var ports []uint16
		for _, text := range f[3:] {
			port, err := strconv.ParseUint(text, 10, 16)
			if err != nil || port == 0 || strconv.FormatUint(port, 10) != text || (len(ports) > 0 && ports[0] == uint16(port)) {
				return zero, errPool
			}
			ports = append(ports, uint16(port))
		}
		add := func(proto string, port uint16) {
			id := f[0] + "-" + proto + "-" + strconv.Itoa(int(port))
			d.Paths = append(d.Paths, Path{ID: id, Host: f[1], Pin: pin, Port: port, Protocol: proto})
		}
		add(Masque, ports[0])
		// Prefer a different port as well as a different transport on loss.
		if len(ports) == 2 {
			add(WebSocket, ports[1])
		}
		add(WebSocket, ports[0])
		if len(ports) == 2 {
			add(Masque, ports[1])
		}
	}
	if err := d.validate(now); err != nil {
		return zero, err
	}
	return d, nil
}
