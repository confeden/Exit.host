// Package pki creates a single-purpose pilot identity. It never writes a
// private key to stdout. Android creates its device key in AndroidKeyStore.
package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"exit.host/pilot"
)

func New(server bool) (tls.Certificate, error) {
	if server {
		return NewIdentity(pilot.ServerName)
	}
	return NewIdentity("")
}

func NewIdentity(name string) (tls.Certificate, error) {
	return newIdentity(name, false)
}

// A mesh identity never doubles as an enrolled device or an exit key.
func NewPeer(name string) (tls.Certificate, error) {
	if name == "" {
		return tls.Certificate{}, errors.New("empty peer name")
	}
	return newIdentity(name, true)
}

func newIdentity(name string, peer bool) (tls.Certificate, error) {
	if name != "" && !pilot.ValidName(name) {
		return tls.Certificate{}, errors.New("invalid gateway name")
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	t := &x509.Certificate{SerialNumber: serial, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(180 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if name != "" {
		t.DNSNames = []string{name}
		t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		if peer {
			t.ExtKeyUsage = append(t.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, nil
}

func Create(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func InitServer(dir, name string) error {
	if name == "" {
		return errors.New("empty gateway name")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	id, err := NewIdentity(name)
	if err != nil {
		return err
	}
	return Save(dir, "server", id)
}

func Save(dir, stem string, id tls.Certificate) error {
	if stem != "server" && stem != "peer" {
		return errors.New("unexpected identity type")
	}
	raw, err := x509.MarshalPKCS8PrivateKey(id.PrivateKey)
	if err != nil {
		return err
	}
	if err = Create(filepath.Join(dir, stem+".key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})); err != nil {
		return err
	}
	return Create(filepath.Join(dir, stem+".crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: id.Certificate[0]}))
}
