// Command community hosts isolated, account-authorized Exit.host connections.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"exit.host/pilot"
	"exit.host/pilot/gateway"
	"exit.host/pilot/internal/pki"
)

func run() error {
	init := flag.Bool("init", false, "create an independent server identity and registry signing key")
	dir := flag.String("state", "", "private server state directory")
	name := flag.String("host", "", "expected DNS identity")
	node := flag.String("node", "", "registry key ID")
	listen := flag.String("listen", "", "comma-separated numeric TCP/UDP endpoints")
	check := flag.Bool("check", false, "verify the local identity and signed directory, then exit")
	flag.Parse()
	if *dir == "" || !pilot.ValidName(*name) || *node == "" {
		return errors.New("missing server configuration")
	}
	path := func(s string) string { return filepath.Join(*dir, s) }
	if *init {
		if err := pki.InitServer(*dir, *name); err != nil {
			return err
		}
		pub, secret, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		if err = pki.Create(path("registry.key"), secret.Seed()); err != nil {
			return err
		}
		return pki.Create(path("registry.pub"), pub)
	}
	creds := os.Getenv("CREDENTIALS_DIRECTORY")
	if creds == "" {
		creds = *dir
	}
	cert, err := tls.LoadX509KeyPair(path("server.crt"), filepath.Join(creds, "server.key"))
	if err != nil {
		return errors.New("missing identity")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil || len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != *name {
		return errors.New("wrong local identity")
	}
	key, err := os.ReadFile(filepath.Join(creds, "registry.key"))
	if err != nil {
		return errors.New("missing registry key")
	}
	lease, err := gateway.Authority(*node, key)
	if err != nil {
		return err
	}
	root, err := os.ReadFile(path("root.pub"))
	if err != nil || len(root) != ed25519.PublicKeySize {
		return errors.New("missing directory root")
	}
	var endpoints []netip.AddrPort
	for _, s := range strings.Split(*listen, ",") {
		ap, err := netip.ParseAddrPort(s)
		if err != nil || ap.Port() == 0 {
			return errors.New("invalid listener")
		}
		endpoints = append(endpoints, ap)
	}
	pin := sha256.Sum256(cert.Certificate[0])
	directory := func() ([]byte, int64, error) {
		data, err := os.ReadFile(path("directory.txt"))
		if err != nil {
			return nil, 0, err
		}
		d, err := pilot.Verify(data, root, "community", 1, time.Now())
		if err != nil {
			return nil, 0, err
		}
		for _, ep := range endpoints {
			found := false
			for _, p := range d.Paths {
				if p.Host == *name && p.Port == ep.Port() && len(p.Pin) == len(pin) && [32]byte(p.Pin) == pin {
					found = true
					break
				}
			}
			if !found {
				return nil, 0, errors.New("unsigned local listener")
			}
		}
		return data, d.Revision, nil
	}
	_, rev, err := directory()
	if err != nil {
		return err
	}
	if *check {
		fmt.Println("verified directory revision", rev)
		return nil
	}
	c := gateway.NewCommunity(lease, gateway.NewResolver(), directory)
	defer c.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	stopped := make(chan error, len(endpoints))
	for _, ep := range endpoints {
		listener, err := c.Listen(ep.String(), cert)
		if err != nil {
			return err
		}
		defer listener.Close()
		go func() {
			select {
			case <-listener.Errors:
				stopped <- errors.New("listener stopped")
			case <-ctx.Done():
			}
		}()
	}
	log.Println("Community listeners ready")
	select {
	case <-ctx.Done():
		return nil
	case err := <-stopped:
		return err
	}
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
