// Command community hosts isolated, account-authorized Exit.host connections.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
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
	mesh := flag.String("mesh", "", "fixed peer configuration and separate peer identity")
	backups := flag.Bool("check-registry-backups", false, "verify each fixed backup TLS path without sending a registry request")
	check := flag.Bool("check", false, "verify the local identity and signed directory, then exit")
	flag.Parse()
	if *dir == "" || !pilot.ValidName(*name) || *node == "" || (*backups && (!*check || *mesh == "" || *init)) {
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
	c := gateway.NewCommunity(lease, gateway.NewResolver(), directory)
	defer c.Close()
	if *mesh != "" {
		peer, err := tls.LoadX509KeyPair(filepath.Join(*mesh, "peer.crt"), filepath.Join(creds, "peer.key"))
		if err != nil || peer.Leaf == nil || len(peer.Leaf.DNSNames) != 1 ||
			peer.Leaf.DNSNames[0] != *node+".mesh.invalid" || time.Now().Before(peer.Leaf.NotBefore) ||
			!time.Now().Before(peer.Leaf.NotAfter) {
			return errors.New("invalid peer identity")
		}
		data, err := os.ReadFile(filepath.Join(*mesh, "neighbors.json"))
		if err != nil || len(data) > 16384 {
			return errors.New("missing peer configuration")
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		var config gateway.MeshConfig
		if dec.Decode(&config) != nil || dec.Decode(new(any)) != io.EOF {
			return errors.New("invalid peer configuration")
		}
		read := func() (pilot.Directory, error) {
			raw, err := os.ReadFile(path("directory.txt"))
			if err != nil {
				return pilot.Directory{}, err
			}
			return pilot.Verify(raw, root, "community", rev, time.Now())
		}
		current, err := read()
		if err != nil {
			return err
		}
		listed := false
		for _, path := range current.Paths {
			for _, ep := range endpoints {
				if path.ID == config.Local && path.Host == *name && path.Port == ep.Port() && path.Protocol == pilot.WebSocket {
					listed = true
				}
			}
		}
		if !listed {
			return errors.New("peer port not served here")
		}
		if err := c.ConfigureMesh(config, peer, cert.Certificate[0], read); err != nil {
			return err
		}
		if err := c.ConfigureRegistryBackups(*node, key, *backups); err != nil {
			return err
		}
	}
	if *check {
		fmt.Println("verified directory revision", rev)
		return nil
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	monitorResources(ctx, c)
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
	go c.RunMesh(ctx)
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
