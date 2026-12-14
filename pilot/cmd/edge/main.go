// Command edge runs one enrolled device's private, unprivileged gateway.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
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
	"exit.host/pilot/internal/catalogmesh"
	"exit.host/pilot/internal/pki"
)

func publisher(dir, region string) func() ([]byte, int64, error) {
	return func() ([]byte, int64, error) {
		key, err := os.ReadFile(filepath.Join(dir, "root.pub"))
		if err != nil {
			return nil, 0, err
		}
		f, err := os.Open(filepath.Join(dir, "directory.json"))
		if err != nil {
			return nil, 0, err
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, pilot.MaxProfile+1))
		if err != nil {
			return nil, 0, err
		}
		d, err := pilot.Verify(data, key, region, 0, time.Now())
		if err != nil {
			return nil, 0, err
		}
		return data, d.Revision, nil
	}
}

func run() error {
	initKey := flag.Bool("init", false, "create an exclusive server identity, then exit")
	name := flag.String("name", pilot.ServerName, "exact DNS identity for -init")
	check := flag.Bool("check-dns", false, "check both encrypted upstreams with a fixed synthetic name, then exit")
	checkDirectory := flag.Bool("check-directory", false, "verify the signed mirror under -state without opening listeners")
	meshCache := flag.String("mesh-cache", "", "optional read-only catalog replication directory")
	pair := flag.String("continuity-pair", "", "optional owner/entry IDs of two signed TLS paths")
	h3Entry := flag.String("continuity-h3", "", "optional signed HTTP/3 path on the same entry and port")
	target := flag.String("continuity-to", "", "entry only, one fixed address and port of the original exit")
	dir := flag.String("state", "", "private server state directory")
	listen := flag.String("listen", "127.0.0.1:18443", "comma-separated literal addresses for UDP and TCP")
	region := flag.String("region", "pilot", "signed directory region")
	flag.Parse()
	if (*target != "" || *h3Entry != "") && *pair == "" {
		return errors.New("continuity options require a signed pair")
	}
	resolve := gateway.NewResolver()
	if *check {
		success := false
		for i := range pilot.DNS {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			ans, err := resolve(ctx, i, pilot.DNSQuestion(71))
			cancel()
			ok := err == nil && pilot.ValidDNSAnswer(ans, 71)
			fmt.Printf("resolver %d verified=%t\n", i+1, ok)
			success = success || ok
		}
		if !success {
			return errors.New("no DNS upstream available")
		}
		return nil
	}
	if *dir == "" {
		return errors.New("provide a private state directory outside the repository")
	}
	directory := publisher(*dir, *region)
	if *meshCache != "" {
		var err error
		directory, err = catalogmesh.Publisher(*dir, *meshCache, *region, func(degraded bool) {
			fmt.Fprintf(os.Stderr, "catalog source degraded=%t\n", degraded)
		})
		if err != nil {
			return err
		}
	}
	var continuity *gateway.Continuity
	if *pair != "" {
		var destination netip.AddrPort
		var err error
		if *target != "" {
			destination, err = netip.ParseAddrPort(*target)
			if err != nil {
				return errors.New("invalid continuity target")
			}
		}
		root, err := os.ReadFile(filepath.Join(*dir, "root.pub"))
		if err != nil {
			return errors.New("missing continuity authority")
		}
		cert, err := os.ReadFile(filepath.Join(*dir, "server.crt"))
		if err != nil {
			return errors.New("missing local certificate")
		}
		block, rest := pem.Decode(cert)
		if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
			return errors.New("invalid local certificate")
		}
		continuity, err = gateway.NewContinuity(*pair, *h3Entry, destination, block.Bytes, func() (pilot.Directory, error) {
			data, rev, err := directory()
			if err != nil {
				return pilot.Directory{}, err
			}
			return pilot.Verify(data, root, *region, rev, time.Now())
		})
		if err != nil {
			return err
		}
	}
	if *checkDirectory {
		data, revision, err := directory()
		if err != nil {
			return err
		}
		fmt.Printf("verified revision=%d bytes=%d sha256=%x\n", revision, len(data), sha256.Sum256(data))
		return nil
	}
	if *initKey {
		return pki.InitServer(*dir, *name)
	}
	keyDir := *dir
	if credentials := os.Getenv("CREDENTIALS_DIRECTORY"); credentials != "" {
		keyDir = credentials
	}
	identity, err := tls.LoadX509KeyPair(filepath.Join(*dir, "server.crt"), filepath.Join(keyDir, "server.key"))
	if err != nil {
		return errors.New("invalid or missing server identity")
	}
	raw, err := os.ReadFile(filepath.Join(*dir, "device.der"))
	if err != nil {
		return errors.New("no enrolled device")
	}
	device, err := x509.ParseCertificate(raw)
	if err != nil {
		return errors.New("invalid device certificate")
	}
	conf := pilot.DeviceTLS(identity, sha256.Sum256(device.RawSubjectPublicKeyInfo))
	hub := gateway.NewHub(resolve)
	hub.Directory = directory
	hub.Continuity = continuity
	fwd, err := gateway.NewForwarder(hub)
	if err != nil {
		return err
	}
	defer fwd.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	stopped := make(chan struct{}, 1)
	for _, s := range strings.Split(*listen, ",") {
		ap, err := netip.ParseAddrPort(s)
		if err != nil || ap.Port() == 0 {
			return errors.New("invalid listen address")
		}
		l, err := gateway.Listen(ap.String(), conf, hub)
		if err != nil {
			return errors.New("cannot open both pilot listeners")
		}
		defer l.Close()
		go func() {
			select {
			case <-l.Errors:
				select {
				case stopped <- struct{}{}:
				case <-ctx.Done():
				}
			case <-ctx.Done():
			}
		}()
	}
	fmt.Println("FREE single-device pilot ready")
	select {
	case <-ctx.Done():
		return nil
	case <-stopped:
		return errors.New("transport listener stopped")
	}
}

func main() {
	// connect-ip-go's default drop logger includes packet addresses.
	log.SetOutput(io.Discard)
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
