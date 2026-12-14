// Command directory signs public path metadata offline. The signing key
// remains separate from the gateway and from the Android installation.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"exit.host/pilot"
	"exit.host/pilot/internal/pki"
)

func run() error {
	dir := flag.String("state", "", "private offline signing directory")
	initKey := flag.Bool("init", false, "create a new signing key, then exit")
	region := flag.String("region", "pilot", "single pinned region")
	revision := flag.Int64("revision", 0, "monotonic revision")
	ttl := flag.Duration("ttl", 7*24*time.Hour, "manifest lifetime, at most 31 days")
	out := flag.String("out", "", "new signed public profile file")
	revoke := flag.Bool("revoke", false, "issue an empty directory")
	pool := flag.Bool("pool", false, "sign a compact DNS/mirror pool using id,port[+port],cert.pem entries")
	flag.Parse()
	if *dir == "" {
		return errors.New("provide a private signing directory outside the repository")
	}
	keyFile := filepath.Join(*dir, "directory.key")
	if *initKey {
		if err := os.MkdirAll(*dir, 0700); err != nil {
			return err
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		if err = pki.Create(keyFile, priv); err != nil {
			return err
		}
		return pki.Create(filepath.Join(*dir, "root.pub"), pub)
	}
	if *out == "" || *revoke != (flag.NArg() == 0) {
		return errors.New("specify -out and gateway entries or -revoke")
	}
	key, err := os.ReadFile(keyFile)
	if err != nil {
		return errors.New("missing signing key")
	}
	now := time.Now().UTC()
	d := pilot.Directory{Region: *region, Tier: "FREE", Revision: *revision, Expires: now.Add(*ttl)}
	var servers []pilot.PoolServer
	for _, entry := range flag.Args() {
		if *pool {
			fields := strings.SplitN(entry, ",", 3)
			if len(fields) != 3 {
				return errors.New("expected id,port[+port],cert.pem")
			}
			cert, err := readCertificate(fields[2])
			if err != nil {
				return err
			}
			server := pilot.PoolServer{ID: fields[0], Certificate: cert}
			for _, text := range strings.Split(fields[1], "+") {
				port, err := strconv.ParseUint(text, 10, 16)
				if err != nil || port == 0 {
					return errors.New("invalid pool port")
				}
				server.Ports = append(server.Ports, uint16(port))
			}
			servers = append(servers, server)
			continue
		}
		fields := strings.SplitN(entry, ",", 4)
		if len(fields) != 4 {
			return errors.New("expected id,protocol,ip:port,cert.pem")
		}
		addr, err := netip.ParseAddrPort(fields[2])
		if err != nil {
			return errors.New("literal address and port required")
		}
		cert, err := readCertificate(fields[3])
		if err != nil {
			return err
		}
		d.Paths = append(d.Paths, pilot.Path{ID: fields[0], Protocol: fields[1], Address: addr, Certificate: cert})
	}
	var data []byte
	if *pool {
		data, err = pilot.SignPool(d.Region, d.Revision, d.Expires, servers, key, now)
	} else {
		data, err = pilot.Sign(d, key, now)
	}
	if err != nil {
		return err
	}
	return pki.Create(*out, data)
}

func readCertificate(path string) ([]byte, error) {
	pub, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("missing gateway public certificate")
	}
	block, rest := pem.Decode(pub)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		return nil, errors.New("expected one PEM certificate")
	}
	return block.Bytes, nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
