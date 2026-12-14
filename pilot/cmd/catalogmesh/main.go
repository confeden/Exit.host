// Command catalogmesh exchanges signed FREE records with fixed peers.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"exit.host/pilot/internal/catalogmesh"
	"exit.host/pilot/internal/pki"
)

func run() error {
	state := flag.String("state", "", "operator-owned mesh configuration directory")
	cache := flag.String("cache", "", "dedicated writable public catalog directory")
	name := flag.String("init", "", "create a new peer identity with this exact .mesh.invalid name")
	check := flag.Bool("check", false, "validate configuration and local state without opening sockets")
	flag.Parse()
	if *state == "" || flag.NArg() != 0 {
		return errors.New("expected a private -state directory")
	}
	if *name != "" {
		if !strings.HasSuffix(*name, ".mesh.invalid") || *check || *cache != "" {
			return errors.New("invalid peer initialization")
		}
		id, err := pki.NewPeer(*name)
		if err != nil {
			return err
		}
		return pki.Save(*state, "peer", id)
	}
	if info, err := os.Lstat(*cache); err != nil || !info.IsDir() {
		return errors.New("expected a dedicated cache directory")
	}
	keyDir := os.Getenv("CREDENTIALS_DIRECTORY")
	if keyDir == "" {
		keyDir = *state
	}
	identity, err := tls.LoadX509KeyPair(filepath.Join(*state, "peer.crt"), filepath.Join(keyDir, "peer.key"))
	if err != nil {
		return errors.New("cannot load peer identity")
	}
	file, err := os.Open(filepath.Join(*state, "mesh.json"))
	if err != nil {
		return errors.New("missing mesh configuration")
	}
	defer file.Close()
	const limit = 32 * 1024
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	var config catalogmesh.Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err != nil || len(data) > limit || dec.Decode(&config) != nil || dec.Decode(new(any)) != io.EOF {
		return errors.New("invalid mesh configuration")
	}
	node, err := catalogmesh.New(config, identity, *cache)
	if err != nil {
		return err
	}
	if *check {
		fmt.Printf("verified peers=%d catalogs=%d\n", len(config.Peers), len(config.Anchors))
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	wake := make(chan os.Signal, 1)
	signal.Notify(wake, syscall.SIGHUP)
	defer signal.Stop(wake)
	return node.Run(ctx, filepath.Join(*state, "seeds"), wake)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
