// Package catalogmesh replicates public, offline-signed FREE directories.
// The peer plane has no device credentials, signing authority or forwarding API.
package catalogmesh

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"exit.host/pilot"
)

const maxRecord = 1024

var errRecord = errors.New("untrusted or stale catalog")

// Anchor pins an exact administrative starting point, even when a new peer
// has no local copy yet. New revisions still require the same offline key.
type Anchor struct {
	Root     []byte
	Revision int64
	Digest   string
}

type record struct {
	raw     []byte
	tag     string
	expires time.Time
}

type catalog struct {
	mu       sync.RWMutex
	anchor   Anchor
	region   string
	id, file string
	current  record
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func readRecord(name string) ([]byte, error) {
	info, err := os.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxRecord {
		return nil, errRecord
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxRecord+1))
}

func openCatalog(dir, region string, a Anchor) (*catalog, error) {
	hash, err := hex.DecodeString(a.Digest)
	if err != nil || len(hash) != sha256.Size || hex.EncodeToString(hash) != a.Digest ||
		len(a.Root) != ed25519.PublicKeySize || a.Revision < 1 {
		return nil, errors.New("invalid trust anchor")
	}
	id := digest(a.Root)
	c := &catalog{anchor: a, region: region, id: id, file: filepath.Join(dir, id+".pool")}
	raw, err := readRecord(c.file)
	if os.IsNotExist(err) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	if _, err := c.accept(raw, storedTime(raw, time.Now()), false); err != nil {
		return nil, err
	}
	return c, nil
}

// A persisted snapshot can expire across a restart. Its authenticated
// revision still raises the floor. Never return this clock to a live reader.
func storedTime(raw []byte, now time.Time) time.Time {
	fields := bytes.SplitN(raw, []byte("|"), 6)
	if len(fields) == 6 {
		exp, err := strconv.ParseInt(string(fields[4]), 10, 64)
		if err == nil && exp > 0 && exp <= now.Unix() {
			return time.Unix(exp-1, 0)
		}
	}
	return now
}

func (c *catalog) get(now time.Time) record {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !now.Before(c.current.expires) {
		return record{}
	}
	return c.current
}

func (c *catalog) accept(raw []byte, now time.Time, persist bool) (bool, error) {
	if len(raw) > maxRecord || !bytes.HasPrefix(raw, []byte("exit1|")) {
		return false, errRecord
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	d, err := pilot.Verify(raw, c.anchor.Root, c.region, c.anchor.Revision, now)
	if err != nil {
		return false, errRecord
	}
	hash := digest(raw)
	if d.Revision == c.anchor.Revision {
		if hash != c.anchor.Digest {
			return false, errRecord
		}
		if c.current.raw != nil {
			return false, nil
		}
	}
	if persist {
		if err := publish(c.file, raw); err != nil {
			return false, err
		}
	}
	c.anchor.Revision, c.anchor.Digest = d.Revision, hash
	c.current = record{raw: bytes.Clone(raw), tag: `"` + hash + `"`, expires: d.Expires}
	return true, nil
}

// Atomic replacement lets a running gateway read the snapshot without
// sharing a lock with this unprivileged process. Only public records live here.
func publish(name string, raw []byte) error {
	f, err := os.CreateTemp(filepath.Dir(name), ".catalog-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(raw); err == nil {
		err = f.Chmod(0644)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), name)
}
