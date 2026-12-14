package catalogmesh

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"path/filepath"
	"sync"
	"time"

	"exit.host/pilot"
)

// Publisher gives the gateway read-only access to one catalog. It does not
// trust the replication process to select a key, a revision or a hostname.
// The original local directory remains available if replication stops.
func Publisher(state, cache, region string, warn func(bool)) (func() ([]byte, int64, error), error) {
	root, err := readRecord(filepath.Join(state, "root.pub"))
	if err != nil || len(root) != ed25519.PublicKeySize || cache == "" {
		return nil, errors.New("invalid gateway catalog source")
	}
	files := []string{filepath.Join(state, "directory.json"), filepath.Join(cache, digest(root)+".pool")}
	var mu sync.Mutex
	var latest []byte
	var floor int64
	var expiry time.Time
	var degraded bool
	return func() ([]byte, int64, error) {
		mu.Lock()
		defer mu.Unlock()
		now := time.Now()
		unavailable := false
		for _, name := range files {
			raw, err := readRecord(name)
			if err != nil || len(raw) > maxRecord || !bytes.HasPrefix(raw, []byte("exit1|")) {
				unavailable = true
				continue
			}
			if bytes.Equal(raw, latest) {
				continue
			}
			d, err := pilot.Verify(raw, root, region, 0, storedTime(raw, now))
			if err != nil || d.Revision == floor {
				// Equal bytes were handled above. A fork never replaces
				// an already accepted record at the same revision.
				unavailable = true
				continue
			}
			if d.Revision > floor {
				latest, floor, expiry = raw, d.Revision, d.Expires
			}
		}
		if unavailable != degraded {
			degraded = unavailable
			if warn != nil {
				warn(degraded)
			}
		}
		if latest == nil || !time.Now().Before(expiry) {
			return nil, 0, errRecord
		}
		return bytes.Clone(latest), floor, nil
	}, nil
}
