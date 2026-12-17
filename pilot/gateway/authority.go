package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"time"
)

const registryHost = "nova.gratis"
const registryURL = "https://" + registryHost + "/store/api/exit/edge"

var errUnavailable = errors.New("access registry unavailable")

// No account IDs, addresses, application names or destinations cross this
// interface. The signing key is specific to one node and has no billing rights.
func Authority(node string, seed []byte) (LeaseFunc, error) {
	return authority(node, seed, nil)
}

func authority(node string, seed []byte, dial func(context.Context, string, string) (net.Conn, error)) (LeaseFunc, error) {
	if len(seed) != ed25519.SeedSize || len(node) == 0 || len(node) > 24 {
		return nil, errUnavailable
	}
	private := ed25519.NewKeyFromSeed(seed)
	client := &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{
		DialTLSContext:      dial,
		MaxIdleConnsPerHost: 3, MaxConnsPerHost: 6, IdleConnTimeout: 75 * time.Second,
		TLSHandshakeTimeout: 3 * time.Second, ForceAttemptHTTP2: true, MaxResponseHeaderBytes: 8192,
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return issuer(node, private, client), nil
}

func issuer(node string, private ed25519.PrivateKey, client *http.Client) LeaseFunc {
	return func(ctx context.Context, key DeviceID, ticket, action string) (time.Duration, error) {
		b64 := base64.RawURLEncoding.EncodeToString
		var nonce [24]byte
		rand.Read(nonce[:])
		data, err := json.Marshal(struct {
			Device string `json:"device"`
			Ticket string `json:"ticket"`
			Action string `json:"action"`
			Ts     int64  `json:"ts"`
			Nonce  string `json:"nonce"`
		}{b64(key[:]), ticket, action, time.Now().Unix(), b64(nonce[:])})
		if err != nil {
			return 0, err
		}
		sig := ed25519.Sign(private, append([]byte("Exit.host gateway v1\n"), data...))
		envelope, err := json.Marshal(map[string]string{"node": node, "data": b64(data), "sig": b64(sig)})
		if err != nil {
			return 0, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, registryURL, bytes.NewReader(envelope))
		if err != nil {
			return 0, errUnavailable
		}
		req.Header.Set("Content-Type", "application/json")
		r, err := client.Do(req)
		if err != nil {
			return 0, errUnavailable
		}
		defer r.Body.Close()
		if action == "release" && r.StatusCode >= 400 && r.StatusCode < 500 && r.StatusCode != http.StatusRequestTimeout {
			// A refused or rate-limited release must not trigger another request.
			return 0, ErrDenied
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 257))
		if err != nil || len(raw) > 256 {
			return 0, errUnavailable
		}
		if r.StatusCode == http.StatusForbidden || r.StatusCode == http.StatusConflict {
			return 0, ErrDenied
		}
		var answer struct {
			TTL *int `json:"ttl"`
		}
		if r.StatusCode != http.StatusOK || json.Unmarshal(raw, &answer) != nil || answer.TTL == nil ||
			*answer.TTL < 0 || *answer.TTL > 300 {
			return 0, errUnavailable
		}
		return time.Duration(*answer.TTL) * time.Second, nil
	}
}
