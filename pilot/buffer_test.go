package pilot

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coder/websocket"
)

type observedTun struct {
	quietTun
	seen  map[*byte]bool
	dirty bool
}

func (t *observedTun) Read(b []byte) (int, error) {
	t.seen[&b[0]] = true
	for _, v := range b {
		if v != 0 {
			t.dirty = true
		}
	}
	return t.quietTun.Read(b)
}

func TestClientReadBufferLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tun := &observedTun{quietTun: quietTun{in: make(chan []byte), closed: make(chan struct{})}, seen: make(map[*byte]bool)}
		c, err := start(tun, func(context.Context, Path, int64) (Link, error) {
			return nil, context.Canceled
		}, testDirectory(t), func(Status) {}, defaults)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		// With no network, all frames are consumed but none are queued.
		// The reader can have one other buffer waiting for the next read.
		for i := range 128 {
			tun.in <- bytes.Repeat([]byte{0x71}, 1+i*10)
			synctest.Wait()
		}
		if len(tun.seen) > 2 || tun.dirty {
			t.Fatalf("sequential reads used %d buffers, stale bytes=%v", len(tun.seen), tun.dirty)
		}
	})
}

func TestStreamIPFrameBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name       string
		size, room int
		valid      bool
	}{
		{"small", 29, MTU + 1, true},
		{"exact", MTU, MTU, true},
		{"full", MTU, MTU + 1, true},
		{"empty", 0, MTU + 1, false},
		{"oversize", MTU + 1, MTU + 1, false},
		{"short buffer", 61, 60, false},
		{"text", 20, MTU + 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			payload := bytes.Repeat([]byte{0x61}, tc.size)
			kind := websocket.MessageBinary
			if tc.name == "text" {
				kind = websocket.MessageText
			}
			sent := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(sent)
				conn, err := websocket.Accept(w, r, nil)
				if err != nil {
					t.Error(err)
					return
				}
				defer conn.CloseNow()
				writer, err := conn.Writer(ctx, kind)
				if err != nil {
					t.Error(err)
					return
				}
				for _, part := range [][]byte{payload[:tc.size/2], payload[tc.size/2:]} {
					if _, err := writer.Write(part); err != nil {
						t.Error(err)
						return
					}
				}
				if err := writer.Close(); err != nil {
					t.Error(err)
					return
				}
				if tc.valid {
					if err := conn.Write(ctx, websocket.MessageBinary, []byte{7}); err != nil {
						t.Error(err)
					}
				}
			}))
			defer server.Close()
			conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http"), nil)
			if err != nil {
				t.Fatal(err)
			}
			link := WebSocketLink(conn)
			defer link.Close()
			// Finish the small writes before a malformed message can cause
			// early rejection and a concurrent close on the client.
			select {
			case <-sent:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			buf := make([]byte, tc.room)
			n, err := link.Read(buf)
			if !tc.valid {
				if err == nil || n != 0 {
					t.Fatalf("invalid message yielded %d bytes, err=%v", n, err)
				}
				return
			}
			if err != nil || n != len(payload) || !bytes.Equal(buf[:n], payload) {
				t.Fatalf("incorrect message length %d, err=%v", n, err)
			}
			if n, err := link.Read(buf); err != nil || n != 1 || buf[0] != 7 {
				t.Fatalf("next message length %d, err=%v", n, err)
			}
		})
	}
}
