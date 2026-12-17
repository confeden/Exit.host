package mobile

import (
	"bytes"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

type blockedRead struct {
	net.Conn
	once  sync.Once
	start chan struct{}
}

func (r *blockedRead) Read(b []byte) (int, error) {
	r.once.Do(func() { close(r.start) })
	return r.Conn.Read(b)
}

func TestFirstInterfaceWaitsForActivation(t *testing.T) {
	for _, action := range []string{"attach", "stop"} {
		t.Run(action, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := pendingInterface()
				defer p.Close()
				done := make(chan error, 1)
				var packet [1]byte
				go func() { _, err := p.Read(packet[:]); done <- err }()
				synctest.Wait()
				if len(done) != 0 {
					t.Fatal("read returned before attach or shutdown")
				}
				a, b := net.Pipe()
				defer b.Close()
				if action == "stop" {
					if p.Close() != nil || <-done != os.ErrClosed || p.finish(a) == nil {
						t.Fatal("revived cancelled startup")
					}
					if _, err := b.Read(packet[:]); err != io.EOF {
						t.Fatal("late descriptor still open", err)
					}
					return
				}
				if err := p.finish(a); err != nil {
					t.Fatal(err)
				}
				if _, err := b.Write([]byte{7}); err != nil {
					t.Fatal(err)
				}
				if err := <-done; err != nil || packet[0] != 7 {
					t.Fatal("first packet after attach", err)
				}
			})
		})
	}
}

func TestChangeInterfaceInFlight(t *testing.T) {
	for _, rollback := range []bool{false, true} {
		old, peer := net.Pipe()
		defer peer.Close()
		source := &blockedRead{Conn: old, start: make(chan struct{})}
		p := &packetInterface{current: source}
		defer p.Close()
		data := make([]byte, 32)
		result := make(chan error, 1)
		go func() { _, err := io.ReadFull(p, data); result <- err }()
		<-source.start
		if p.begin() != nil || p.begin() == nil {
			t.Fatal("overlapping transaction")
		}
		if rollback {
			if err := p.finish(nil); err != nil {
				t.Fatal(err)
			}
		} else {
			// The old Android descriptor can signal EOF during establish.
			peer.Close()
			var next net.Conn
			next, peer = net.Pipe()
			defer peer.Close()
			if err := p.finish(next); err != nil {
				t.Fatal(err)
			}
		}
		peer.SetDeadline(time.Now().Add(2 * time.Second))
		want := bytes.Repeat([]byte{77}, len(data))
		if _, err := peer.Write(want); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-result:
			if err != nil || !bytes.Equal(data, want) {
				t.Fatal("wrong interface", err)
			}
		case <-time.After(time.Second):
			t.Fatal("read stuck after handoff")
		}
		go func() { _, err := p.Write(want); result <- err }()
		if _, err := io.ReadFull(peer, data); err != nil || !bytes.Equal(data, want) {
			t.Fatal("reply", err)
		}
		if err := <-result; err != nil {
			t.Fatal(err)
		}
	}
}

func TestCloseReleasesPendingInterface(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	p := &packetInterface{current: a}
	if p.begin() != nil {
		t.Fatal("prepare")
	}
	result := make(chan error, 2)
	go func() { _, err := p.Read(make([]byte, 1)); result <- err }()
	go func() { _, err := p.Write([]byte{42}); result <- err }()
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		select {
		case err := <-result:
			if err != os.ErrClosed {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("missed shutdown")
		}
	}
	if p.begin() == nil || p.finish(nil) == nil {
		t.Fatal("revived closed interface")
	}
	late, peer := net.Pipe()
	defer peer.Close()
	if p.finish(late) == nil {
		t.Fatal("accepted unrequested replacement")
	}
	peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("descriptor leaked", err)
	}
}

func TestBlockedReadSwitchAndConcurrentWrite(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	source := &blockedRead{Conn: a, start: make(chan struct{})}
	p := &packetInterface{current: source}
	defer p.Close()
	result := make(chan error, 2)
	go func() {
		var v [1]byte
		_, err := p.Read(v[:])
		if err == nil && v[0] != 9 {
			t.Error("wrong byte")
		}
		result <- err
	}()
	<-source.start
	if err := p.begin(); err != nil {
		t.Fatal(err)
	}
	go func() { _, err := p.Write([]byte{5}); result <- err }()
	next, peer := net.Pipe()
	defer peer.Close()
	if err := p.finish(next); err != nil {
		t.Fatal(err)
	}
	peer.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := peer.Write([]byte{9}); err != nil {
		t.Fatal(err)
	}
	var v [1]byte
	if _, err := peer.Read(v[:]); err != nil || v[0] != 5 {
		t.Fatal(err)
	}
	for range 2 {
		if err := <-result; err != nil {
			t.Fatal(err)
		}
	}
}
