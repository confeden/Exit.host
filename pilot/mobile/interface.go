package mobile

import (
	"errors"
	"io"
	"os"
	"sync"
)

// Android applies per-app routing when Builder.establish creates a new
// interface. Keep one transport owner while swapping its local packet source.
// A blocked read must not hold the lock needed to wake it by closing the FD.
type packetInterface struct {
	mu        sync.Mutex
	current   io.ReadWriteCloser
	switching chan struct{}
}

// On a fresh manual connection there is no previous TUN. Sleep on the
// ordinary replacement barrier until Android installs one or cancels setup.
func pendingInterface() *packetInterface {
	return &packetInterface{switching: make(chan struct{})}
}

func (p *packetInterface) begin() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.current == nil {
		return os.ErrClosed
	}
	if p.switching != nil {
		return errors.New("interface change already pending")
	}
	p.switching = make(chan struct{})
	return nil
}

// Passing nil cancels a change before Android has replaced the interface.
// Once supplied, the new descriptor belongs to this function even on error.
func (p *packetInterface) finish(next io.ReadWriteCloser) error {
	p.mu.Lock()
	if p.switching == nil {
		p.mu.Unlock()
		if next != nil {
			_ = next.Close()
		}
		return errors.New("no interface change pending")
	}
	old := p.current
	if next != nil {
		p.current = next
	}
	close(p.switching)
	p.switching = nil
	p.mu.Unlock()
	if next != nil && old != nil {
		// Closing the old descriptor only releases our duplicate. The
		// replacement is already live and must never be rolled back here.
		_ = old.Close()
	}
	return nil
}

func (p *packetInterface) acquire() io.ReadWriteCloser {
	for {
		p.mu.Lock()
		current, wait := p.current, p.switching
		p.mu.Unlock()
		if wait == nil {
			return current
		}
		<-wait
	}
}

func (p *packetInterface) Read(b []byte) (int, error) {
	for {
		current := p.acquire()
		if current == nil {
			return 0, os.ErrClosed
		}
		n, err := current.Read(b)
		if p.acquire() == current {
			return n, err
		}
		// Ignore old-interface packets and EOF delivered during establish.
	}
}

func (p *packetInterface) Write(b []byte) (int, error) {
	for {
		current := p.acquire()
		if current == nil {
			return 0, os.ErrClosed
		}
		n, err := current.Write(b)
		if n != 0 || err == nil || p.acquire() == current {
			return n, err
		}
		// A failed zero-byte write may be retried on the replacement only.
	}
}

func (p *packetInterface) Close() error {
	p.mu.Lock()
	old := p.current
	p.current = nil
	if p.switching != nil {
		close(p.switching)
		p.switching = nil
	}
	p.mu.Unlock()
	if old != nil {
		return old.Close()
	}
	return nil
}

func (e *Engine) PrepareInterface() error { return e.tun.begin() }
func (e *Engine) CancelInterface() error  { return e.tun.finish(nil) }
func (e *Engine) ReplaceInterface(fd int32) error {
	if fd < 0 {
		return errors.New("invalid interface")
	}
	return e.tun.finish(os.NewFile(uintptr(fd), "vpn"))
}
