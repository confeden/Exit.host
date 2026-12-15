package gateway

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"exit.host/pilot"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

func TestSendActivitySkipsSmallRepliesAndCoalescesWrites(t *testing.T) {
	now := time.Unix(100, 0)
	var a sendActivity
	if a.due(now, sendWarmup-1) || !a.due(now, 1) {
		t.Fatal("wrong activation boundary")
	}
	for range 1000 {
		if a.due(now.Add(sendSample-time.Nanosecond), freeTCPChunk) {
			t.Fatal("sampled again within the same interval")
		}
	}
	if !a.due(now.Add(sendSample), 1) {
		t.Fatal("missed the next active interval")
	}
	if a.due(now.Add(sendSample+sendQuiet), 1) {
		t.Fatal("a small keepalive reactivated an idle transfer")
	}
}

func windowSockets(t *testing.T, n int) []*tcpip.SocketOptions {
	t.Helper()
	h := newHost(t)
	out := make([]*tcpip.SocketOptions, n)
	for i := range out {
		ep, err := h.s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &waiter.Queue{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(ep.Close)
		out[i] = ep.SocketOptions()
	}
	return out
}

func TestSendWindowsExpireAndRejoin(t *testing.T) {
	now := time.Unix(100, 0)
	s := windowSockets(t, 4)
	var group, other sendWindows
	group.observe(s[0], now)
	group.observe(s[1], now)
	other.observe(s[3], now)
	if s[0].GetSendBufferSize() != sendWindowBytes/2 || s[1].GetSendBufferSize() != sendWindowBytes/2 ||
		s[3].GetSendBufferSize() != sendWindowBytes {
		t.Fatal("wrong split or cross-device budget")
	}
	group.forget(s[0])
	group.observe(s[2], now)
	if s[2].GetSendBufferSize() != sendWindowBytes/2 {
		t.Fatal("replacement inherited the default window")
	}
	group.observe(s[2], now.Add(sendQuiet))
	if len(group.active) != 1 || s[2].GetSendBufferSize() != sendWindowBytes {
		t.Fatal("a quiet open socket retained capacity")
	}
	group.observe(s[1], now.Add(sendQuiet+sendSample))
	if s[1].GetSendBufferSize() != sendWindowBytes/2 || s[2].GetSendBufferSize() != sendWindowBytes/2 {
		t.Fatal("resumed transfer did not rejoin")
	}
	group.forget(s[1])
	group.forget(s[2])
	if len(group.active) != 0 {
		t.Fatal("retained a closed socket")
	}
}

func TestConcurrentSendWindowsLeavePacketHeadroom(t *testing.T) {
	now := time.Unix(100, 0)
	sockets := windowSockets(t, 16)
	var group sendWindows
	var workers sync.WaitGroup
	for _, s := range sockets {
		workers.Go(func() { group.observe(s, now) })
	}
	workers.Wait()
	var total int64
	for _, s := range sockets {
		total += s.GetSendBufferSize()
	}
	if total != sendWindowBytes || total >= int64(sendQueuePackets*(pilot.MTU-60)) {
		t.Fatal("concurrent downloads can fill the queue with a single flight")
	}
	for _, s := range sockets[1:] {
		workers.Go(func() { group.forget(s) })
	}
	workers.Wait()
	group.observe(sockets[0], now.Add(sendSample))
	if sockets[0].GetSendBufferSize() != sendWindowBytes {
		t.Fatal("remaining transfer did not regain the window")
	}
}

func TestForwarderSharesOnlyActiveDownstreamSockets(t *testing.T) {
	sockets := windowSockets(t, 2)
	origins := make(chan net.Conn, 2)
	f := &Forwarder{ctx: t.Context(), free: newFreePolicy(), slots: make(chan struct{}, 2)}
	f.dial = func(context.Context, string, string) (net.Conn, error) {
		local, origin := net.Pipe()
		origins <- origin
		return local, nil
	}
	deadline := time.Now().Add(5 * time.Second)
	type stream struct {
		app, origin net.Conn
		done        chan struct{}
	}
	open := func(socket *tcpip.SocketOptions) stream {
		app, local := net.Pipe()
		f.slots <- struct{}{}
		done := make(chan struct{})
		go func() {
			defer close(done)
			f.forward(local, netip.MustParseAddrPort("93.184.216.34:443"), "tcp", socket)
		}()
		var origin net.Conn
		select {
		case origin = <-origins:
		case <-time.After(time.Second):
			t.Fatal("fixture origin did not open")
		}
		t.Cleanup(func() { _ = app.Close(); _ = origin.Close() })
		if app.SetDeadline(deadline) != nil || origin.SetDeadline(deadline) != nil {
			t.Fatal("could not bound the fixture")
		}
		return stream{app, origin, done}
	}
	copyBytes := func(to, from net.Conn, n int) {
		t.Helper()
		data := bytes.Repeat([]byte{0x61}, n)
		wrote := make(chan error, 1)
		go func() { _, err := from.Write(data); wrote <- err }()
		got := make([]byte, n)
		if _, err := io.ReadFull(to, got); err != nil || !bytes.Equal(data, got) {
			t.Fatalf("incorrect forwarded data: %v", err)
		}
		if err := <-wrote; err != nil {
			t.Fatal(err)
		}
	}
	active := func() int {
		f.windows.mu.Lock()
		defer f.windows.mu.Unlock()
		return len(f.windows.active)
	}
	x, y := open(sockets[0]), open(sockets[1])
	copyBytes(x.app, x.origin, sendWarmup)
	copyBytes(y.origin, y.app, sendWarmup)
	copyBytes(y.app, y.origin, 128)
	if active() != 1 {
		t.Fatal("upload or small reply joined the download budget")
	}
	copyBytes(y.app, y.origin, sendWarmup)
	if active() != 2 || sockets[0].GetSendBufferSize() != sendWindowBytes/2 {
		t.Fatal("parallel downloads did not share the budget")
	}
	for _, s := range []stream{x, y} {
		_ = s.origin.Close()
		select {
		case <-s.done:
		case <-time.After(time.Second):
			t.Fatal("forwarder retained a closed stream")
		}
	}
	if active() != 0 || len(f.slots) != 0 {
		t.Fatal("closed streams retained forwarding resources")
	}
}
