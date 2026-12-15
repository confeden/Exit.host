package gateway

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"exit.host/pilot"
	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// Forwarder terminates the inner TCP and UDP flows in userspace. There is no
// host TUN, kernel forwarding, NAT rule or privileged port requirement.
type Forwarder struct {
	stack   *stack.Stack
	nic     *channel.Endpoint
	ctx     context.Context
	cancel  context.CancelFunc
	slots   chan struct{}
	dial    func(context.Context, string, string) (net.Conn, error)
	resolve Resolve
	done    chan struct{}
	once    sync.Once
	local   map[netip.Addr]bool
	free    *freePolicy
	windows sendWindows
}

func NewForwarder(h *Hub) (*Forwarder, error) {
	return newForwarder(h, newFreePolicy())
}

// Only the local transport benchmark omits the public payload policy.
func newForwarder(h *Hub, policy *freePolicy) (*Forwarder, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	local := map[netip.Addr]bool{}
	for _, addr := range addrs {
		if prefix, e := netip.ParsePrefix(addr.String()); e == nil {
			local[prefix.Addr().Unmap()] = true
		}
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	nic := channel.New(sendQueuePackets, pilot.MTU, "")
	if s.CreateNIC(1, nic) != nil || s.SetPromiscuousMode(1, true) != nil || s.SetSpoofing(1, true) != nil {
		s.Destroy()
		return nil, errors.New("cannot configure userspace interface")
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	ctx, cancel := context.WithCancel(context.Background())
	d := &net.Dialer{Timeout: 6 * time.Second, KeepAlive: -1}
	f := &Forwarder{stack: s, nic: nic, ctx: ctx, cancel: cancel, done: make(chan struct{}),
		slots: make(chan struct{}, 256), dial: d.DialContext, resolve: h.Resolve, local: local, free: policy}
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(s, 0, 128, f.tcp).HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(s, f.udp).HandlePacket)
	h.Input = f.input
	go func() {
		defer close(f.done)
		for {
			pkt := nic.ReadContext(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			pkt.DecRef()
			h.Output(v.AsSlice())
			v.Release()
		}
	}()
	return f, nil
}

func (f *Forwarder) Close() {
	f.once.Do(func() { f.cancel(); f.stack.Destroy(); f.nic.Close(); <-f.done })
}

func (f *Forwarder) input(b []byte) {
	if f.ctx.Err() != nil {
		return
	}
	// Copy before returning the transport's reusable read buffer.
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), b...))})
	f.nic.InjectInbound(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()
}

// This address exists only inside the authenticated tunnel. A single
// connected socket proves continuity without contacting an external site.
var diagnostic = netip.MustParseAddrPort("10.76.0.7:50443")

func (f *Forwarder) allowed(dst netip.AddrPort) bool {
	if dst == diagnostic {
		return true
	}
	ip, port := dst.Addr(), dst.Port()
	if ip == pilot.DNS[0] || ip == pilot.DNS[1] {
		return port == 53
	}
	if !ip.Is4() || !pilot.PublicIP(ip) || f.local[ip] || (f.free != nil && torrentPort(port)) {
		return false
	}
	switch port {
	case 0, 25, 53, 137, 138, 139, 445, 465, 587:
		return false
	}
	return true
}

func (f *Forwarder) admit(id stack.TransportEndpointID) (netip.AddrPort, bool) {
	dst := netip.AddrPortFrom(netip.AddrFrom4(id.LocalAddress.As4()), id.LocalPort)
	if !f.allowed(dst) || f.ctx.Err() != nil {
		return dst, false
	}
	select {
	case f.slots <- struct{}{}:
		return dst, true
	default:
		return dst, false
	}
}

func (f *Forwarder) tcp(r *tcp.ForwarderRequest) {
	dst, ok := f.admit(r.ID())
	if !ok {
		r.Complete(true)
		return
	}
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	r.Complete(err != nil)
	if err != nil {
		<-f.slots
		return
	}
	f.forward(gonet.NewTCPConn(&wq, ep), dst, "tcp", ep.SocketOptions())
}

func (f *Forwarder) udp(r *udp.ForwarderRequest) bool {
	dst, ok := f.admit(r.ID())
	if !ok {
		return true
	}
	if dst == diagnostic {
		<-f.slots
		return true
	}
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		<-f.slots
		return true
	}
	go f.forward(gonet.NewUDPConn(&wq, ep), dst, "udp", nil)
	return true
}

func (f *Forwarder) forward(in net.Conn, dst netip.AddrPort, network string, socket *tcpip.SocketOptions) {
	defer func() { <-f.slots }()
	defer in.Close()
	if dst == diagnostic {
		if network != "tcp" || in.SetDeadline(time.Now().Add(60*time.Second)) != nil {
			return
		}
		_, _ = io.CopyBuffer(in, io.LimitReader(in, 64<<10), make([]byte, 2048))
		return
	}
	if dst.Port() == 53 {
		f.dns(in, dst.Addr(), network == "tcp")
		return
	}
	out, err := f.dial(f.ctx, network, dst.String())
	if err != nil {
		return
	}
	defer out.Close()
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	closeBoth := func() { cancel(); _ = in.Close(); _ = out.Close() }
	stop := context.AfterFunc(f.ctx, closeBoth)
	defer stop()
	ttl := 60 * time.Second
	size := 65535
	if network == "tcp" {
		ttl = 10 * time.Minute
		size = 32 << 10
		if f.free != nil {
			size = freeTCPChunk
		}
	}
	extend := func() time.Time {
		now := time.Now()
		until := now.Add(ttl)
		_ = in.SetDeadline(until)
		_ = out.SetDeadline(until)
		return now
	}
	extend()
	pipe := func(to, from net.Conn, down bool) {
		buf := make([]byte, size)
		var screen tcpScreen
		var traffic transfer
		var activity sendActivity
		if down && socket != nil {
			defer func() {
				if !activity.next.IsZero() {
					f.windows.forget(socket)
				}
			}()
		}
		if f.free != nil {
			traffic = f.free.transfer(dst.Addr(), down)
		}
		for {
			n, err := from.Read(buf)
			if n > 0 {
				if f.free != nil {
					if (network == "tcp" && screen.blocked(buf[:n])) ||
						(network == "udp" && torrentDatagram(buf[:n])) {
						closeBoth()
						return
					}
					if heavy := traffic.charge(time.Now(), n); heavy > 0 && f.free.wait(ctx, heavy) != nil {
						closeBoth()
						return
					}
				}
				now := extend()
				if down && socket != nil && activity.due(now, n) {
					f.windows.observe(socket, now)
				}
				if wrote, e := to.Write(buf[:n]); e != nil || wrote != n {
					closeBoth()
					return
				}
			}
			if err != nil {
				if half, ok := to.(interface{ CloseWrite() error }); ok && errors.Is(err, io.EOF) {
					_ = half.CloseWrite()
				} else {
					closeBoth()
				}
				return
			}
		}
	}
	done := make(chan struct{})
	go func() { defer close(done); pipe(out, in, false) }()
	pipe(in, out, true)
	<-done
}

func (f *Forwarder) dns(c net.Conn, addr netip.Addr, tcpMode bool) {
	first := 0
	if addr == pilot.DNS[1] {
		first = 1
	}
	buf := make([]byte, 4097)
	for {
		_ = c.SetDeadline(time.Now().Add(15 * time.Second))
		var n int
		var err error
		if tcpMode {
			if _, err = io.ReadFull(c, buf[:2]); err != nil {
				return
			}
			n = int(binary.BigEndian.Uint16(buf))
			if n > 4096 {
				return
			}
			_, err = io.ReadFull(c, buf[:n])
		} else {
			n, err = c.Read(buf)
		}
		if err != nil || n < 12 || n > 4096 {
			return
		}
		answer, err := resolvePair(f.ctx, f.resolve, first, append([]byte(nil), buf[:n]...))
		if err != nil {
			return
		}
		if tcpMode {
			answer = append(binary.BigEndian.AppendUint16(nil, uint16(len(answer))), answer...)
		} else if len(answer) > pilot.MTU-28 {
			var m dnsmessage.Message
			if m.Unpack(answer) != nil {
				return
			}
			m.Truncated = true
			m.Answers, m.Authorities, m.Additionals = nil, nil, nil
			answer, err = m.Pack()
			if err != nil {
				return
			}
		}
		if written, err := c.Write(answer); err != nil || written != len(answer) {
			return
		}
	}
}
