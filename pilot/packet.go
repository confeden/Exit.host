package pilot

import (
	"crypto/rand"
	"encoding/binary"
	"net/netip"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	Check       byte = 1
	Activate    byte = 2
	Pulse       byte = 3
	controlPort      = 49711
	probePort        = 49712
	TokenLength      = 16
)

func checksum(b []byte) uint16 {
	var sum uint32
	for len(b) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	for sum>>16 != 0 {
		sum = (sum & 65535) + (sum >> 16)
	}
	return ^uint16(sum)
}

// IPv4 only. Android leaves the unconfigured IPv6 family blocked. No
// forwarding or parsing of IP options, fragments or oversized datagrams.
func IPv4(b []byte) (src, dst netip.Addr, ok bool) {
	if len(b) < 20 || len(b) > MTU || b[0] != 0x45 || int(binary.BigEndian.Uint16(b[2:])) != len(b) ||
		binary.BigEndian.Uint16(b[6:])&0xbfff != 0 || b[8] == 0 || checksum(b[:20]) != 0 {
		return
	}
	return netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20])), true
}

// UDP constructs an IPv4 datagram. An omitted UDP checksum is valid for IPv4.
func UDP(src, dst netip.Addr, from, to uint16, body []byte) []byte {
	b := make([]byte, 28+len(body))
	b[0], b[6], b[8], b[9] = 0x45, 0x40, 64, 17
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	copy(b[12:16], src.AsSlice())
	copy(b[16:20], dst.AsSlice())
	binary.BigEndian.PutUint16(b[10:], checksum(b[:20]))
	binary.BigEndian.PutUint16(b[20:], from)
	binary.BigEndian.PutUint16(b[22:], to)
	binary.BigEndian.PutUint16(b[24:], uint16(len(body)+8))
	copy(b[28:], body)
	return b
}

func UDPBody(b []byte, from, to uint16) []byte {
	if len(b) < 28 || b[9] != 17 || int(binary.BigEndian.Uint16(b[24:])) != len(b)-20 ||
		binary.BigEndian.Uint16(b[20:]) != from || binary.BigEndian.Uint16(b[22:]) != to {
		return nil
	}
	return b[28:]
}

func Control(body []byte, reply bool) []byte {
	if reply {
		return UDP(ControlIP, ClientIP, controlPort, probePort, body)
	}
	return UDP(ClientIP, ControlIP, probePort, controlPort, body)
}

func ControlBody(b []byte, reply bool) []byte {
	if reply {
		return UDPBody(b, controlPort, probePort)
	}
	return UDPBody(b, probePort, controlPort)
}

func challenge(kind byte) []byte {
	n := 1 + TokenLength
	if kind == Check {
		n = MTU - 28
	}
	b := make([]byte, n)
	b[0] = kind
	rand.Read(b[1:])
	return b
}

var probeName = dnsmessage.MustNewName("example.com.")

func DNSQuestion(id uint16) []byte {
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: probeName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	raw, err := msg.Pack()
	if err != nil {
		panic(err)
	} // Static, bounded name and question.
	return raw
}

func ValidDNSAnswer(b []byte, id uint16) bool {
	var m dnsmessage.Message
	if m.Unpack(b) != nil || m.ID != id || !m.Response || m.Truncated || m.RCode != dnsmessage.RCodeSuccess ||
		len(m.Questions) != 1 || m.Questions[0].Name != probeName || m.Questions[0].Type != dnsmessage.TypeA ||
		m.Questions[0].Class != dnsmessage.ClassINET {
		return false
	}
	for _, rr := range m.Answers {
		if a, ok := rr.Body.(*dnsmessage.AResource); ok && netip.AddrFrom4(a.A).IsGlobalUnicast() {
			return true
		}
	}
	return false
}

func DNSProbePacket(ip netip.Addr, q []byte, reply bool) []byte {
	if reply {
		return UDP(ip, ClientIP, 53, probePort, q)
	}
	return UDP(ClientIP, ip, probePort, 53, q)
}

func DNSProbeBody(b []byte, reply bool) []byte {
	if reply {
		return UDPBody(b, 53, probePort)
	}
	return UDPBody(b, probePort, 53)
}
