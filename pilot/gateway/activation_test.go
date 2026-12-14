package gateway

import (
	"bytes"
	"context"
	"testing"
	"testing/synctest"
	"time"

	"exit.host/pilot"
)

type controlLink struct{ *tunnel }

func (l controlLink) Write(b []byte) error {
	_, err := l.tunnel.Write(b)
	return err
}

// Exercise the real CONNECT-IP implementation. It decrements IPv4 TTL and
// rewrites the checksum when serializing each outbound QUIC datagram.
func TestRealDatagramActivationAckLoss(t *testing.T) {
	lab := buildLab(t, answer)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	link, err := (pilot.Dialer{Identity: lab.device}).Open(ctx, lab.d.Paths[0], 1)
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	stop := context.AfterFunc(ctx, func() { _ = link.Close() })
	defer stop()
	check := make([]byte, pilot.MTU-28)
	check[0] = pilot.Check
	token := make([]byte, 1+pilot.TokenLength)
	token[0], token[1] = pilot.Activate, 11
	packets := [][]byte{
		pilot.Control(check, false),
		pilot.DNSProbePacket(pilot.DNS[0], pilot.DNSQuestion(16), false),
		pilot.Control(token, false),
		pilot.Control(token, false),
	}
	for i, packet := range packets {
		before := bytes.Clone(packet)
		if err := link.Write(packet); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(packet, before) {
			t.Errorf("packet %d mutated after write", i)
		}
		var reply [pilot.MTU]byte
		n, err := link.Read(reply[:])
		if err != nil {
			t.Fatalf("step %d failed to get a reply: %v", i, err)
		}
		if i >= 2 && !bytes.Equal(pilot.ControlBody(reply[:n], true), token) {
			t.Fatal("incorrect activation acknowledgement")
		}
	}
	if lab.h.active.Load() == nil || lab.h.draining.Load() != nil {
		t.Fatal("a repeated request changed the route")
	}
}

func TestActivationReplayOnlyOnCurrentSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := NewHub(answer)
		start := func() controlLink {
			l := controlLink{newTun()}
			go h.serve(context.Background(), l)
			return l
		}
		request := func(l controlLink, packet []byte, ack bool) {
			t.Helper()
			l.toClient <- packet
			synctest.Wait()
			select {
			case got := <-l.fromClient:
				if !ack {
					t.Fatal("acknowledged a different token or a superseded session")
				}
				if token := pilot.ControlBody(packet, false); token != nil && !bytes.Equal(token, pilot.ControlBody(got, true)) {
					t.Fatal("wrong control reply")
				}
			default:
				if ack {
					t.Fatal("missing acknowledgement")
				}
			}
		}
		activate := func(l controlLink, id byte) []byte {
			check := make([]byte, pilot.MTU-28)
			check[0] = pilot.Check
			request(l, pilot.Control(check, false), true)
			request(l, pilot.DNSProbePacket(pilot.DNS[0], pilot.DNSQuestion(16), false), true)
			token := make([]byte, 1+pilot.TokenLength)
			token[0], token[1] = pilot.Activate, id
			packet := pilot.Control(token, false)
			request(l, packet, true)
			return packet
		}
		first := start()
		defer first.Close()
		packet := activate(first, 1)
		old := h.active.Load()
		wrong := bytes.Clone(packet)
		wrong[len(wrong)-1] ^= 1
		request(first, wrong, false)
		request(first, packet, true)
		if old == nil || h.active.Load() != old || h.draining.Load() != nil {
			t.Fatal("repeated activation changed route ownership")
		}
		second := start()
		defer second.Close()
		nextPacket := activate(second, 2)
		next := h.active.Load()
		request(first, packet, false)
		request(second, nextPacket, true)
		if next == nil || next == old || h.active.Load() != next || h.draining.Load() != old {
			t.Fatal("late activation displaced a newer session")
		}
	})
}
