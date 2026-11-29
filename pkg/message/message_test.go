package message

import (
	"bytes"
	"net"
	"testing"
)

func TestEncodeDecodeBinaryPacket(t *testing.T) {
	payload := make([]byte, 1000)
	for i := range payload {
		payload[i] = byte(i)
	}
	in := Message{
		Type: MessageTypePacket,
		Payload: Packet{
			Src:  net.IPv4(192, 168, 32, 10),
			Dst:  net.IPv4(10, 5, 29, 245),
			TTL:  29,
			Data: payload,
		},
	}

	scratch := make([]byte, 0, 2048)
	wire, err := in.EncodeBinary(scratch)
	if err != nil {
		t.Fatalf("EncodeBinary: %v", err)
	}
	if len(wire) != packetBinaryHeaderLen+len(payload) {
		t.Fatalf("encoded length = %d, want %d", len(wire), packetBinaryHeaderLen+len(payload))
	}

	var out Message
	if err := out.DecodeBinary(wire); err != nil {
		t.Fatalf("DecodeBinary: %v", err)
	}
	// Mutate wire after DecodeBinary to prove decoded fields do not alias the wire buffer.
	for i := range wire {
		wire[i] = 0xff
	}

	if out.Type != MessageTypePacket {
		t.Fatalf("type = %d, want %d", out.Type, MessageTypePacket)
	}
	pkt, ok := out.Payload.(Packet)
	if !ok {
		t.Fatalf("payload type = %T, want Packet", out.Payload)
	}
	if pkt.TTL != 29 {
		t.Errorf("ttl = %d, want 29", pkt.TTL)
	}
	if !pkt.Src.Equal(net.IPv4(192, 168, 32, 10)) {
		t.Errorf("src = %v, want 192.168.32.10", pkt.Src)
	}
	if !pkt.Dst.Equal(net.IPv4(10, 5, 29, 245)) {
		t.Errorf("dst = %v, want 10.5.29.245", pkt.Dst)
	}
	if !bytes.Equal(pkt.Data, payload) {
		t.Errorf("payload data mismatch after wire buffer mutation")
	}
}

func TestEncodeDecodeBinaryRouting(t *testing.T) {
	_, ipnet, _ := net.ParseCIDR("10.5.29.245/32")
	in := Message{
		Type: MessageTypeRouting,
		Payload: Routing{
			Type: MessageTypeRouting,
			Routings: []RoutingEntry{
				{Network: *ipnet, Metric: 1, Rtt: 25, Origin: "QmPeer", Name: "node.nj"},
			},
		},
	}
	wire, err := in.EncodeBinary(nil)
	if err != nil {
		t.Fatalf("EncodeBinary routing: %v", err)
	}
	var out Message
	if err := out.DecodeBinary(wire); err != nil {
		t.Fatalf("DecodeBinary routing: %v", err)
	}
	if out.Type != MessageTypeRouting {
		t.Fatalf("type = %d, want %d", out.Type, MessageTypeRouting)
	}
	r, ok := out.Payload.(Routing)
	if !ok || len(r.Routings) != 1 || r.Routings[0].Network.String() != "10.5.29.245/32" {
		t.Fatalf("unexpected decoded routing: %+v", out.Payload)
	}
}

func TestDecodeBinaryMalformed(t *testing.T) {
	var m Message
	if err := m.DecodeBinary(nil); err == nil {
		t.Error("expected error on empty buffer")
	}
	if err := m.DecodeBinary([]byte{MessageTypePacket, 1, 2, 3}); err == nil {
		t.Error("expected error on truncated packet")
	}
	if err := m.DecodeBinary([]byte{99, 1, 2, 3}); err == nil {
		t.Error("expected error on unknown message type")
	}
}

func TestRoutingSplitFitsLegacyQUICLimit(t *testing.T) {
	entries := make([]RoutingEntry, 25)
	for i := range entries {
		entries[i] = RoutingEntry{
			Network: net.IPNet{IP: net.IPv4(192, 168, byte(i), 1), Mask: net.CIDRMask(32, 32)},
			Metric:  3,
			Rtt:     42,
			Origin:  "QmT8huihz7rir54HJVXfVA6LvKWhHh93svoHp7KHv2MbBq",
			Name:    "node-example.nj,ipfs",
		}
	}
	msg := Message{
		Type:    MessageTypeRouting,
		Payload: Routing{Type: MessageTypeRouting, Routings: entries},
	}
	frags, err := msg.Split()
	if err != nil {
		t.Fatalf("Split: %v", err)
	}
	if len(frags) != 4 {
		t.Fatalf("len(frags) = %d, want 4 (8+8+8+1)", len(frags))
	}
	for i := range frags {
		raw, err := frags[i].Encode()
		if err != nil {
			t.Fatalf("Encode frag %d: %v", i, err)
		}
		if len(raw) > 1200 {
			t.Fatalf("frag %d gob size = %dB, exceeds safe legacy QUIC datagram ceiling (1200B)", i, len(raw))
		}
	}
}

func BenchmarkEncodeDecodeBinary_1000B(b *testing.B) {
	msg := Message{
		Type: MessageTypePacket,
		Payload: Packet{
			Src:  net.IPv4(192, 168, 32, 10),
			Dst:  net.IPv4(10, 5, 29, 245),
			TTL:  32,
			Data: make([]byte, 1000),
		},
	}
	scratch := make([]byte, 0, 2048)
	var out Message

	b.SetBytes(1000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		wire, err := msg.EncodeBinary(scratch)
		if err != nil {
			b.Fatal(err)
		}
		if err := out.DecodeBinary(wire); err != nil {
			b.Fatal(err)
		}
	}
}
