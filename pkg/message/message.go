package message

import (
	"bytes"
	"encoding/gob"
	"net"

	"github.com/pkg/errors"
)

const (

	// traffic data
	MessageTypePacket = 0
	// routing info
	MessageTypeRouting = 1
	// routing
	RoutingRegisterFailed = 2
	RoutingRegisterAck    = 3
	// ttl
	PacketTTL = 32

	// binary wire framing: [1B type][1B ttl][4B src ipv4][4B dst ipv4][data...]
	packetBinaryHeaderLen = 10
)

// wire message
type Message struct {
	Type    int
	Payload interface{}
}

// packet of network traffic
type Packet struct {
	// dst
	Dst net.IP
	// src
	Src net.IP
	// ttl
	TTL int
	// the real ip packet
	Data []byte
}

// routing entry
type RoutingEntry struct {
	// network
	Network net.IPNet
	// metric
	Metric int
	// Rtt
	Rtt int
	// origin
	Origin string
	// name
	Name string
}

// routing register msg
type Routing struct {
	// type
	Type int
	// peer's provided routings
	Routings []RoutingEntry
	// message
	Message string
}

func init() {
	gob.RegisterName("M", Message{})
	gob.RegisterName("P", Packet{})
	gob.RegisterName("R", Routing{})
}

// encode to bytes
func (m *Message) Encode() ([]byte, error) {

	b := bytes.Buffer{}
	enc := gob.NewEncoder(&b)
	if err := enc.Encode(m); err != nil {
		return nil, errors.WithStack(err)
	}
	return b.Bytes(), nil
}

// decode from bytes
func (m *Message) Decode(buf []byte) error {
	b := bytes.NewBuffer(buf)

	dec := gob.NewDecoder(b)
	if err := dec.Decode(m); err != nil {
		return errors.WithStack(err)
	}
	return nil
}

// EncodeBinary serializes m using a zero-reflection flat binary layout for traffic
// packets and a 1-byte tagged gob payload for periodic routing updates.
// If dst has enough capacity, it is reused to avoid allocations on the send path.
func (m *Message) EncodeBinary(dst []byte) ([]byte, error) {
	switch m.Type {
	case MessageTypePacket:
		pkt, ok := m.Payload.(Packet)
		if !ok {
			return nil, errors.Errorf("invalid packet payload %T", m.Payload)
		}
		src4 := pkt.Src.To4()
		dst4 := pkt.Dst.To4()
		if src4 == nil || dst4 == nil {
			return nil, errors.Errorf("non-ipv4 packet src=%v dst=%v", pkt.Src, pkt.Dst)
		}
		need := packetBinaryHeaderLen + len(pkt.Data)
		if cap(dst) < need {
			dst = make([]byte, need)
		} else {
			dst = dst[:need]
		}
		dst[0] = MessageTypePacket
		dst[1] = byte(pkt.TTL)
		copy(dst[2:6], src4)
		copy(dst[6:10], dst4)
		copy(dst[10:], pkt.Data)
		return dst, nil

	case MessageTypeRouting:
		raw, err := m.Encode()
		if err != nil {
			return nil, err
		}
		need := 1 + len(raw)
		if cap(dst) < need {
			dst = make([]byte, need)
		} else {
			dst = dst[:need]
		}
		dst[0] = MessageTypeRouting
		copy(dst[1:], raw)
		return dst, nil

	default:
		return nil, errors.Errorf("unsupported message type %d", m.Type)
	}
}

// DecodeBinary decodes a frame produced by EncodeBinary.
// Returned slices do not alias buf so callers may safely reuse receive buffers.
func (m *Message) DecodeBinary(buf []byte) error {
	if len(buf) < 1 {
		return errors.New("empty binary message")
	}
	switch buf[0] {
	case MessageTypePacket:
		if len(buf) < packetBinaryHeaderLen {
			return errors.Errorf("truncated binary packet: %d bytes", len(buf))
		}
		dataLen := len(buf) - packetBinaryHeaderLen
		// Pack Src (4B), Dst (4B), and Data into one allocation to minimize GC pressure.
		owned := make([]byte, 8+dataLen)
		copy(owned[0:4], buf[2:6])
		copy(owned[4:8], buf[6:10])
		copy(owned[8:], buf[10:])
		m.Type = MessageTypePacket
		m.Payload = Packet{
			TTL:  int(buf[1]),
			Src:  net.IP(owned[0:4]),
			Dst:  net.IP(owned[4:8]),
			Data: owned[8:],
		}
		return nil

	case MessageTypeRouting:
		return m.Decode(buf[1:])

	default:
		return errors.Errorf("unknown binary message type %d", buf[0])
	}
}

// split routing message into multiple small messages
func (m *Message) Split() ([]Message, error) {

	if m.Type != MessageTypeRouting {
		return nil, errors.Errorf("can only split routing messages")
	}

	msgs := []Message{}

	routingMessage, ok := m.Payload.(Routing)
	if !ok {
		return nil, errors.Errorf("bad message %+v", m)
	}

	if routingMessage.Type == RoutingRegisterAck || routingMessage.Type == RoutingRegisterFailed {
		return []Message{*m}, nil
	}

	const maxRoutingEntriesPerFragment = 8
	fragment := []RoutingEntry{}
	for i := range routingMessage.Routings {

		fragment = append(fragment, routingMessage.Routings[i])
		if len(fragment) >= maxRoutingEntriesPerFragment {
			msg := Message{
				Type: MessageTypeRouting,
				Payload: Routing{
					Type:     routingMessage.Type,
					Routings: fragment,
				},
			}
			msgs = append(msgs, msg)
			fragment = []RoutingEntry{}
		}
	}
	if len(fragment) > 0 {
		msg := Message{
			Type: MessageTypeRouting,
			Payload: Routing{
				Type:     routingMessage.Type,
				Routings: fragment,
			},
		}
		msgs = append(msgs, msg)
	}
	return msgs, nil
}
