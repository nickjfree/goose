package udpmux

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/nickjfree/goose/pkg/message"
)

// stubProtocol simulates a second multiplexed UDP protocol (e.g. Haivision SRT)
// matching packets prefixed by a specific magic byte followed by a 4-byte session ID.
type stubProtocol struct {
	prefix byte
}

func (p stubProtocol) Match(b []byte) (uint32, bool) {
	if len(b) < 5 || b[0] != p.prefix {
		return 0, false
	}
	return binary.BigEndian.Uint32(b[1:5]), true
}

func TestMuxMultipleProtocols(t *testing.T) {
	mux := New()
	pc, err := mux.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer pc.Close()

	sock := mux.socketFor(pc.LocalAddr())
	if sock == nil {
		t.Fatal("socketFor returned nil")
	}

	bA := sock.binding("proto-a", stubProtocol{prefix: 0x20})
	bB := sock.binding("proto-b", stubProtocol{prefix: 0x30})
	if sock.binding("proto-a", stubProtocol{prefix: 0x20}) != bA {
		t.Fatal("binding did not return existing binding for same name")
	}

	sinkA := &peerSink{recvCh: make(chan udpPacket, 4), done: make(chan struct{})}
	sinkB := &peerSink{recvCh: make(chan udpPacket, 4), done: make(chan struct{})}
	idA, err := bA.registerSession(sinkA)
	if err != nil {
		t.Fatalf("registerSession A: %v", err)
	}
	defer bA.unregisterSession(idA)
	idB, err := bB.registerSession(sinkB)
	if err != nil {
		t.Fatalf("registerSession B: %v", err)
	}
	defer bB.unregisterSession(idB)

	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	target := pc.LocalAddr().(*net.UDPAddr)

	makePkt := func(prefix byte, id uint32, body string) []byte {
		pkt := make([]byte, 5+len(body))
		pkt[0] = prefix
		binary.BigEndian.PutUint32(pkt[1:5], id)
		copy(pkt[5:], body)
		return pkt
	}

	if _, err := sender.WriteToUDP(makePkt(0x20, idA, "hello-a"), target); err != nil {
		t.Fatal(err)
	}
	if _, err := sender.WriteToUDP(makePkt(0x30, idB, "hello-b"), target); err != nil {
		t.Fatal(err)
	}
	if _, err := sender.WriteToUDP([]byte("quic-control"), target); err != nil {
		t.Fatal(err)
	}

	select {
	case pkt := <-sinkA.recvCh:
		got := string((*pkt.buf)[5:pkt.n])
		sock.putBuf(pkt.buf)
		if got != "hello-a" {
			t.Fatalf("sinkA got %q, want hello-a", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for proto-a packet")
	}

	select {
	case pkt := <-sinkB.recvCh:
		got := string((*pkt.buf)[5:pkt.n])
		sock.putBuf(pkt.buf)
		if got != "hello-b" {
			t.Fatalf("sinkB got %q, want hello-b", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for proto-b packet")
	}

	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom primary fallback: %v", err)
	}
	if string(buf[:n]) != "quic-control" {
		t.Fatalf("primary fallback got %q, want quic-control", string(buf[:n]))
	}
}

func TestSRTPTransportNATRoamingAndContextCancel(t *testing.T) {
	muxA, muxB := New(), New()
	pcA, err := muxA.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP A: %v", err)
	}
	defer pcA.Close()
	pcB, err := muxB.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP B: %v", err)
	}
	defer pcB.Close()

	sockA := muxA.socketFor(pcA.LocalAddr())
	sockB := muxB.socketFor(pcB.LocalAddr())
	bindA := sockA.binding(srtpProtocolBindingName, srtpProtocol{})
	bindB := sockB.binding(srtpProtocolBindingName, srtpProtocol{})

	sinkA := &peerSink{recvCh: make(chan udpPacket, 16), done: make(chan struct{})}
	sinkB := &peerSink{recvCh: make(chan udpPacket, 16), done: make(chan struct{})}
	ssrcA, err := bindA.registerSession(sinkA)
	if err != nil {
		t.Fatal(err)
	}
	ssrcB, err := bindB.registerSession(sinkB)
	if err != nil {
		t.Fatal(err)
	}

	sessA, sessB := testSRTPPair(t, ssrcA, ssrcB)
	ctxB, cancelB := context.WithCancel(context.Background())
	tA := newSRTPTransportWithSession(sockA, bindA, sinkA, sessA, pcB.LocalAddr().(*net.UDPAddr), context.Background())
	defer tA.Close()
	tB := newSRTPTransportWithSession(sockB, bindB, sinkB, sessB, pcA.LocalAddr().(*net.UDPAddr), ctxB)
	defer tB.Close()
	if tA.Protocol() != "srtp" {
		t.Fatalf("tA.Protocol() = %q, want %q", tA.Protocol(), "srtp")
	}

	// 1. Send a normal message A -> B.
	wantData := []byte("direct-udp-payload")
	if err := tA.Send(&message.Message{
		Type: message.MessageTypePacket,
		Payload: message.Packet{
			Src:  net.IPv4(192, 168, 32, 1),
			Dst:  net.IPv4(10, 5, 29, 245),
			TTL:  32,
			Data: wantData,
		},
	}); err != nil {
		t.Fatalf("Send: %v", err)
	}
	var got message.Message
	if err := tB.Receive(&got); err != nil {
		t.Fatalf("Receive: %v", err)
	}
	if !bytes.Equal(got.Payload.(message.Packet).Data, wantData) {
		t.Fatalf("payload mismatch")
	}

	// 2. NAT port roaming: send an authenticated packet from a new ephemeral UDP port.
	roamConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer roamConn.Close()
	roamPort := roamConn.LocalAddr().(*net.UDPAddr).Port

	roamMsg := message.Message{
		Type: message.MessageTypePacket,
		Payload: message.Packet{
			Src:  net.IPv4(192, 168, 32, 1),
			Dst:  net.IPv4(10, 5, 29, 245),
			TTL:  30,
			Data: []byte("after-nat-rebind"),
		},
	}
	plain, _ := roamMsg.EncodeBinary(nil)
	wirePkt, err := tA.session.Seal(nil, plain)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := roamConn.WriteToUDP(wirePkt, tA.remoteAddr.Load()); err != nil {
		t.Fatal(err)
	}
	var gotRoam message.Message
	if err := tB.Receive(&gotRoam); err != nil {
		t.Fatalf("Receive roamed packet: %v", err)
	}
	if cur := tB.remoteAddr.Load(); cur == nil || cur.Port != roamPort {
		t.Fatalf("tB.remoteAddr = %v, want port %d after NAT rebind", cur, roamPort)
	}

	// 3. Cancelling control context unblocks Receive with io.EOF and unregisters the SSRC.
	errCh := make(chan error, 1)
	go func() {
		var m message.Message
		errCh <- tB.Receive(&m)
	}()
	cancelB()
	select {
	case err := <-errCh:
		if err != io.EOF {
			t.Fatalf("Receive after cancel returned %v, want io.EOF", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Receive did not unblock after context cancel")
	}
	if _, stillRegistered := bindB.lookup(ssrcB); stillRegistered {
		t.Fatal("SRTP SSRC was not unregistered on context cancel")
	}
}
