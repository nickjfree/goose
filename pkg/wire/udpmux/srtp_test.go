package udpmux

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

func testSRTPPair(t *testing.T, ssrcA, ssrcB uint32) (*srtpSession, *srtpSession) {
	t.Helper()
	keyAB := []byte("0123456789abcdef")
	saltAB := []byte("abcdefghijkl")
	keyBA := []byte("fedcba9876543210")
	saltBA := []byte("lkjihgfedcba")

	a, err := newSRTPSessionFromKeys(keyAB, saltAB, keyBA, saltBA, ssrcA, ssrcB)
	if err != nil {
		t.Fatalf("newSRTPSession A: %v", err)
	}
	b, err := newSRTPSessionFromKeys(keyBA, saltBA, keyAB, saltAB, ssrcB, ssrcA)
	if err != nil {
		t.Fatalf("newSRTPSession B: %v", err)
	}
	return a, b
}

func TestSRTPWireFormatAndQUICDisjointness(t *testing.T) {
	a, b := testSRTPPair(t, 0x11223344, 0xaabbccdd)

	small := []byte("short-frame")
	pktSmall, err := a.Seal(nil, small)
	if err != nil {
		t.Fatalf("Seal small: %v", err)
	}
	if len(pktSmall) != srtpHeaderLen+len(small)+srtpTagLen {
		t.Fatalf("len = %d, want %d", len(pktSmall), srtpHeaderLen+len(small)+srtpTagLen)
	}
	if pktSmall[0] != 0x80 {
		t.Errorf("byte[0] = %#x, want 0x80 (RTP v2)", pktSmall[0])
	}
	if pktSmall[1] != (srtpPayloadType | srtpMarkerBit) {
		t.Errorf("byte[1] = %#x, want %#x (PT=96 with marker)", pktSmall[1], srtpPayloadType|srtpMarkerBit)
	}
	if got := binary.BigEndian.Uint32(pktSmall[8:12]); got != 0xaabbccdd {
		t.Errorf("ssrc = %#x, want 0xaabbccdd", got)
	}
	if !isSRTPPacket(pktSmall) {
		t.Errorf("isSRTPPacket returned false for valid SRTP packet")
	}

	large := make([]byte, 1000)
	pktLarge, err := a.Seal(nil, large)
	if err != nil {
		t.Fatalf("Seal large: %v", err)
	}
	if pktLarge[1] != srtpPayloadType {
		t.Errorf("large packet byte[1] = %#x, want %#x (PT=96 no marker)", pktLarge[1], srtpPayloadType)
	}

	// Verify round-trip open
	got, err := b.Open(nil, pktSmall)
	if err != nil || !bytes.Equal(got, small) {
		t.Fatalf("Open small: got=%q err=%v", got, err)
	}
	got, err = b.Open(nil, pktLarge)
	if err != nil || !bytes.Equal(got, large) {
		t.Fatalf("Open large: err=%v", err)
	}

	// Verify QUIC packets are never mistaken for SRTP
	quicInitial := make([]byte, 1200)
	quicInitial[0] = 0xc0 // Long header, Fixed Bit = 1
	quicShort := make([]byte, 1200)
	quicShort[0] = 0x43 // Short header, Fixed Bit = 1
	quicVN := make([]byte, 64)
	quicVN[0] = 0x80 // Version Negotiation has version bytes 1..4 == 0x00000000
	for name, pkt := range map[string][]byte{
		"QUIC Initial":            quicInitial,
		"QUIC 1-RTT Short Header": quicShort,
		"QUIC Version Neg":        quicVN,
	} {
		if isSRTPPacket(pkt) {
			t.Errorf("%s falsely matched isSRTPPacket", name)
		}
	}
}

func TestSRTPROCWrapAroundAndReordering(t *testing.T) {
	a, b := testSRTPPair(t, 0x1001, 0x2002)

	// Start near the 16-bit sequence boundary to exercise ROC 0 -> ROC 1 rollover.
	a.sendSeq = 65532
	b.initialized = true
	b.roc = 0
	b.sL = 65532
	b.replay.accept(65532)

	sealed := make([][]byte, 8)
	for i := range sealed {
		p, err := a.Seal(nil, []byte{byte(i)})
		if err != nil {
			t.Fatalf("Seal %d: %v", i, err)
		}
		sealed[i] = append([]byte(nil), p...)
	}
	// Indices sealed are: 65533, 65534, 65535 (ROC 0), 65536 (seq=0, ROC 1), 65537..65540 (ROC 1).
	// Deliver out of order across the wrap boundary: seq=1, seq=0, seq=65535, seq=65533, seq=65534, ...
	order := []int{4, 3, 2, 0, 1, 7, 5, 6}
	for _, idx := range order {
		plain, err := b.Open(nil, sealed[idx])
		if err != nil {
			t.Fatalf("Open out-of-order item %d failed: %v", idx, err)
		}
		if len(plain) != 1 || plain[0] != byte(idx) {
			t.Fatalf("item %d: got %v, want [%d]", idx, plain, idx)
		}
	}
	if b.roc != 1 {
		t.Errorf("final ROC = %d, want 1", b.roc)
	}
}

func TestSRTPReplayAndTamperProtection(t *testing.T) {
	a, b := testSRTPPair(t, 0x5555, 0x6666)

	p1, err := a.Seal(nil, []byte("packet-1"))
	if err != nil {
		t.Fatal(err)
	}
	p1Copy := append([]byte(nil), p1...)

	// Tampered RTP header (AAD) must fail authentication without polluting replay state.
	tampered := append([]byte(nil), p1...)
	tampered[4] ^= 0x01 // flip bit in timestamp
	if _, err := b.Open(nil, tampered); err == nil {
		t.Fatal("expected error for tampered RTP header")
	}

	// Genuine p1 must still succeed because the tampered attempt did not advance state.
	if _, err := b.Open(nil, p1Copy); err != nil {
		t.Fatalf("genuine p1 failed after tampered attempt: %v", err)
	}
	// Exact replay of p1 must now be rejected.
	if _, err := b.Open(nil, p1Copy); err == nil {
		t.Fatal("expected duplicate replay of p1 to be rejected")
	}

	// Advance past replayWindowSize (1024) and verify a very old packet is rejected.
	p2, _ := a.Seal(nil, []byte("old-packet"))
	p2Copy := append([]byte(nil), p2...)
	a.sendSeq += replayWindowSize + 10
	pNew, _ := a.Seal(nil, []byte("new-packet"))
	if _, err := b.Open(nil, pNew); err != nil {
		t.Fatalf("new packet failed: %v", err)
	}
	if _, err := b.Open(nil, p2Copy); err == nil {
		t.Fatal("expected packet older than replay window to be rejected")
	}
}

func TestSRTPRandomInitAndFramePacing(t *testing.T) {
	// 1. Verify separate sessions get randomized initial sequence numbers and timestamp offsets.
	a1, _ := testSRTPPair(t, 0x1111, 0x2222)
	a2, _ := testSRTPPair(t, 0x1111, 0x2222)
	if a1.sendSeq == a2.sendSeq && a1.tsOffset == a2.tsOffset {
		t.Fatal("expected randomized initial sequence number and timestamp offset per session")
	}
	if a1.sendSeq > 0x7fff || a2.sendSeq > 0x7fff {
		t.Fatalf("initial sendSeq out of safe ROC-0 range: %d, %d", a1.sendSeq, a2.sendSeq)
	}

	// 2. Verify 60 fps frame-quantized timestamps and M=1 strictly on frame-ending packets.
	s, _ := testSRTPPair(t, 0x3333, 0x4444)
	t0 := s.epoch

	// Frame 0: three large packets at t=0..10ms share identical ts0 with M=0.
	ts0a, m0a := s.nextFrameHeader(t0, 1200)
	ts0b, m0b := s.nextFrameHeader(t0.Add(5*time.Millisecond), 1200)
	ts0c, m0c := s.nextFrameHeader(t0.Add(10*time.Millisecond), 1200)
	if ts0a != s.tsOffset || ts0b != ts0a || ts0c != ts0a {
		t.Fatalf("packets within frame 0 had differing timestamps: %d, %d, %d", ts0a, ts0b, ts0c)
	}
	if m0a || m0b || m0c {
		t.Fatal("mid-frame packets should not set marker bit")
	}

	// Crossing into frame 1 (t=18ms): first packet closes frame 0 (ts0, M=1),
	// next packet starts frame 1 (ts0+1500, M=0).
	ts0End, m0End := s.nextFrameHeader(t0.Add(18*time.Millisecond), 1200)
	if ts0End != ts0a || !m0End {
		t.Fatalf("frame 0 end = (ts=%d, m=%v), want (ts=%d, m=true)", ts0End, m0End, ts0a)
	}
	ts1Start, m1Start := s.nextFrameHeader(t0.Add(19*time.Millisecond), 1200)
	if ts1Start != ts0a+srtpFrameTicks || m1Start {
		t.Fatalf("frame 1 start = (ts=%d, m=%v), want (ts=%d, m=false)", ts1Start, m1Start, ts0a+srtpFrameTicks)
	}

	// 3. After a 1-second idle gap, an isolated small packet gets M=1 and accurate 90 kHz jump.
	tsIdle, mIdle := s.nextFrameHeader(t0.Add(time.Second+19*time.Millisecond), 64)
	if !mIdle {
		t.Fatal("isolated small packet after idle gap should set marker bit")
	}
	if tsIdle <= ts1Start {
		t.Fatalf("timestamp after idle gap did not advance: %d <= %d", tsIdle, ts1Start)
	}
	// A packet arriving immediately after within the same 16.67ms window advances frame once
	// so M=1 remains strictly the last packet of its timestamp.
	tsAfterIdle, mAfterIdle := s.nextFrameHeader(t0.Add(time.Second+20*time.Millisecond), 1200)
	if tsAfterIdle != tsIdle+srtpFrameTicks || mAfterIdle {
		t.Fatalf("post-idle burst start = (ts=%d, m=%v), want (ts=%d, m=false)", tsAfterIdle, mAfterIdle, tsIdle+srtpFrameTicks)
	}
}

func BenchmarkSRTPSealOpen_1000B(b *testing.B) {
	sender, receiver := testSRTPPair(&testing.T{}, 0x1111, 0x2222)
	plain := make([]byte, 1010)
	encBuf := make([]byte, 0, 2048)
	decBuf := make([]byte, 0, 2048)

	b.SetBytes(1000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		wire, err := sender.Seal(encBuf, plain)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := receiver.Open(decBuf, wire); err != nil {
			b.Fatal(err)
		}
	}
}
