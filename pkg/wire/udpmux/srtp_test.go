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

	// 2. Verify full-MTU packets share a frame timestamp with M=0 and a following
	// smaller tail packet closes the frame immediately with M=1 on the same timestamp.
	s, _ := testSRTPPair(t, 0x3333, 0x4444)
	t0 := s.epoch

	ts0a, m0a := s.nextFrameHeader(t0, 1200)
	ts0b, m0b := s.nextFrameHeader(t0.Add(2*time.Millisecond), 1200)
	ts0Tail, m0Tail := s.nextFrameHeader(t0.Add(4*time.Millisecond), 350)
	if ts0b != ts0a || ts0Tail != ts0a {
		t.Fatalf("packets within frame 0 had differing timestamps: %d, %d, %d", ts0a, ts0b, ts0Tail)
	}
	if m0a || m0b || !m0Tail {
		t.Fatalf("frame 0 markers = (%v, %v, %v), want (false, false, true)", m0a, m0b, m0Tail)
	}

	// Next packet starts a new frame with a strictly larger timestamp.
	ts1, m1 := s.nextFrameHeader(t0.Add(20*time.Millisecond), 1200)
	if int32(ts1-ts0a) <= 0 || m1 {
		t.Fatalf("frame 1 start = (delta=%d, m=%v), want delta>0 and m=false", int32(ts1-ts0a), m1)
	}

	// 3. A burst of 120 tiny ACK packets within 20ms must NOT be stuffed into one frame;
	// every frame must stay <= 10 small packets and timestamps must advance monotonically.
	sBurst, _ := testSRTPPair(t, 0x5555, 0x6666)
	bt := sBurst.epoch
	frameCounts := map[uint32]int{}
	var prevTS uint32
	var prevEnded bool
	markerCount := 0
	for i := 0; i < 120; i++ {
		ts, m := sBurst.nextFrameHeader(bt.Add(time.Duration(i)*150*time.Microsecond), 50)
		if i > 0 {
			if prevEnded && int32(ts-prevTS) <= 0 {
				t.Fatalf("packet %d after M=1 did not advance timestamp: %d <= %d", i, ts, prevTS)
			}
			if int32(ts-prevTS) < 0 {
				t.Fatalf("timestamp went backwards at packet %d: %d < %d", i, ts, prevTS)
			}
		}
		frameCounts[ts]++
		if frameCounts[ts] > 10 {
			t.Fatalf("small-packet frame accumulated %d packets (cap should be <= 10)", frameCounts[ts])
		}
		if m {
			markerCount++
		}
		prevTS = ts
		prevEnded = m
	}
	if markerCount < 10 {
		t.Fatalf("expected >= 10 frame closures across 120 small packets, got %d", markerCount)
	}

	// 4. After a 1-second idle gap, an isolated small packet gets M=1 and ~90 kHz jump.
	idleT := bt.Add(2 * time.Second)
	tsIdle, mIdle := sBurst.nextFrameHeader(idleT, 64)
	if !mIdle {
		t.Fatal("isolated small packet after idle gap should set marker bit")
	}
	if int32(tsIdle-prevTS) < 80000 {
		t.Fatalf("timestamp after ~2s idle gap advanced only %d ticks", int32(tsIdle-prevTS))
	}
}

func TestSRTPPaddingExtensionAndSRTCP(t *testing.T) {
	a, b := testSRTPPair(t, 0x1111, 0x2222)
	feats := srtpFeatures{pad: true, ext: true, rtcp: true}
	a.features, b.features = feats, feats

	rKeyAB, rSaltAB := []byte("rtcpkey012345678"), []byte("rtcpsalt0123")
	rKeyBA, rSaltBA := []byte("876543210yekpctr"), []byte("3210tlaspctr")
	if err := a.initSRTCPKeys(rKeyAB, rSaltAB, rKeyBA, rSaltBA); err != nil {
		t.Fatal(err)
	}
	if err := b.initSRTCPKeys(rKeyBA, rSaltBA, rKeyAB, rSaltAB); err != nil {
		t.Fatal(err)
	}

	// 1. Small 50B TCP-ACK-sized plaintext should get X=1 + P=1 with smooth wide lengths,
	// and Open must strip the padding and return the exact original 50 bytes.
	ackPlain := bytes.Repeat([]byte{0x45}, 50)
	seenLens := map[int]bool{}
	maxAckLen := 0
	for i := 0; i < 120; i++ {
		wirePkt, err := a.Seal(nil, ackPlain)
		if err != nil {
			t.Fatalf("Seal ack %d: %v", i, err)
		}
		if wirePkt[0] != (srtpVersionByte | srtpPadBit | srtpExtBit) {
			t.Fatalf("byte[0] = %#x, want 0xb0 (V=2, P=1, X=1)", wirePkt[0])
		}
		if wirePkt[12] != 0xbe || wirePkt[13] != 0xde || wirePkt[14] != 0x00 || wirePkt[15] != 0x01 || wirePkt[16] != 0x32 {
			t.Fatalf("invalid RFC 8285 abs-send-time extension header: %x", wirePkt[12:20])
		}
		if len(wirePkt) > maxAckLen {
			maxAckLen = len(wirePkt)
		}
		seenLens[len(wirePkt)] = true

		got, err := b.Open(nil, wirePkt)
		if err != nil {
			t.Fatalf("Open padded ack %d: %v", i, err)
		}
		if !bytes.Equal(got, ackPlain) {
			t.Fatalf("decoded ack mismatch: len=%d, want %d", len(got), len(ackPlain))
		}
	}
	if len(seenLens) < 20 {
		t.Fatalf("expected wide smooth lengths across 120 ACKs, got only %d distinct lengths", len(seenLens))
	}
	if maxAckLen < 310 {
		t.Fatalf("expected right-tail small-packet lengths above 310B, max was %dB", maxAckLen)
	}

	// 2. Near-MTU 1330B plaintext (10B binary + 1320B IPv4): must ALWAYS set P=1
	// (no P=0 cliff revealing exact unpadded MTU) and stay <= srtpMaxUDPPayload.
	bigPlain := make([]byte, 1330)
	for i := range bigPlain {
		bigPlain[i] = byte(i)
	}
	bigLens := map[int]bool{}
	for i := 0; i < 60; i++ {
		bigWire, err := a.Seal(nil, bigPlain)
		if err != nil {
			t.Fatalf("Seal 1330B %d: %v", i, err)
		}
		if (bigWire[0] & srtpPadBit) == 0 {
			t.Fatalf("full-MTU packet %d had P=0 (creates unpadded MTU cliff)", i)
		}
		if len(bigWire) > srtpMaxUDPPayload {
			t.Fatalf("1330B sealed length = %dB, exceeds srtpMaxUDPPayload (%dB)", len(bigWire), srtpMaxUDPPayload)
		}
		bigLens[len(bigWire)] = true
		gotBig, err := b.Open(nil, bigWire)
		if err != nil || !bytes.Equal(gotBig, bigPlain) {
			t.Fatalf("Open 1330B failed: err=%v len=%d", err, len(gotBig))
		}
	}
	if len(bigLens) < 6 {
		t.Fatalf("expected smooth spread on 1330B packets, got only %d distinct lengths", len(bigLens))
	}

	// 3. SRTCP SealSRTCP / Match / OpenSRTCP + tamper & replay rejection.
	rtcpPkt, _, err := a.SealSRTCP(nil)
	if err != nil {
		t.Fatalf("SealSRTCP: %v", err)
	}
	ssrc, ok := (srtpProtocol{}).Match(rtcpPkt)
	if !ok || ssrc != 0x2222 {
		t.Fatalf("srtpProtocol.Match(rtcp) = (%#x, %v), want (0x2222, true)", ssrc, ok)
	}
	tampered := append([]byte(nil), rtcpPkt...)
	tampered[10] ^= 0xff
	if err := b.OpenSRTCP(tampered); err == nil {
		t.Fatal("expected tampered SRTCP packet to fail authentication")
	}
	if err := b.OpenSRTCP(rtcpPkt); err != nil {
		t.Fatalf("OpenSRTCP valid packet failed: %v", err)
	}
	if err := b.OpenSRTCP(rtcpPkt); err == nil {
		t.Fatal("expected replayed SRTCP packet to be rejected")
	}

	// 4. Verify QUIC packets never match isSRTCPPacket either.
	for _, q := range [][]byte{
		append([]byte{0xc0, 0xc8}, make([]byte, 64)...),
		append([]byte{0x43, 0xc8}, make([]byte, 64)...),
		append([]byte{0x80, 0x00, 0x00, 0x00, 0x00}, make([]byte, 64)...),
	} {
		if isSRTCPPacket(q) || isSRTPPacket(q) {
			t.Fatalf("QUIC-like packet %x falsely matched SRTP/SRTCP", q[:4])
		}
	}
}

func TestSRTCPRFC3550Compliance(t *testing.T) {
	a, b := testSRTPPair(t, 0x1111, 0x2222)
	rKeyAB, rSaltAB := []byte("rtcpkey012345678"), []byte("rtcpsalt0123")
	rKeyBA, rSaltBA := []byte("876543210yekpctr"), []byte("3210tlaspctr")
	if err := a.initSRTCPKeys(rKeyAB, rSaltAB, rKeyBA, rSaltBA); err != nil {
		t.Fatal(err)
	}
	if err := b.initSRTCPKeys(rKeyBA, rSaltBA, rKeyAB, rSaltAB); err != nil {
		t.Fatal(err)
	}

	// decryptCompound decrypts an SRTCP packet as peer b and returns the full clear
	// compound RTCP bytes (8B clear first header + decrypted remainder) for inspection.
	decryptCompound := func(pkt []byte) []byte {
		t.Helper()
		trailerOff := len(pkt) - srtcpTrailerLen
		eIdx := binary.BigEndian.Uint32(pkt[trailerOff:])
		var aad [srtcpHeaderLen + srtcpTrailerLen]byte
		copy(aad[0:8], pkt[0:8])
		binary.BigEndian.PutUint32(aad[8:12], eIdx)
		nonce := buildSRTCPNonce(b.recvRTCPSalt, srtcpSSRC(pkt), eIdx&0x7fffffff)
		plain, err := b.recvRTCPAEAD.Open(nil, nonce[:], pkt[srtcpHeaderLen:trailerOff], aad[:])
		if err != nil {
			t.Fatalf("decryptCompound AEAD.Open: %v", err)
		}
		if err := b.OpenSRTCP(pkt); err != nil {
			t.Fatalf("OpenSRTCP: %v", err)
		}
		full := append(append([]byte(nil), pkt[0:8]...), plain...)
		if len(full)%4 != 0 {
			t.Fatalf("compound RTCP length %d not 32-bit word aligned", len(full))
		}
		return full
	}

	parseSubPackets := func(compound []byte) []byte {
		t.Helper()
		var pts []byte
		for off := 0; off < len(compound); {
			if off+4 > len(compound) {
				t.Fatalf("truncated RTCP sub-packet at offset %d", off)
			}
			if (compound[off] & 0xc0) != 0x80 {
				t.Fatalf("sub-packet at %d has invalid RTP version byte %#x", off, compound[off])
			}
			pt := compound[off+1]
			subLen := (int(binary.BigEndian.Uint16(compound[off+2:off+4])) + 1) * 4
			if off+subLen > len(compound) {
				t.Fatalf("sub-packet PT=%d len=%d exceeds compound len=%d", pt, subLen, len(compound))
			}
			pts = append(pts, pt)
			off += subLen
		}
		return pts
	}

	// Case 1: Idle (sent=0, recv=0) -> RR (PT=201), RC=0, followed by SDES (PT=202).
	pkt, active, err := a.SealSRTCP(nil)
	if err != nil || active {
		t.Fatalf("idle SealSRTCP: active=%v err=%v", active, err)
	}
	if pkt[0] != 0x80 || pkt[1] != srtcpPayloadTypeRR {
		t.Fatalf("idle header = %#x %#x, want 0x80 0xc9 (RR RC=0)", pkt[0], pkt[1])
	}
	pts := parseSubPackets(decryptCompound(pkt))
	if !bytes.Equal(pts, []byte{srtcpPayloadTypeRR, srtcpPayloadTypeSDES}) {
		t.Fatalf("idle compound PTs = %v, want [201 202]", pts)
	}

	// Case 2: Send-only (sent>0, recv=0) -> SR (PT=200), RC=0, followed by SDES (PT=202).
	if _, err := a.Seal(nil, []byte("outbound-media")); err != nil {
		t.Fatal(err)
	}
	pkt, active, err = a.SealSRTCP(nil)
	if err != nil || !active {
		t.Fatalf("send-only SealSRTCP: active=%v err=%v", active, err)
	}
	if pkt[0] != 0x80 || pkt[1] != srtcpPayloadTypeSR {
		t.Fatalf("send-only header = %#x %#x, want 0x80 0xc8 (SR RC=0)", pkt[0], pkt[1])
	}
	pts = parseSubPackets(decryptCompound(pkt))
	if !bytes.Equal(pts, []byte{srtcpPayloadTypeSR, srtcpPayloadTypeSDES}) {
		t.Fatalf("send-only compound PTs = %v, want [200 202]", pts)
	}

	// Case 3: Recv-only (sent=0, recv>0) -> RR (PT=201), RC=1, followed by SDES (PT=202).
	fromB, err := b.Seal(nil, []byte("inbound-media"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Open(nil, fromB); err != nil {
		t.Fatal(err)
	}
	pkt, active, err = a.SealSRTCP(nil)
	if err != nil || !active {
		t.Fatalf("recv-only SealSRTCP: active=%v err=%v", active, err)
	}
	if pkt[0] != 0x81 || pkt[1] != srtcpPayloadTypeRR {
		t.Fatalf("recv-only header = %#x %#x, want 0x81 0xc9 (RR RC=1)", pkt[0], pkt[1])
	}
	pts = parseSubPackets(decryptCompound(pkt))
	if !bytes.Equal(pts, []byte{srtcpPayloadTypeRR, srtcpPayloadTypeSDES}) {
		t.Fatalf("recv-only compound PTs = %v, want [201 202]", pts)
	}

	// Case 4: Bidirectional active burst (sent>0, recv>=4) -> SR (PT=200), RC=1,
	// followed by SDES (PT=202) and RFC 4585 feedback (PT=205 or PT=206).
	for i := 0; i < 6; i++ {
		if _, err := a.Seal(nil, []byte("out-burst")); err != nil {
			t.Fatal(err)
		}
		inPkt, err := b.Seal(nil, []byte("in-burst"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.Open(nil, inPkt); err != nil {
			t.Fatal(err)
		}
	}
	pkt, active, err = a.SealSRTCP(nil)
	if err != nil || !active {
		t.Fatalf("bidirectional SealSRTCP: active=%v err=%v", active, err)
	}
	if pkt[0] != 0x81 || pkt[1] != srtcpPayloadTypeSR {
		t.Fatalf("bidirectional header = %#x %#x, want 0x81 0xc8 (SR RC=1)", pkt[0], pkt[1])
	}
	pts = parseSubPackets(decryptCompound(pkt))
	if len(pts) != 3 || pts[0] != srtcpPayloadTypeSR || pts[1] != srtcpPayloadTypeSDES ||
		(pts[2] != srtcpPayloadTypeRTPFB && pts[2] != srtcpPayloadTypePSFB) {
		t.Fatalf("bidirectional compound PTs = %v, want [200 202 205|206]", pts)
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
