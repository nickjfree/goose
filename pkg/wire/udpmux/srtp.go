package udpmux

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nickjfree/goose/pkg/message"
	"github.com/pkg/errors"
)

const (
	// RFC 3550 RTP v2 header bits (V=2, P=0x20, X=0x10, CC=0) and dynamic video
	// payload type 96 (standard for WebRTC H.264/VP8/VP9). Byte 0 in {0x80, 0x90,
	// 0xA0, 0xB0} with PT 96 (0x60/0xE0) never collides with QUIC v1/v2 long headers
	// (0xC0..0xFF), short headers (0x40..0x7F), or Version Negotiation (bytes 1..4 == 0).
	srtpVersionByte   = 0x80
	srtpPadBit        = 0x20
	srtpExtBit        = 0x10
	srtpVersionMask   = 0xcf // matches V=2, CC=0 with arbitrary P and X bits
	srtpPayloadType   = 96
	srtpMarkerBit     = 0x80
	srtpHeaderLen     = 12
	srtpExtHeaderLen  = 8 // RFC 8285 1-byte header (0xBEDE, len=1 word) + abs-send-time (4B)
	srtpTagLen        = 16
	srtpMinPacketLen  = srtpHeaderLen + srtpTagLen + 1 // header + GCM tag + >=1B payload
	srtpMaxUDPPayload = 1392                           // keeps outer IPv4 <= 1420B (safe for LTE/5G/VPC/PPPoE)
	srtpClockHz       = 90000                          // standard 90 kHz RTP video clock
	srtpTSJitterMax   = 220                            // +/-2.44ms natural camera/encoder capture jitter at 90 kHz

	// RFC 3550 / RFC 7714 §11 encrypted compound SRTCP (SR/RR + SDES + optional feedback).
	srtcpHeaderLen       = 8
	srtcpTrailerLen      = 4
	srtcpMinPacketLen    = srtcpHeaderLen + srtpTagLen + srtcpTrailerLen
	srtcpPayloadTypeSR   = 200 // 0xC8 Sender Report
	srtcpPayloadTypeRR   = 201 // 0xC9 Receiver Report
	srtcpPayloadTypeSDES = 202 // 0xCA Source Description
	srtcpPayloadTypeRTPFB = 205 // 0xCD Transport-layer Feedback (TWCC)
	srtcpPayloadTypePSFB  = 206 // 0xCE Payload-specific Feedback (REMB)
	srtcpEncryptFlag     = uint32(0x80000000)

	// RFC 7714 AEAD_AES_128_GCM key/salt sizes (per direction) and TLS exporter labels.
	srtpKeyLen         = 16
	srtpSaltLen        = 12
	srtpExporterLabel  = "EXPORTER-goose-srtp-v1"
	srtcpExporterLabel = "EXPORTER-goose-srtcp-v1"

	// Capability-negotiated udpmux features for SRTP.
	srtpProtocolBindingName = "srtp"
	srtpFeaturePad          = "pad"  // RFC 3550 §5.1 / RFC 7714 §9 encrypted RTP padding
	srtpFeatureExt          = "ext"  // RFC 8285 1-byte RTP header extension (abs-send-time)
	srtpFeatureRTCP         = "rtcp" // RFC 7714 §11 periodic encrypted SRTCP reports

	// Legacy 8-byte /goose/0.3.0 handshake: [4B magic "GS03"][4B big-endian recv SSRC].
	legacySRTPHandshakeMagic = "GS03"
	legacySRTPHandshakeLen   = 8
	maxMuxHandshakeLen       = 1024
	srtpHandshakeTimeout     = 10 * time.Second

	// 48-bit SRTP packet index ceiling (RFC 3711 / RFC 7714).
	maxSRTPPacketIndex = (uint64(1) << 48) - 1

	// 1024-packet sliding anti-replay window tolerates ~16 ms of reordering at 500 Mbps.
	replayWindowWords = 16
	replayWindowSize  = replayWindowWords * 64
)

// srtpFeatures records optional RFC 3550/7714/8285 capabilities negotiated with the peer.
type srtpFeatures struct {
	pad  bool
	ext  bool
	rtcp bool
}

// muxHandshake is exchanged length-prefixed over the encrypted control stream on /goose/udpmux
// so future UDP protocols and features can be negotiated without adding new stream IDs.
type muxHandshake struct {
	Protocol string   `json:"proto"`
	Session  uint32   `json:"session"`
	Features []string `json:"features,omitempty"`
}

// srtpProtocol registers WebRTC SRTP and SRTCP packet matching with demuxSocket.
type srtpProtocol struct{}

func (srtpProtocol) Match(b []byte) (uint32, bool) {
	if isSRTPPacket(b) {
		return srtpSSRC(b), true
	}
	if isSRTCPPacket(b) {
		return srtcpSSRC(b), true
	}
	return 0, false
}

// isSRTPPacket returns true if b starts with a Goose WebRTC SRTP header (P/X optional).
func isSRTPPacket(b []byte) bool {
	return len(b) >= srtpMinPacketLen &&
		(b[0]&srtpVersionMask) == srtpVersionByte &&
		(b[1]&0x7f) == srtpPayloadType
}

// isSRTCPPacket returns true if b starts with an RFC 3550/7714 SRTCP SR or RR header.
func isSRTCPPacket(b []byte) bool {
	return len(b) >= srtcpMinPacketLen &&
		(b[0] == 0x80 || b[0] == 0x81) &&
		(b[1] == srtcpPayloadTypeSR || b[1] == srtcpPayloadTypeRR)
}

// srtpSSRC extracts the 32-bit RTP Synchronization Source from an SRTP header.
func srtpSSRC(b []byte) uint32 {
	return binary.BigEndian.Uint32(b[8:12])
}

// srtcpSSRC extracts the 32-bit SSRC from an SRTCP header (RFC 3550 §6.4).
func srtcpSSRC(b []byte) uint32 {
	return binary.BigEndian.Uint32(b[4:8])
}

// replayWindow implements a 1024-bit sliding anti-replay window over packet indices.
type replayWindow struct {
	initialized bool
	maxIdx      uint64
	bits        [replayWindowWords]uint64
}

// check returns true if idx has not been seen and is not older than the window.
func (w *replayWindow) check(idx uint64) bool {
	if !w.initialized || idx > w.maxIdx {
		return true
	}
	diff := w.maxIdx - idx
	if diff >= replayWindowSize {
		return false
	}
	return (w.bits[diff/64] & (uint64(1) << (diff % 64))) == 0
}

// accept records an authenticated packet index in the window.
// Callers must only invoke accept after AEAD authentication succeeds (RFC 3711 §3.3.2).
func (w *replayWindow) accept(idx uint64) {
	if !w.initialized {
		w.initialized = true
		w.maxIdx = idx
		w.bits[0] = 1
		return
	}
	if idx > w.maxIdx {
		w.shiftLeft(idx - w.maxIdx)
		w.maxIdx = idx
		w.bits[0] |= 1
		return
	}
	diff := w.maxIdx - idx
	if diff < replayWindowSize {
		w.bits[diff/64] |= uint64(1) << (diff % 64)
	}
}

func (w *replayWindow) shiftLeft(shift uint64) {
	if shift >= replayWindowSize {
		w.bits = [replayWindowWords]uint64{}
		return
	}
	wordShift := int(shift / 64)
	bitShift := shift % 64
	for i := replayWindowWords - 1; i >= 0; i-- {
		src := i - wordShift
		if src < 0 {
			w.bits[i] = 0
			continue
		}
		val := w.bits[src] << bitShift
		if bitShift > 0 && src-1 >= 0 {
			val |= w.bits[src-1] >> (64 - bitShift)
		}
		w.bits[i] = val
	}
}

// srtpSession encrypts and authenticates UDP datagrams as standard RFC 7714 AEAD_AES_128_GCM
// WebRTC SRTP (and optional SRTCP) packets using keys exported from the control TLS session.
type srtpSession struct {
	features srtpFeatures

	sendMu      sync.Mutex
	sendAEAD    cipher.AEAD
	sendSalt    [srtpSaltLen]byte
	sendSSRC    uint32
	sendSeq     uint64
	sendPkts      uint32
	sendOctets    uint32
	sentSinceRTCP atomic.Uint32
	epoch         time.Time
	tsOffset      uint32 // RFC 3550 §5.1 random initial 32-bit RTP timestamp offset
	lastTS        uint32
	sendStarted   bool
	frameEnded    bool
	frameStart    time.Time
	frameDur      time.Duration
	framePkts     int
	frameMaxPkts  int
	frameSmallCap int
	frameHasLarge bool
	lastSendTime  time.Time
	prngState     uint64 // fast per-session xorshift64* for capture jitter & RTP padding
	padBuf        []byte // reusable scratch buffer for RFC 3550 padding

	sendRTCPAEAD cipher.AEAD
	sendRTCPSalt [srtpSaltLen]byte
	sendRTCPSeq  atomic.Uint32
	rtcpCNAME    string // RFC 3550 §6.5 per-session random SDES CNAME

	recvAEAD       cipher.AEAD
	recvSalt       [srtpSaltLen]byte
	recvSSRC       uint32
	recvMu         sync.Mutex
	initialized    bool
	roc            uint32 // 32-bit rollover counter (upper bits of 48-bit packet index)
	sL             uint16 // highest authenticated 16-bit sequence number seen in current ROC
	replay         replayWindow
	recvSinceRTCP  atomic.Uint32
	recvTotalPkts  atomic.Uint32
	recvExtHighSeq atomic.Uint32

	recvRTCPAEAD   cipher.AEAD
	recvRTCPSalt   [srtpSaltLen]byte
	recvRTCPMu     sync.Mutex
	recvRTCPReplay replayWindow
}

// nextRand returns a fast pseudo-random uint64 for non-cryptographic jitter/padding.
// Caller must hold s.sendMu.
func (s *srtpSession) nextRand() uint64 {
	x := s.prngState
	if x == 0 {
		x = 0x9e3779b97f4a7c15
	}
	x ^= x >> 12
	x ^= x << 25
	x ^= x >> 27
	s.prngState = x
	return x * 2685821657736338717
}

// newSRTPSession derives directional AES-128-GCM keys and salts for SRTP (and SRTCP when
// negotiated) from tlsState via RFC 5705/8446 ExportKeyingMaterial.
func newSRTPSession(tlsState tls.ConnectionState, isInitiator bool, localRecvSSRC, remoteRecvSSRC uint32, features srtpFeatures) (*srtpSession, error) {
	material, err := tlsState.ExportKeyingMaterial(srtpExporterLabel, nil, 2*(srtpKeyLen+srtpSaltLen))
	if err != nil {
		return nil, errors.Wrap(err, "export srtp keying material")
	}
	sendKey, sendSalt, recvKey, recvSalt := splitDirectionalKeys(material, isInitiator)
	s, err := newSRTPSessionFromKeys(sendKey, sendSalt, recvKey, recvSalt, localRecvSSRC, remoteRecvSSRC)
	if err != nil {
		return nil, err
	}
	s.features = features

	if features.rtcp {
		rtcpMat, err := tlsState.ExportKeyingMaterial(srtcpExporterLabel, nil, 2*(srtpKeyLen+srtpSaltLen))
		if err != nil {
			return nil, errors.Wrap(err, "export srtcp keying material")
		}
		rsKey, rsSalt, rrKey, rrSalt := splitDirectionalKeys(rtcpMat, isInitiator)
		if err := s.initSRTCPKeys(rsKey, rsSalt, rrKey, rrSalt); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func splitDirectionalKeys(material []byte, isInitiator bool) (sendKey, sendSalt, recvKey, recvSalt []byte) {
	c2sKey := material[0:srtpKeyLen]
	c2sSalt := material[srtpKeyLen : srtpKeyLen+srtpSaltLen]
	s2cKey := material[srtpKeyLen+srtpSaltLen : 2*srtpKeyLen+srtpSaltLen]
	s2cSalt := material[2*srtpKeyLen+srtpSaltLen : 2*(srtpKeyLen+srtpSaltLen)]
	if isInitiator {
		return c2sKey, c2sSalt, s2cKey, s2cSalt
	}
	return s2cKey, s2cSalt, c2sKey, c2sSalt
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	return aead, nil
}

func newSRTPSessionFromKeys(sendKey, sendSalt, recvKey, recvSalt []byte, localRecvSSRC, remoteRecvSSRC uint32) (*srtpSession, error) {
	sendAEAD, err := newAESGCM(sendKey)
	if err != nil {
		return nil, err
	}
	recvAEAD, err := newAESGCM(recvKey)
	if err != nil {
		return nil, err
	}

	// RFC 3550 §5.1: randomize initial sequence number, 32-bit timestamp offset, PRNG seed,
	// and per-session SDES CNAME (12..20 URL-safe chars, matching libwebrtc).
	// Keep the initial sequence number in [0, 0x7FFF] (first packet in [1, 0x8000]) so ROC
	// remains 0 across early reordering before the first 16-bit sequence rollover.
	var initRand [35]byte
	if _, err := rand.Read(initRand[:]); err != nil {
		return nil, errors.WithStack(err)
	}
	initSeq := uint64(binary.BigEndian.Uint16(initRand[0:2]) & 0x7fff)
	tsOffset := binary.BigEndian.Uint32(initRand[2:6])
	prngSeed := binary.BigEndian.Uint64(initRand[6:14])
	if prngSeed == 0 {
		prngSeed = 1
	}
	const cnameAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	cnameLen := 12 + int(initRand[14]%9) // 12..20 chars
	var cnameBuf [20]byte
	for i := 0; i < cnameLen; i++ {
		cnameBuf[i] = cnameAlphabet[initRand[15+i]&63]
	}

	s := &srtpSession{
		sendAEAD:  sendAEAD,
		sendSSRC:  remoteRecvSSRC,
		sendSeq:   initSeq,
		epoch:     time.Now(),
		tsOffset:  tsOffset,
		prngState: prngSeed,
		padBuf:    make([]byte, 0, udpReadBufSize),
		rtcpCNAME: string(cnameBuf[:cnameLen]),
		recvAEAD:  recvAEAD,
		recvSSRC:  localRecvSSRC,
	}
	copy(s.sendSalt[:], sendSalt)
	copy(s.recvSalt[:], recvSalt)
	return s, nil
}

func (s *srtpSession) initSRTCPKeys(sendKey, sendSalt, recvKey, recvSalt []byte) error {
	sendAEAD, err := newAESGCM(sendKey)
	if err != nil {
		return err
	}
	recvAEAD, err := newAESGCM(recvKey)
	if err != nil {
		return err
	}
	s.sendRTCPAEAD = sendAEAD
	s.recvRTCPAEAD = recvAEAD
	copy(s.sendRTCPSalt[:], sendSalt)
	copy(s.recvRTCPSalt[:], recvSalt)
	return nil
}

// buildSRTPNonce constructs the 12-byte RFC 7714 §8.1 GCM IV:
// salt XOR (0x0000 || SSRC || ROC || SEQ).
func buildSRTPNonce(salt [srtpSaltLen]byte, ssrc, roc uint32, seq uint16) [srtpSaltLen]byte {
	var nonce [srtpSaltLen]byte
	nonce[0] = salt[0]
	nonce[1] = salt[1]
	binary.BigEndian.PutUint32(nonce[2:6], ssrc)
	binary.BigEndian.PutUint32(nonce[6:10], roc)
	binary.BigEndian.PutUint16(nonce[10:12], seq)
	for i := 2; i < srtpSaltLen; i++ {
		nonce[i] ^= salt[i]
	}
	return nonce
}

// buildSRTCPNonce constructs the 12-byte RFC 7714 §9.1 SRTCP GCM IV:
// salt XOR (0x0000 || SSRC || 0x0000 || SRTCP_index).
func buildSRTCPNonce(salt [srtpSaltLen]byte, ssrc, srtcpIdx uint32) [srtpSaltLen]byte {
	var nonce [srtpSaltLen]byte
	nonce[0] = salt[0]
	nonce[1] = salt[1]
	binary.BigEndian.PutUint32(nonce[2:6], ssrc)
	binary.BigEndian.PutUint16(nonce[6:8], 0)
	binary.BigEndian.PutUint32(nonce[8:12], srtcpIdx)
	for i := 2; i < srtpSaltLen; i++ {
		nonce[i] ^= salt[i]
	}
	return nonce
}

// bellRand returns a smooth bell-shaped (Irwin-Hall order-3) sample in [0, maxVal].
// Unlike a uniform draw, its density tapers smoothly to zero at both ends, eliminating
// sharp "boxcar" cliffs in packet-size and timing histograms.
// Caller must hold s.sendMu.
func (s *srtpSession) bellRand(maxVal int) int {
	if maxVal <= 0 {
		return 0
	}
	u := uint64(maxVal + 1)
	a := s.nextRand() % u
	b := s.nextRand() % u
	c := s.nextRand() % u
	return int((a + b + c) / 3)
}

// startNewFrame initializes a new RTP video frame timestamp anchored to the 90 kHz
// wall clock with natural capture jitter and randomized duration/packet budgets.
// Caller must hold s.sendMu.
func (s *srtpSession) startNewFrame(now time.Time) uint32 {
	elapsed := now.Sub(s.epoch)
	if elapsed < 0 {
		elapsed = 0
	}
	wallTicks := uint32(elapsed.Nanoseconds() * srtpClockHz / int64(time.Second))
	jitter := int32(s.bellRand(2*srtpTSJitterMax)) - srtpTSJitterMax
	ts := uint32(int64(s.tsOffset+wallTicks) + int64(jitter))
	if s.sendStarted {
		// Guarantee forward monotonicity even during sub-millisecond microbursts.
		if int32(ts-s.lastTS) < 180 {
			ts = s.lastTS + 180 + uint32(s.bellRand(240))
		}
	}
	s.sendStarted = true
	s.lastTS = ts
	s.frameEnded = false
	s.frameStart = now
	s.framePkts = 0
	s.frameHasLarge = false
	// Frame duration ~11..21ms (peaking near ~16ms / 60 fps) with smooth bell tails.
	s.frameDur = time.Duration(11+s.bellRand(10)) * time.Millisecond
	// Cap both large-packet and small-packet frames so a burst never stuffs 100+ tiny
	// packets under one video timestamp.
	s.frameMaxPkts = 5 + s.bellRand(20) // 5..25 packets
	s.frameSmallCap = 3 + s.bellRand(7) // 3..10 small packets
	return ts
}

// nextFrameHeader produces a 90 kHz RTP timestamp and RFC 3550 marker bit without
// buffering or adding send latency. Frames close naturally on small tail packets,
// frame duration completion, or packet-count caps rather than retroactively on the
// next frame boundary.
// Caller must hold s.sendMu.
func (s *srtpSession) nextFrameHeader(now time.Time, payloadLen int) (uint32, bool) {
	wasStarted := s.sendStarted
	idleGap := time.Duration(0)
	if wasStarted {
		idleGap = now.Sub(s.lastSendTime)
	}
	s.lastSendTime = now

	// Start a new frame if this is the first packet, the previous frame already closed
	// with M=1, or the link was idle longer than a frame interval.
	if !wasStarted || s.frameEnded || idleGap > s.frameDur {
		ts := s.startNewFrame(now)
		s.framePkts = 1
		if payloadLen >= 900 {
			s.frameHasLarge = true
			return ts, false
		}
		// An isolated small packet at session start or after an idle pause is a
		// single-packet frame and closes immediately with M=1.
		if !wasStarted || idleGap > 20*time.Millisecond {
			s.frameEnded = true
			return ts, true
		}
		return ts, false
	}

	s.framePkts++
	if payloadLen >= 900 {
		s.frameHasLarge = true
	}
	// Close the current frame with M=1 on:
	//  - a smaller tail fragment following full-MTU fragments (exact video packetizer behavior),
	//  - reaching the randomized small-packet or total-packet frame cap, or
	//  - reaching the end of the current ~16ms frame window.
	if (s.frameHasLarge && payloadLen < 900) ||
		(payloadLen < 900 && s.framePkts >= s.frameSmallCap) ||
		s.framePkts >= s.frameMaxPkts ||
		now.Sub(s.frameStart) >= s.frameDur {
		s.frameEnded = true
		return s.lastTS, true
	}
	return s.lastTS, false
}

// choosePaddingLen picks a smooth, non-boxcar RFC 3550 padding length (1..255 when room
// exists) that obscures inner IPv4 packet sizes (ACKs, pings, fixed-size blocks, and
// full-MTU segments) without leaving uniform histogram cliffs or a P=0 MTU boundary.
// Caller must hold s.sendMu.
func (s *srtpSession) choosePaddingLen(hdrLen, plainLen int) int {
	maxPad := srtpMaxUDPPayload - hdrLen - plainLen - srtpTagLen
	if maxPad <= 0 {
		return 0
	}
	if maxPad > 255 {
		maxPad = 255
	}

	var pad int
	switch {
	case plainLen <= 200:
		// Smooth unimodal distribution peaking near ~200B with a gentle right tail up to
		// ~420B, avoiding both bare TCP ACK sizes and flat uniform boxcars.
		target := 85 + s.bellRand(230) // smooth bell over [85, 315]
		if (s.nextRand() % 6) == 0 {
			target += s.bellRand(130) // right tail up to ~445B
		}
		if target <= plainLen {
			pad = 1 + s.bellRand(min(maxPad-1, 140))
		} else {
			pad = target - plainLen
		}
	case plainLen <= 1220:
		// Wide smooth bell padding (1..180B) smears medium fixed-size blocks smoothly.
		pad = 1 + s.bellRand(min(maxPad-1, 180))
	default:
		// Always pad >= 1B when headroom exists so P=0 never marks the exact unpadded MTU,
		// using a smooth bell curve across the remaining MTU headroom.
		pad = 1 + s.bellRand(min(maxPad-1, 45))
	}
	if pad < 1 {
		pad = 1
	}
	if pad > maxPad {
		pad = maxPad
	}
	return pad
}

// writeAbsSendTimeExt writes an 8-byte RFC 8285 one-byte header extension carrying the
// WebRTC abs-send-time (ID=3, 24-bit 6.18 fixed-point seconds mod 64s).
func writeAbsSendTimeExt(dst []byte, now time.Time) {
	dst[0] = 0xbe
	dst[1] = 0xde
	dst[2] = 0x00
	dst[3] = 0x01
	absTime := uint32((uint64(now.UnixNano())<<18)/uint64(time.Second)) & 0x00ffffff
	dst[4] = 0x32 // ID=3, length-1=2 (3 bytes of payload)
	dst[5] = byte(absTime >> 16)
	dst[6] = byte(absTime >> 8)
	dst[7] = byte(absTime)
}

// Seal frames plaintext as an RFC 7714 AEAD_AES_128_GCM SRTP packet into dst.
func (s *srtpSession) Seal(dst, plaintext []byte) ([]byte, error) {
	now := time.Now()
	hdrLen := srtpHeaderLen
	if s.features.ext {
		hdrLen += srtpExtHeaderLen
	}

	s.sendMu.Lock()
	s.sendSeq++
	idx := s.sendSeq
	if idx > maxSRTPPacketIndex {
		s.sendMu.Unlock()
		return nil, errors.New("srtp packet index exhausted")
	}
	ts, marker := s.nextFrameHeader(now, len(plaintext))
	padLen := 0
	if s.features.pad {
		padLen = s.choosePaddingLen(hdrLen, len(plaintext))
	}
	s.sendPkts++
	s.sendOctets += uint32(len(plaintext))
	s.sentSinceRTCP.Add(1)

	payload := plaintext
	if padLen > 0 {
		totalPlain := len(plaintext) + padLen
		if cap(s.padBuf) < totalPlain {
			s.padBuf = make([]byte, totalPlain)
		} else {
			s.padBuf = s.padBuf[:totalPlain]
		}
		copy(s.padBuf, plaintext)
		clear(s.padBuf[len(plaintext) : totalPlain-1])
		s.padBuf[totalPlain-1] = byte(padLen)
		payload = s.padBuf
	}

	seq := uint16(idx)
	roc := uint32(idx >> 16)
	need := hdrLen + len(payload) + srtpTagLen
	if cap(dst) < need {
		dst = make([]byte, hdrLen, need)
	} else {
		dst = dst[:hdrLen]
	}

	firstByte := byte(srtpVersionByte)
	if padLen > 0 {
		firstByte |= srtpPadBit
	}
	if s.features.ext {
		firstByte |= srtpExtBit
	}
	ptByte := byte(srtpPayloadType)
	if marker {
		ptByte |= srtpMarkerBit
	}

	dst[0] = firstByte
	dst[1] = ptByte
	binary.BigEndian.PutUint16(dst[2:4], seq)
	binary.BigEndian.PutUint32(dst[4:8], ts)
	binary.BigEndian.PutUint32(dst[8:12], s.sendSSRC)
	if s.features.ext {
		writeAbsSendTimeExt(dst[srtpHeaderLen:hdrLen], now)
	}

	nonce := buildSRTPNonce(s.sendSalt, s.sendSSRC, roc, seq)
	// Authenticate the full RTP header (including any RFC 8285 extension) as AAD (RFC 7714 §10).
	out := s.sendAEAD.Seal(dst, nonce[:], payload, dst[:hdrLen])
	s.sendMu.Unlock()
	return out, nil
}

// SealSRTCP builds an RFC 3550 §6.1 / RFC 7714 §11 encrypted compound SRTCP packet:
//   - Sub-packet 1: Sender Report (PT=200) if RTP was sent since the last report,
//     otherwise Receiver Report (PT=201), with RC=1 whenever RTP was received from
//     the peer since the last report (RFC 3550 §6.4.1-6.4.2).
//   - Sub-packet 2: SDES (PT=202) carrying the session's CNAME (RFC 3550 §6.5).
//   - Sub-packet 3 (when receiving active media): RFC 4585 feedback (REMB or TWCC).
//
// It also reports whether either direction saw RTP activity since the previous report.
func (s *srtpSession) SealSRTCP(dst []byte) ([]byte, bool, error) {
	if s.sendRTCPAEAD == nil {
		return nil, false, errors.New("srtcp not enabled on session")
	}
	now := time.Now()
	sentRecent := s.sentSinceRTCP.Swap(0)
	recvRecent := s.recvSinceRTCP.Swap(0)
	recvHighSeq := s.recvExtHighSeq.Load()

	s.sendMu.Lock()
	pkts := s.sendPkts
	octets := s.sendOctets
	rtpTS := s.lastTS
	if !s.sendStarted {
		rtpTS = s.tsOffset
	}
	fbRoll := s.nextRand()
	s.sendMu.Unlock()

	isSR := sentRecent > 0
	var rc byte
	if recvRecent > 0 {
		rc = 1
	}

	firstByte := byte(0x80) | rc
	ptByte := byte(srtcpPayloadTypeRR)
	sub1BodyLen := int(rc) * 24
	if isSR {
		ptByte = srtcpPayloadTypeSR
		sub1BodyLen = 20 + int(rc)*24
	}
	sub1WordsMinus1 := uint16((srtcpHeaderLen+sub1BodyLen)/4 - 1)

	// Assemble all encrypted sub-packets after the clear 8-byte first RTCP header:
	// [sub1 body (0..44B)] + [SDES (20..32B)] + [optional REMB/TWCC feedback (20..32B)].
	var plain [128]byte
	off := 0

	// Sub-packet 1 encrypted body (Sender Info + optional Reception Report Block).
	if isSR {
		const ntpUnixOffset = 2208988800
		ntpSec := uint32(now.Unix() + ntpUnixOffset)
		ntpFrac := uint32((uint64(now.Nanosecond()) << 32) / uint64(time.Second))
		binary.BigEndian.PutUint32(plain[off:off+4], ntpSec)
		binary.BigEndian.PutUint32(plain[off+4:off+8], ntpFrac)
		binary.BigEndian.PutUint32(plain[off+8:off+12], rtpTS)
		binary.BigEndian.PutUint32(plain[off+12:off+16], pkts)
		binary.BigEndian.PutUint32(plain[off+16:off+20], octets)
		off += 20
	}
	if rc == 1 {
		// 24-byte RFC 3550 §6.4.1 Reception Report Block for the remote SSRC.
		binary.BigEndian.PutUint32(plain[off:off+4], s.recvSSRC)
		// fraction lost (1B) + cumulative lost (3B) = 0; ext highest seq = recvHighSeq
		binary.BigEndian.PutUint32(plain[off+8:off+12], recvHighSeq)
		// interarrival jitter (4B): small realistic value in 90 kHz clock ticks
		binary.BigEndian.PutUint32(plain[off+12:off+16], uint32(40+fbRoll%180))
		off += 24
	}

	// Sub-packet 2: SDES (PT=202, SC=1) with CNAME item, padded to 32-bit boundary.
	cname := s.rtcpCNAME
	// 4B SDES header + 4B SSRC + 2B CNAME type/len + len(cname) + 1B END, rounded up to 4B
	sdesRaw := 4 + 4 + 2 + len(cname) + 1
	sdesLen := (sdesRaw + 3) &^ 3
	plain[off] = 0x81 // V=2, P=0, SC=1
	plain[off+1] = srtcpPayloadTypeSDES
	binary.BigEndian.PutUint16(plain[off+2:off+4], uint16(sdesLen/4-1))
	binary.BigEndian.PutUint32(plain[off+4:off+8], s.sendSSRC)
	plain[off+8] = 1 // SDES item type 1 = CNAME
	plain[off+9] = byte(len(cname))
	copy(plain[off+10:off+10+len(cname)], cname)
	// Remaining bytes up to sdesLen are already zero (END=0 + 32-bit padding).
	off += sdesLen

	// Sub-packet 3 (optional): append RFC 4585 WebRTC feedback when actively receiving media.
	if recvRecent >= 4 {
		if (fbRoll & 1) == 0 {
			// REMB (PT=206, FMT=15): 24B (6 words -> len=5)
			const rembLen = 24
			plain[off] = 0x8f // V=2, P=0, FMT=15
			plain[off+1] = srtcpPayloadTypePSFB
			binary.BigEndian.PutUint16(plain[off+2:off+4], rembLen/4-1)
			binary.BigEndian.PutUint32(plain[off+4:off+8], s.sendSSRC)
			// bytes 8..12 media SSRC = 0 per draft-alvestrand-rmcat-remb
			copy(plain[off+12:off+16], "REMB")
			// Num SSRC=1, BR Exp/Mantissa (~4-25 Mbps)
			plain[off+16] = 1
			plain[off+17] = 0x18
			plain[off+18] = byte(0x40 | (fbRoll & 0x3f))
			plain[off+19] = byte((fbRoll >> 8) & 0xff)
			binary.BigEndian.PutUint32(plain[off+20:off+24], s.recvSSRC)
			off += rembLen
		} else {
			// Transport-CC feedback (PT=205, FMT=15): 20..32B (5..8 words)
			fbWords := 5 + int((fbRoll>>4)%4)
			fbLen := fbWords * 4
			if off+fbLen <= len(plain) {
				plain[off] = 0x8f // V=2, P=0, FMT=15
				plain[off+1] = srtcpPayloadTypeRTPFB
				binary.BigEndian.PutUint16(plain[off+2:off+4], uint16(fbWords-1))
				binary.BigEndian.PutUint32(plain[off+4:off+8], s.sendSSRC)
				binary.BigEndian.PutUint32(plain[off+8:off+12], s.recvSSRC)
				binary.BigEndian.PutUint16(plain[off+12:off+14], uint16(recvHighSeq))
				binary.BigEndian.PutUint16(plain[off+14:off+16], uint16(min(recvRecent, 64)))
				off += fbLen
			}
		}
	}

	srtcpIdx := s.sendRTCPSeq.Add(1) & 0x7fffffff
	eIdx := srtcpEncryptFlag | srtcpIdx

	need := srtcpHeaderLen + off + srtpTagLen + srtcpTrailerLen
	if cap(dst) < need {
		dst = make([]byte, srtcpHeaderLen, need)
	} else {
		dst = dst[:srtcpHeaderLen]
	}
	dst[0] = firstByte
	dst[1] = ptByte
	binary.BigEndian.PutUint16(dst[2:4], sub1WordsMinus1)
	binary.BigEndian.PutUint32(dst[4:8], s.sendSSRC)

	var aad [srtcpHeaderLen + srtcpTrailerLen]byte
	copy(aad[0:8], dst[0:8])
	binary.BigEndian.PutUint32(aad[8:12], eIdx)

	nonce := buildSRTCPNonce(s.sendRTCPSalt, s.sendSSRC, srtcpIdx)
	dst = s.sendRTCPAEAD.Seal(dst, nonce[:], plain[:off], aad[:])
	dst = binary.BigEndian.AppendUint32(dst, eIdx)
	return dst, sentRecent > 0 || recvRecent > 0, nil
}

// OpenSRTCP authenticates and anti-replay checks an incoming RFC 7714 §11 SRTCP packet.
func (s *srtpSession) OpenSRTCP(packet []byte) error {
	if s.recvRTCPAEAD == nil {
		return errors.New("srtcp not enabled on session")
	}
	if !isSRTCPPacket(packet) {
		return errors.New("not an srtcp packet")
	}
	ssrc := srtcpSSRC(packet)
	if ssrc != s.recvSSRC {
		return errors.Errorf("unexpected srtcp ssrc %#x", ssrc)
	}
	trailerOff := len(packet) - srtcpTrailerLen
	eIdx := binary.BigEndian.Uint32(packet[trailerOff:])
	if (eIdx & srtcpEncryptFlag) == 0 {
		return errors.New("unencrypted srtcp packet")
	}
	srtcpIdx := eIdx & 0x7fffffff

	s.recvRTCPMu.Lock()
	defer s.recvRTCPMu.Unlock()

	if !s.recvRTCPReplay.check(uint64(srtcpIdx)) {
		return errors.New("srtcp replayed or stale packet")
	}
	var aad [srtcpHeaderLen + srtcpTrailerLen]byte
	copy(aad[0:8], packet[0:8])
	binary.BigEndian.PutUint32(aad[8:12], eIdx)

	nonce := buildSRTCPNonce(s.recvRTCPSalt, ssrc, srtcpIdx)
	var scratch [256]byte
	if _, err := s.recvRTCPAEAD.Open(scratch[:0], nonce[:], packet[srtcpHeaderLen:trailerOff], aad[:]); err != nil {
		return errors.WithStack(err)
	}
	s.recvRTCPReplay.accept(uint64(srtcpIdx))
	return nil
}

// estimateROC estimates the 32-bit rollover counter for an incoming 16-bit sequence number
// following RFC 3711 Appendix A. Returns false on impossible underflow below ROC 0.
func estimateROC(roc uint32, sL, seq uint16) (uint32, bool) {
	if sL < 0x8000 {
		if int(seq)-int(sL) > 0x8000 {
			if roc == 0 {
				return 0, false
			}
			return roc - 1, true
		}
		return roc, true
	}
	if int(sL)-int(seq) > 0x8000 {
		return roc + 1, true
	}
	return roc, true
}

// Open validates, anti-replay checks, and decrypts an RFC 7714 SRTP packet into dst.
func (s *srtpSession) Open(dst, packet []byte) ([]byte, error) {
	if !isSRTPPacket(packet) {
		return nil, errors.New("not an srtp packet")
	}
	hdrLen := srtpHeaderLen
	if (packet[0] & srtpExtBit) != 0 {
		if len(packet) < srtpHeaderLen+4 {
			return nil, errors.New("truncated srtp extension header")
		}
		extWords := int(binary.BigEndian.Uint16(packet[srtpHeaderLen+2 : srtpHeaderLen+4]))
		hdrLen = srtpHeaderLen + 4 + extWords*4
		if len(packet) < hdrLen+srtpTagLen+1 {
			return nil, errors.New("truncated srtp packet with extension")
		}
	}

	ssrc := srtpSSRC(packet)
	if ssrc != s.recvSSRC {
		return nil, errors.Errorf("unexpected ssrc %#x", ssrc)
	}
	seq := binary.BigEndian.Uint16(packet[2:4])

	s.recvMu.Lock()
	defer s.recvMu.Unlock()

	var v uint32
	if !s.initialized {
		v = 0
	} else {
		var ok bool
		v, ok = estimateROC(s.roc, s.sL, seq)
		if !ok {
			return nil, errors.New("srtp sequence underflow")
		}
	}
	idx := (uint64(v) << 16) | uint64(seq)
	if !s.replay.check(idx) {
		return nil, errors.New("srtp replayed or stale packet")
	}

	nonce := buildSRTPNonce(s.recvSalt, ssrc, v, seq)
	plain, err := s.recvAEAD.Open(dst[:0], nonce[:], packet[hdrLen:], packet[:hdrLen])
	if err != nil {
		return nil, errors.WithStack(err)
	}

	if (packet[0] & srtpPadBit) != 0 {
		if len(plain) == 0 {
			return nil, errors.New("empty padded srtp payload")
		}
		padLen := int(plain[len(plain)-1])
		if padLen == 0 || padLen >= len(plain) {
			return nil, errors.Errorf("invalid srtp pad length %d for payload %d", padLen, len(plain))
		}
		plain = plain[:len(plain)-padLen]
	}

	// Only advance receiver ROC and anti-replay state after GCM authentication passes.
	if !s.initialized {
		s.initialized = true
		s.roc = 0
		s.sL = seq
	} else if v > s.roc || (v == s.roc && seq > s.sL) {
		s.roc = v
		s.sL = seq
	}
	s.replay.accept(idx)
	s.recvSinceRTCP.Add(1)
	s.recvTotalPkts.Add(1)
	s.recvExtHighSeq.Store((s.roc << 16) | uint32(s.sL))
	return plain, nil
}

// srtpTransport implements Transport by exchanging binary-encoded messages inside
// RFC 7714 WebRTC SRTP packets directly over a shared Mux UDP socket.
type srtpTransport struct {
	session    *srtpSession
	sock       *demuxSocket
	binding    *demuxBinding
	recvCh     chan udpPacket
	remoteAddr atomic.Pointer[net.UDPAddr]
	done       chan struct{}
	closeOnce  sync.Once
	stopWatch  func() bool

	// Reusable scratch buffers: Send runs on Port.handleOutput and Receive on Router.handleTraffic.
	plainBuf []byte
	encBuf   []byte
	decBuf   []byte
}

// exchangeLegacySRTPHandshake exchanges the fixed 8-byte ["GS03"][4B recvSSRC] header
// for backward compatibility with /goose/0.3.0 peers.
func exchangeLegacySRTPHandshake(s HandshakeStream, localRecvSSRC uint32) (uint32, error) {
	if err := s.SetDeadline(time.Now().Add(srtpHandshakeTimeout)); err != nil {
		return 0, errors.WithStack(err)
	}
	defer func() {
		_ = s.SetDeadline(time.Time{})
	}()

	var out [legacySRTPHandshakeLen]byte
	copy(out[:4], legacySRTPHandshakeMagic)
	binary.BigEndian.PutUint32(out[4:8], localRecvSSRC)
	if _, err := s.Write(out[:]); err != nil {
		return 0, errors.WithStack(err)
	}

	var in [legacySRTPHandshakeLen]byte
	if _, err := io.ReadFull(s, in[:]); err != nil {
		return 0, errors.WithStack(err)
	}
	if string(in[:4]) != legacySRTPHandshakeMagic {
		return 0, errors.Errorf("invalid legacy srtp handshake magic %q", in[:4])
	}
	remoteSSRC := binary.BigEndian.Uint32(in[4:8])
	if remoteSSRC == 0 {
		return 0, errors.New("peer sent zero srtp ssrc")
	}
	return remoteSSRC, nil
}

// exchangeMuxHandshake exchanges a length-prefixed JSON capability handshake over
// /goose/udpmux and returns the peer's session ID and intersected SRTP features.
func exchangeMuxHandshake(s HandshakeStream, localRecvSSRC uint32) (uint32, srtpFeatures, error) {
	if err := s.SetDeadline(time.Now().Add(srtpHandshakeTimeout)); err != nil {
		return 0, srtpFeatures{}, errors.WithStack(err)
	}
	defer func() {
		_ = s.SetDeadline(time.Time{})
	}()

	local := muxHandshake{
		Protocol: srtpProtocolBindingName,
		Session:  localRecvSSRC,
		Features: []string{srtpFeaturePad, srtpFeatureExt, srtpFeatureRTCP},
	}
	rawOut, err := json.Marshal(local)
	if err != nil {
		return 0, srtpFeatures{}, errors.WithStack(err)
	}
	frame := make([]byte, 2+len(rawOut))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(rawOut)))
	copy(frame[2:], rawOut)
	if _, err := s.Write(frame); err != nil {
		return 0, srtpFeatures{}, errors.WithStack(err)
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(s, lenBuf[:]); err != nil {
		return 0, srtpFeatures{}, errors.WithStack(err)
	}
	inLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if inLen == 0 || inLen > maxMuxHandshakeLen {
		return 0, srtpFeatures{}, errors.Errorf("invalid udpmux handshake length %d", inLen)
	}
	rawIn := make([]byte, inLen)
	if _, err := io.ReadFull(s, rawIn); err != nil {
		return 0, srtpFeatures{}, errors.WithStack(err)
	}
	var peer muxHandshake
	if err := json.Unmarshal(rawIn, &peer); err != nil {
		return 0, srtpFeatures{}, errors.Wrap(err, "decode udpmux handshake")
	}
	if peer.Protocol != srtpProtocolBindingName {
		return 0, srtpFeatures{}, errors.Errorf("unsupported udpmux protocol %q", peer.Protocol)
	}
	if peer.Session == 0 {
		return 0, srtpFeatures{}, errors.New("peer sent zero udpmux session id")
	}

	var feats srtpFeatures
	for _, f := range peer.Features {
		switch f {
		case srtpFeaturePad:
			feats.pad = true
		case srtpFeatureExt:
			feats.ext = true
		case srtpFeatureRTCP:
			feats.rtcp = true
		}
	}
	return peer.Session, feats, nil
}

// newSRTPTransport negotiates an SRTP session over cfg.Stream and binds its receive SSRC to mux.
func newSRTPTransport(mux *Mux, cfg SessionConfig, isInitiator bool) (*srtpTransport, error) {
	if mux == nil {
		return nil, errors.New("udp mux not initialized")
	}
	if cfg.Stream == nil {
		return nil, errors.New("udpmux handshake stream is nil")
	}
	remoteUDP, ok := cfg.RemoteAddr.(*net.UDPAddr)
	if !ok {
		return nil, errors.Errorf("remote addr is not udp: %T", cfg.RemoteAddr)
	}
	sock := mux.socketFor(cfg.LocalAddr)
	if sock == nil {
		return nil, errors.Errorf("no demux socket found for local addr %s", cfg.LocalAddr)
	}

	binding := sock.binding(srtpProtocolBindingName, srtpProtocol{})
	done := make(chan struct{})
	sink := &peerSink{
		recvCh: make(chan udpPacket, udpPeerRecvQueueSize),
		done:   done,
	}
	// Register our receive SSRC before sending the handshake so early packets are not lost.
	localSSRC, err := binding.registerSession(sink)
	if err != nil {
		close(done)
		return nil, err
	}

	var (
		remoteSSRC uint32
		features   srtpFeatures
	)
	if cfg.Legacy {
		remoteSSRC, err = exchangeLegacySRTPHandshake(cfg.Stream, localSSRC)
	} else {
		remoteSSRC, features, err = exchangeMuxHandshake(cfg.Stream, localSSRC)
	}
	if err != nil {
		binding.unregisterSession(localSSRC)
		close(done)
		return nil, err
	}

	session, err := newSRTPSession(cfg.TLSState, isInitiator, localSSRC, remoteSSRC, features)
	if err != nil {
		binding.unregisterSession(localSSRC)
		close(done)
		return nil, err
	}

	return newSRTPTransportWithSession(sock, binding, sink, session, remoteUDP, cfg.Context), nil
}

func newSRTPTransportWithSession(
	sock *demuxSocket,
	binding *demuxBinding,
	sink *peerSink,
	session *srtpSession,
	remoteUDP *net.UDPAddr,
	ctx context.Context,
) *srtpTransport {
	t := &srtpTransport{
		session:  session,
		sock:     sock,
		binding:  binding,
		recvCh:   sink.recvCh,
		done:     sink.done,
		plainBuf: make([]byte, 0, udpReadBufSize),
		encBuf:   make([]byte, 0, udpReadBufSize),
		decBuf:   make([]byte, 0, udpReadBufSize),
	}
	addrCopy := *remoteUDP
	t.remoteAddr.Store(&addrCopy)
	if ctx != nil {
		// Tear down the SRTP session automatically when the control connection closes.
		t.stopWatch = context.AfterFunc(ctx, t.shutdown)
	}
	if session.features.rtcp && session.sendRTCPAEAD != nil {
		go t.rtcpLoop()
	}
	return t
}

// rtcpLoop emits periodic RFC 3550 / RFC 7714 encrypted compound SRTCP reports using
// per-session randomized active (~1.0-2.5s) and idle (~3.5-7.5s) cadences with smooth
// triangular RFC 3550 [0.5, 1.5] jitter rather than a fixed uniform boxcar.
func (t *srtpTransport) rtcpLoop() {
	var rawSeed [12]byte
	_, _ = rand.Read(rawSeed[:])
	rng := binary.BigEndian.Uint64(rawSeed[0:8])
	nextU64 := func() uint64 {
		if rng == 0 {
			rng = 0x9e3779b97f4a7c15
		}
		rng ^= rng >> 12
		rng ^= rng << 25
		rng ^= rng >> 27
		return rng * 2685821657736338717
	}
	// Each endpoint picks its own base active (1.0..1.9s) and idle (4.0..6.0s) interval
	// so server and client never exhibit identical timer means.
	activeBaseMs := 1000 + int64(binary.BigEndian.Uint16(rawSeed[8:10])%900)
	idleBaseMs := 4000 + int64(binary.BigEndian.Uint16(rawSeed[10:12])%2000)

	nextDelay := func(active bool) time.Duration {
		base := idleBaseMs
		if active {
			base = activeBaseMs
		}
		// Triangular distribution in [0.5, 1.5] (average of two independent draws).
		u1 := int64(nextU64() % 1001) // 0..1000
		u2 := int64(nextU64() % 1001) // 0..1000
		factorPermille := 500 + (u1+u2)/2
		return time.Duration(base*factorPermille/1000) * time.Millisecond
	}

	buf := make([]byte, 0, 256)
	timer := time.NewTimer(nextDelay(false))
	defer timer.Stop()

	for {
		select {
		case <-t.done:
			return
		case <-timer.C:
			active := false
			if dstAddr := t.remoteAddr.Load(); dstAddr != nil {
				if pkt, wasActive, err := t.session.SealSRTCP(buf); err == nil {
					active = wasActive
					_, _ = t.sock.writeToUDP(pkt, dstAddr)
					buf = pkt[:0]
				}
			}
			timer.Reset(nextDelay(active))
		}
	}
}

func (t *srtpTransport) Protocol() string {
	return srtpProtocolBindingName
}

func (t *srtpTransport) Send(msg *message.Message) error {
	dstAddr := t.remoteAddr.Load()
	if dstAddr == nil {
		return errors.New("srtp peer has no remote udp address")
	}
	plain, err := msg.EncodeBinary(t.plainBuf)
	if err != nil {
		return err
	}
	t.plainBuf = plain[:0]

	wirePkt, err := t.session.Seal(t.encBuf, plain)
	if err != nil {
		return err
	}
	t.encBuf = wirePkt[:0]

	if _, err := t.sock.writeToUDP(wirePkt, dstAddr); err != nil {
		return errors.WithStack(err)
	}
	return nil
}

func (t *srtpTransport) updateRemoteAddr(addr *net.UDPAddr) {
	if addr == nil {
		return
	}
	if cur := t.remoteAddr.Load(); cur == nil || !cur.IP.Equal(addr.IP) || cur.Port != addr.Port {
		addrCopy := *addr
		t.remoteAddr.Store(&addrCopy)
	}
}

func (t *srtpTransport) Receive(msg *message.Message) error {
	for {
		select {
		case <-t.done:
			return io.EOF
		case pkt := <-t.recvCh:
			raw := (*pkt.buf)[:pkt.n]
			if isSRTCPPacket(raw) {
				err := t.session.OpenSRTCP(raw)
				t.sock.putBuf(pkt.buf)
				if err == nil {
					t.updateRemoteAddr(pkt.addr)
				}
				continue
			}

			plain, err := t.session.Open(t.decBuf, raw)
			t.sock.putBuf(pkt.buf)
			if err != nil {
				// Ignore spoofed, replayed, or stray hole-punch UDP packets.
				continue
			}
			t.decBuf = plain[:0]
			// Follow NAT port rebinding once the packet has been authenticated.
			t.updateRemoteAddr(pkt.addr)
			if err := msg.DecodeBinary(plain); err != nil {
				continue
			}
			return nil
		}
	}
}

func (t *srtpTransport) RemoteIP() net.IP {
	if addr := t.remoteAddr.Load(); addr != nil {
		return addr.IP
	}
	return nil
}

func (t *srtpTransport) shutdown() {
	t.closeOnce.Do(func() {
		t.binding.unregisterSession(t.session.recvSSRC)
		close(t.done)
	})
}

func (t *srtpTransport) Close() error {
	if t.stopWatch != nil {
		t.stopWatch()
	}
	t.shutdown()
	return nil
}

var _ Transport = (*srtpTransport)(nil)
