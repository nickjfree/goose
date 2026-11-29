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
	srtpMaxUDPPayload = 1386                           // keeps outer IPv4 <= 1414B (safe for mobile/VPC/PPPoE)
	srtpClockHz       = 90000                          // standard 90 kHz RTP video clock
	srtpFrameRate     = 60                             // nominal 60 fps pacing (~1500 ticks / 16.67ms per frame)
	srtpFrameTicks    = srtpClockHz / srtpFrameRate
	srtpFrameInterval = time.Second / srtpFrameRate
	srtpTSJitterMax   = 220 // +/-2.44ms natural camera/encoder capture jitter at 90 kHz

	// RFC 3550 / RFC 7714 §11 encrypted SRTCP Sender/Receiver Reports (PT=200/201).
	srtcpHeaderLen       = 8
	srtcpTrailerLen      = 4
	srtcpMinPacketLen    = srtcpHeaderLen + srtpTagLen + srtcpTrailerLen
	srtcpPayloadTypeSR   = 200 // 0xC8
	srtcpPayloadTypeRR   = 201 // 0xC9
	srtcpEncryptFlag     = uint32(0x80000000)
	srtcpIntervalMin     = 2000 * time.Millisecond
	srtcpIntervalRangeMs = 2500 // 2.0s .. 4.5s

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
	sendPkts    uint32
	sendOctets  uint32
	epoch       time.Time
	tsOffset    uint32 // RFC 3550 §5.1 random initial 32-bit RTP timestamp offset
	lastTS      uint32
	sendStarted bool
	lastFrame   uint64
	frameEnded  bool
	prngState   uint64 // fast per-session xorshift64* for capture jitter & RTP padding
	padBuf      []byte // reusable scratch buffer for RFC 3550 padding

	sendRTCPAEAD cipher.AEAD
	sendRTCPSalt [srtpSaltLen]byte
	sendRTCPSeq  atomic.Uint32

	recvAEAD    cipher.AEAD
	recvSalt    [srtpSaltLen]byte
	recvSSRC    uint32
	recvMu      sync.Mutex
	initialized bool
	roc         uint32 // 32-bit rollover counter (upper bits of 48-bit packet index)
	sL          uint16 // highest authenticated 16-bit sequence number seen in current ROC
	replay      replayWindow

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

	// RFC 3550 §5.1: randomize initial sequence number, 32-bit timestamp offset, and PRNG seed.
	// Keep the initial sequence number in [0, 0x7FFF] (first packet in [1, 0x8000]) so ROC
	// remains 0 across early reordering before the first 16-bit sequence rollover.
	var initRand [14]byte
	if _, err := rand.Read(initRand[:]); err != nil {
		return nil, errors.WithStack(err)
	}
	initSeq := uint64(binary.BigEndian.Uint16(initRand[0:2]) & 0x7fff)
	tsOffset := binary.BigEndian.Uint32(initRand[2:6])
	prngSeed := binary.BigEndian.Uint64(initRand[6:14])
	if prngSeed == 0 {
		prngSeed = 1
	}

	s := &srtpSession{
		sendAEAD:  sendAEAD,
		sendSSRC:  remoteRecvSSRC,
		sendSeq:   initSeq,
		epoch:     time.Now(),
		tsOffset:  tsOffset,
		prngState: prngSeed,
		padBuf:    make([]byte, 0, udpReadBufSize),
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

// jitteredFrameTS computes a 90 kHz timestamp for frame f with realistic +/-2.44ms
// camera/encoder capture jitter while preserving monotonicity across frames.
// Caller must hold s.sendMu.
func (s *srtpSession) jitteredFrameTS(f uint64) uint32 {
	nominal := s.tsOffset + uint32(f)*srtpFrameTicks
	jitter := int32(s.nextRand()%(2*srtpTSJitterMax+1)) - srtpTSJitterMax
	ts := uint32(int64(nominal) + int64(jitter))
	if s.sendStarted {
		// Ensure every new frame advances strictly past the previous frame's timestamp.
		if int32(ts-s.lastTS) < 600 {
			ts = s.lastTS + 600 + uint32(s.nextRand()%300)
		}
	}
	s.lastTS = ts
	return ts
}

// nextFrameHeader produces a frame-quantized 90 kHz RTP timestamp (~60 fps with natural
// capture jitter) and RFC 3550 marker bit without buffering or adding send latency.
// Caller must hold s.sendMu.
func (s *srtpSession) nextFrameHeader(now time.Time, payloadLen int) (uint32, bool) {
	elapsed := now.Sub(s.epoch)
	if elapsed < 0 {
		elapsed = 0
	}
	f := uint64(elapsed / srtpFrameInterval)

	if !s.sendStarted {
		ts := s.jitteredFrameTS(f)
		s.sendStarted = true
		s.lastFrame = f
		if payloadLen < 900 {
			s.frameEnded = true
			return ts, true
		}
		return ts, false
	}

	if f > s.lastFrame {
		gap := f - s.lastFrame
		// Continuous traffic crossing a frame boundary: emit this packet as the
		// closing M=1 packet of the previous frame so all packets in a frame share
		// one timestamp and end cleanly with M=1.
		if !s.frameEnded && gap <= 2 {
			s.frameEnded = true
			return s.lastTS, true
		}
		s.lastFrame = f
		ts := s.jitteredFrameTS(f)
		if gap > 2 && payloadLen < 900 {
			s.frameEnded = true
			return ts, true
		}
		s.frameEnded = false
		return ts, false
	}

	if s.frameEnded {
		// A new burst began inside the same 16.67ms window after an isolated M=1
		// packet; advance once so M=1 remains strictly the last packet of its timestamp.
		s.lastFrame++
		s.frameEnded = false
		return s.jitteredFrameTS(s.lastFrame), false
	}
	return s.lastTS, false
}

// choosePaddingLen picks a per-packet RFC 3550 padding length (0..255) that hides exact
// inner IPv4 packet sizes (TCP ACKs, pings, routing chunks) and breaks cross-hop length
// correlation while staying within srtpMaxUDPPayload.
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
		// Lift tiny packets (e.g. 40B TCP ACKs, 84B pings) into a realistic media range.
		target := 120 + int(s.nextRand()%141) // [120, 260]
		if target <= plainLen {
			pad = 1 + int(s.nextRand()%48)
		} else {
			pad = target - plainLen
		}
	case plainLen <= 1280:
		pad = 1 + int(s.nextRand()%48)
	default:
		// Mix P=0 and P=1 on near-MTU segments while smearing exact MTU spikes.
		pad = int(s.nextRand() % 25)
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

// SealSRTCP builds an RFC 7714 §11 encrypted SRTCP Sender Report (PT=200) or Receiver
// Report (PT=201) carrying the session's current media statistics.
func (s *srtpSession) SealSRTCP(dst []byte) ([]byte, error) {
	if s.sendRTCPAEAD == nil {
		return nil, errors.New("srtcp not enabled on session")
	}
	now := time.Now()
	s.sendMu.Lock()
	pkts := s.sendPkts
	octets := s.sendOctets
	rtpTS := s.lastTS
	if !s.sendStarted {
		rtpTS = s.tsOffset
	}
	// Vary between Sender Report (with 0 or 1 report block) and Receiver Report
	// so SRTCP lengths look natural on the wire (52B..80B).
	mode := s.nextRand() % 3
	s.sendMu.Unlock()

	var (
		firstByte byte
		ptByte    byte
		bodyLen   int
	)
	switch mode {
	case 0:
		// Sender Report, RC=0: 8B header + 20B sender info = 28B (7 words -> len field = 6)
		firstByte = 0x80
		ptByte = srtcpPayloadTypeSR
		bodyLen = 20
	case 1:
		// Sender Report, RC=1: 8B header + 20B sender info + 24B report block = 52B
		firstByte = 0x81
		ptByte = srtcpPayloadTypeSR
		bodyLen = 44
	default:
		// Receiver Report, RC=1: 8B header + 24B report block = 32B
		firstByte = 0x81
		ptByte = srtcpPayloadTypeRR
		bodyLen = 24
	}

	var body [44]byte
	if ptByte == srtcpPayloadTypeSR {
		// NTP timestamp (seconds since 1900 + fractional seconds)
		const ntpUnixOffset = 2208988800
		ntpSec := uint32(now.Unix() + ntpUnixOffset)
		ntpFrac := uint32((uint64(now.Nanosecond()) << 32) / uint64(time.Second))
		binary.BigEndian.PutUint32(body[0:4], ntpSec)
		binary.BigEndian.PutUint32(body[4:8], ntpFrac)
		binary.BigEndian.PutUint32(body[8:12], rtpTS)
		binary.BigEndian.PutUint32(body[12:16], pkts)
		binary.BigEndian.PutUint32(body[16:20], octets)
		if bodyLen == 44 {
			binary.BigEndian.PutUint32(body[20:24], s.recvSSRC)
		}
	} else {
		binary.BigEndian.PutUint32(body[0:4], s.recvSSRC)
	}

	srtcpIdx := s.sendRTCPSeq.Add(1) & 0x7fffffff
	eIdx := srtcpEncryptFlag | srtcpIdx
	rtcpWordsMinus1 := uint16((srtcpHeaderLen+bodyLen)/4 - 1)

	need := srtcpHeaderLen + bodyLen + srtpTagLen + srtcpTrailerLen
	if cap(dst) < need {
		dst = make([]byte, srtcpHeaderLen, need)
	} else {
		dst = dst[:srtcpHeaderLen]
	}
	dst[0] = firstByte
	dst[1] = ptByte
	binary.BigEndian.PutUint16(dst[2:4], rtcpWordsMinus1)
	binary.BigEndian.PutUint32(dst[4:8], s.sendSSRC)

	var aad [srtcpHeaderLen + srtcpTrailerLen]byte
	copy(aad[0:8], dst[0:8])
	binary.BigEndian.PutUint32(aad[8:12], eIdx)

	nonce := buildSRTCPNonce(s.sendRTCPSalt, s.sendSSRC, srtcpIdx)
	dst = s.sendRTCPAEAD.Seal(dst, nonce[:], body[:bodyLen], aad[:])
	dst = binary.BigEndian.AppendUint32(dst, eIdx)
	return dst, nil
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
	var scratch [128]byte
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

// rtcpLoop emits periodic RFC 7714 encrypted SRTCP reports with jittered 2.0-4.5s intervals
// so the UDP flow carries authentic RTP+RTCP media signaling (rtcp-mux).
func (t *srtpTransport) rtcpLoop() {
	var rawSeed [8]byte
	_, _ = rand.Read(rawSeed[:])
	rng := binary.BigEndian.Uint64(rawSeed[:])
	nextDelay := func() time.Duration {
		if rng == 0 {
			rng = 0x9e3779b97f4a7c15
		}
		rng ^= rng >> 12
		rng ^= rng << 25
		rng ^= rng >> 27
		ms := (rng * 2685821657736338717) % srtcpIntervalRangeMs
		return srtcpIntervalMin + time.Duration(ms)*time.Millisecond
	}

	buf := make([]byte, 0, 128)
	timer := time.NewTimer(nextDelay())
	defer timer.Stop()

	for {
		select {
		case <-t.done:
			return
		case <-timer.C:
			if dstAddr := t.remoteAddr.Load(); dstAddr != nil {
				if pkt, err := t.session.SealSRTCP(buf); err == nil {
					_, _ = t.sock.writeToUDP(pkt, dstAddr)
					buf = pkt[:0]
				}
			}
			timer.Reset(nextDelay())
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
