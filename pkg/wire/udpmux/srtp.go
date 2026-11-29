package udpmux

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nickjfree/goose/pkg/message"
	"github.com/pkg/errors"
)

const (
	// RFC 3550 RTP v2 header (V=2, P=0, X=0, CC=0) and dynamic video payload type 96
	// (standard for WebRTC H.264/VP8/VP9 media). Byte 0 (0x80) with PT 96 (0x60/0xE0)
	// never collides with QUIC v1/v2 long headers (0xC0..0xFF), short headers
	// (0x40..0x7F), or Version Negotiation packets (bytes 1..4 == 0).
	srtpVersionByte  = 0x80
	srtpPayloadType  = 96
	srtpMarkerBit    = 0x80
	srtpHeaderLen    = 12
	srtpTagLen       = 16
	srtpMinPacketLen  = srtpHeaderLen + srtpTagLen + 1 // header + GCM tag + >=1B payload
	srtpClockHz       = 90000                          // standard 90 kHz RTP video clock
	srtpFrameRate     = 60                             // 60 fps video pacing (1500 ticks / 16.67ms per frame)
	srtpFrameTicks    = srtpClockHz / srtpFrameRate
	srtpFrameInterval = time.Second / srtpFrameRate

	// RFC 7714 AEAD_AES_128_GCM key/salt sizes (per direction) and TLS exporter label.
	srtpKeyLen        = 16
	srtpSaltLen       = 12
	srtpExporterLabel = "EXPORTER-goose-srtp-v1"

	// 8-byte SRTP session handshake exchanged over the authenticated control stream:
	// [4B magic "GS03"][4B big-endian receiver SSRC]
	srtpProtocolBindingName = "srtp"
	srtpHandshakeMagic      = "GS03"
	srtpHandshakeLen        = 8
	srtpHandshakeTimeout    = 10 * time.Second

	// 48-bit SRTP packet index ceiling (RFC 3711 / RFC 7714).
	maxSRTPPacketIndex = (uint64(1) << 48) - 1

	// 1024-packet sliding anti-replay window tolerates ~16 ms of reordering at 500 Mbps.
	replayWindowWords = 16
	replayWindowSize  = replayWindowWords * 64
)

// srtpProtocol registers WebRTC SRTP packet matching with demuxSocket.
type srtpProtocol struct{}

func (srtpProtocol) Match(b []byte) (uint32, bool) {
	if !isSRTPPacket(b) {
		return 0, false
	}
	return srtpSSRC(b), true
}

// isSRTPPacket returns true if b starts with a Goose WebRTC SRTP header.
func isSRTPPacket(b []byte) bool {
	return len(b) >= srtpMinPacketLen &&
		b[0] == srtpVersionByte &&
		(b[1]&0x7f) == srtpPayloadType
}

// srtpSSRC extracts the 32-bit RTP Synchronization Source (session ID) from an SRTP header.
func srtpSSRC(b []byte) uint32 {
	return binary.BigEndian.Uint32(b[8:12])
}

// replayWindow implements a 1024-bit sliding anti-replay window over 48-bit packet indices.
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
// WebRTC SRTP packets using keys exported from the authenticated control TLS session.
type srtpSession struct {
	sendMu      sync.Mutex
	sendAEAD    cipher.AEAD
	sendSalt    [srtpSaltLen]byte
	sendSSRC    uint32
	sendSeq     uint64
	epoch       time.Time
	tsOffset    uint32 // RFC 3550 §5.1 random initial 32-bit RTP timestamp offset
	sendStarted bool
	lastFrame   uint64
	frameEnded  bool

	recvAEAD    cipher.AEAD
	recvSalt    [srtpSaltLen]byte
	recvSSRC    uint32
	recvMu      sync.Mutex
	initialized bool
	roc         uint32 // 32-bit rollover counter (upper bits of 48-bit packet index)
	sL          uint16 // highest authenticated 16-bit sequence number seen in current ROC
	replay      replayWindow
}

// newSRTPSession derives directional AES-128-GCM keys and salts from tlsState
// via RFC 5705/8446 ExportKeyingMaterial so both directions never share a key/nonce space.
func newSRTPSession(tlsState tls.ConnectionState, isInitiator bool, localRecvSSRC, remoteRecvSSRC uint32) (*srtpSession, error) {
	material, err := tlsState.ExportKeyingMaterial(srtpExporterLabel, nil, 2*(srtpKeyLen+srtpSaltLen))
	if err != nil {
		return nil, errors.Wrap(err, "export srtp keying material")
	}

	c2sKey := material[0:srtpKeyLen]
	c2sSalt := material[srtpKeyLen : srtpKeyLen+srtpSaltLen]
	s2cKey := material[srtpKeyLen+srtpSaltLen : 2*srtpKeyLen+srtpSaltLen]
	s2cSalt := material[2*srtpKeyLen+srtpSaltLen : 2*(srtpKeyLen+srtpSaltLen)]

	sendKey, sendSalt := s2cKey, s2cSalt
	recvKey, recvSalt := c2sKey, c2sSalt
	if isInitiator {
		sendKey, sendSalt = c2sKey, c2sSalt
		recvKey, recvSalt = s2cKey, s2cSalt
	}

	return newSRTPSessionFromKeys(sendKey, sendSalt, recvKey, recvSalt, localRecvSSRC, remoteRecvSSRC)
}

func newSRTPSessionFromKeys(sendKey, sendSalt, recvKey, recvSalt []byte, localRecvSSRC, remoteRecvSSRC uint32) (*srtpSession, error) {
	sendBlock, err := aes.NewCipher(sendKey)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	sendAEAD, err := cipher.NewGCM(sendBlock)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	recvBlock, err := aes.NewCipher(recvKey)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	recvAEAD, err := cipher.NewGCM(recvBlock)
	if err != nil {
		return nil, errors.WithStack(err)
	}

	// RFC 3550 §5.1: randomize initial sequence number and 32-bit timestamp offset.
	// Keep the initial sequence number in [1, 0x7FFF] so ROC stays 0 across early
	// packet reordering before the first 16-bit rollover.
	var initRand [6]byte
	if _, err := rand.Read(initRand[:]); err != nil {
		return nil, errors.WithStack(err)
	}
	initSeq := uint64(binary.BigEndian.Uint16(initRand[0:2]) & 0x7fff)
	tsOffset := binary.BigEndian.Uint32(initRand[2:6])

	s := &srtpSession{
		sendAEAD: sendAEAD,
		sendSSRC: remoteRecvSSRC,
		sendSeq:  initSeq,
		epoch:    time.Now(),
		tsOffset: tsOffset,
		recvAEAD: recvAEAD,
		recvSSRC: localRecvSSRC,
	}
	copy(s.sendSalt[:], sendSalt)
	copy(s.recvSalt[:], recvSalt)
	return s, nil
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

// nextFrameHeader produces a frame-quantized 90 kHz RTP timestamp (60 fps, 1500 ticks/frame)
// and RFC 3550 marker bit without buffering or adding send latency.
// Caller must hold s.sendMu.
func (s *srtpSession) nextFrameHeader(now time.Time, payloadLen int) (uint32, bool) {
	elapsed := now.Sub(s.epoch)
	if elapsed < 0 {
		elapsed = 0
	}
	f := uint64(elapsed / srtpFrameInterval)

	if !s.sendStarted {
		s.sendStarted = true
		s.lastFrame = f
		if payloadLen < 900 {
			s.frameEnded = true
			return s.tsOffset + uint32(f)*srtpFrameTicks, true
		}
		return s.tsOffset + uint32(f)*srtpFrameTicks, false
	}

	if f > s.lastFrame {
		gap := f - s.lastFrame
		// Continuous traffic crossing a frame boundary: emit this packet as the
		// closing M=1 packet of the previous frame so all packets in a frame share
		// one timestamp and end cleanly with M=1.
		if !s.frameEnded && gap <= 2 {
			s.frameEnded = true
			return s.tsOffset + uint32(s.lastFrame)*srtpFrameTicks, true
		}
		s.lastFrame = f
		if gap > 2 && payloadLen < 900 {
			s.frameEnded = true
			return s.tsOffset + uint32(f)*srtpFrameTicks, true
		}
		s.frameEnded = false
		return s.tsOffset + uint32(f)*srtpFrameTicks, false
	}

	if s.frameEnded {
		// A new burst began inside the same 16.67ms window after an isolated M=1
		// packet; advance once so M=1 remains strictly the last packet of its timestamp.
		s.lastFrame++
		s.frameEnded = false
	}
	return s.tsOffset + uint32(s.lastFrame)*srtpFrameTicks, false
}

// Seal frames plaintext as an RFC 7714 AEAD_AES_128_GCM SRTP packet into dst.
func (s *srtpSession) Seal(dst, plaintext []byte) ([]byte, error) {
	s.sendMu.Lock()
	s.sendSeq++
	idx := s.sendSeq
	if idx > maxSRTPPacketIndex {
		s.sendMu.Unlock()
		return nil, errors.New("srtp packet index exhausted")
	}
	ts, marker := s.nextFrameHeader(time.Now(), len(plaintext))
	s.sendMu.Unlock()

	seq := uint16(idx)
	roc := uint32(idx >> 16)
	need := srtpHeaderLen + len(plaintext) + srtpTagLen
	if cap(dst) < need {
		dst = make([]byte, srtpHeaderLen, need)
	} else {
		dst = dst[:srtpHeaderLen]
	}

	ptByte := byte(srtpPayloadType)
	if marker {
		ptByte |= srtpMarkerBit
	}

	dst[0] = srtpVersionByte
	dst[1] = ptByte
	binary.BigEndian.PutUint16(dst[2:4], seq)
	binary.BigEndian.PutUint32(dst[4:8], ts)
	binary.BigEndian.PutUint32(dst[8:12], s.sendSSRC)

	nonce := buildSRTPNonce(s.sendSalt, s.sendSSRC, roc, seq)
	// Authenticate the 12-byte RTP header as AAD (RFC 7714 §10).
	return s.sendAEAD.Seal(dst, nonce[:], plaintext, dst[:srtpHeaderLen]), nil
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
	plain, err := s.recvAEAD.Open(dst[:0], nonce[:], packet[srtpHeaderLen:], packet[:srtpHeaderLen])
	if err != nil {
		return nil, errors.WithStack(err)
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

// exchangeSRTPHandshake exchanges the 8-byte [magic "GS03"][4B recvSSRC] header over
// the authenticated control stream so both peers know which SSRC to target.
func exchangeSRTPHandshake(s HandshakeStream, localRecvSSRC uint32) (uint32, error) {
	if err := s.SetDeadline(time.Now().Add(srtpHandshakeTimeout)); err != nil {
		return 0, errors.WithStack(err)
	}
	defer func() {
		_ = s.SetDeadline(time.Time{})
	}()

	var out [srtpHandshakeLen]byte
	copy(out[:4], srtpHandshakeMagic)
	binary.BigEndian.PutUint32(out[4:8], localRecvSSRC)
	if _, err := s.Write(out[:]); err != nil {
		return 0, errors.WithStack(err)
	}

	var in [srtpHandshakeLen]byte
	if _, err := io.ReadFull(s, in[:]); err != nil {
		return 0, errors.WithStack(err)
	}
	if string(in[:4]) != srtpHandshakeMagic {
		return 0, errors.Errorf("invalid srtp handshake magic %q", in[:4])
	}
	remoteSSRC := binary.BigEndian.Uint32(in[4:8])
	if remoteSSRC == 0 {
		return 0, errors.New("peer sent zero srtp ssrc")
	}
	return remoteSSRC, nil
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

	remoteSSRC, err := exchangeSRTPHandshake(cfg.Stream, localSSRC)
	if err != nil {
		binding.unregisterSession(localSSRC)
		close(done)
		return nil, err
	}

	session, err := newSRTPSession(cfg.TLSState, isInitiator, localSSRC, remoteSSRC)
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
	return t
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

func (t *srtpTransport) Receive(msg *message.Message) error {
	for {
		select {
		case <-t.done:
			return io.EOF
		case pkt := <-t.recvCh:
			plain, err := t.session.Open(t.decBuf, (*pkt.buf)[:pkt.n])
			t.sock.putBuf(pkt.buf)
			if err != nil {
				// Ignore spoofed, replayed, or stray hole-punch UDP packets.
				continue
			}
			t.decBuf = plain[:0]
			// Follow NAT port rebinding once the packet has been authenticated.
			if pkt.addr != nil {
				if cur := t.remoteAddr.Load(); cur == nil || !cur.IP.Equal(pkt.addr.IP) || cur.Port != pkt.addr.Port {
					addrCopy := *pkt.addr
					t.remoteAddr.Store(&addrCopy)
				}
			}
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
