// Package udpmux multiplexes direct-UDP data-plane transports onto a shared UDP
// socket alongside a primary net.PacketConn consumer (such as quic-go).
//
// Callers interact only with Mux (ListenUDP, Dial, Accept), SessionConfig, and
// Transport; concrete wire protocols, framing, and socket demuxing remain internal.
package udpmux

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nickjfree/goose/pkg/message"
	"github.com/pkg/errors"
)

const (
	// OS UDP socket buffer target (8 MB). Best-effort; OS caps to net.core.{r,w}mem_max.
	udpSocketBufferSize = 8 * 1024 * 1024
	// Receive buffer size per pooled UDP packet (covers full 1500B Ethernet MTU + headers).
	udpReadBufSize = 2048
	// Per-peer direct-UDP receive queue and primary control-plane queue capacities.
	udpPeerRecvQueueSize = 1024
	primaryRecvQueueSize = 1024
)

// Transport frames, encrypts, and exchanges Goose wire messages for a single peer.
type Transport interface {
	Protocol() string
	Send(msg *message.Message) error
	Receive(msg *message.Message) error
	RemoteIP() net.IP
	Close() error
}

// HandshakeStream is an authenticated bidirectional stream (such as a libp2p
// QUIC stream) used to negotiate direct-UDP session parameters.
type HandshakeStream interface {
	io.ReadWriter
	SetDeadline(t time.Time) error
}

// SessionConfig holds the authenticated control-channel parameters required to
// establish a multiplexed direct-UDP transport over a shared Mux socket.
type SessionConfig struct {
	// Context controls the lifetime of the transport; cancelling it tears down the session.
	Context context.Context
	// Stream carries the direct-UDP session handshake over the control channel.
	Stream HandshakeStream
	// TLSState provides RFC 5705/8446 keying material via ExportKeyingMaterial.
	TLSState tls.ConnectionState
	// LocalAddr selects the shared UDP socket managed by Mux.
	LocalAddr net.Addr
	// RemoteAddr is the initial peer *net.UDPAddr.
	RemoteAddr net.Addr
	// Legacy uses the original fixed 8-byte /goose/0.3.0 handshake for backward
	// compatibility with older nodes that do not support /goose/udpmux negotiation.
	Legacy bool
}

// udpProtocol identifies incoming UDP datagrams belonging to a multiplexed direct-UDP
// protocol (e.g. WebRTC SRTP, Haivision SRT) sharing a UDP socket.
type udpProtocol interface {
	// Match reports whether b belongs to this protocol and returns its 32-bit
	// session routing ID (e.g. SRTP SSRC or SRT Destination Socket ID).
	Match(b []byte) (sessionID uint32, ok bool)
}

// udpPacket carries a pooled UDP datagram buffer and its sender address.
type udpPacket struct {
	buf  *[]byte
	n    int
	addr *net.UDPAddr
}

// peerSink receives demultiplexed datagrams for one active direct-UDP peer session.
type peerSink struct {
	recvCh chan udpPacket
	done   chan struct{}
}

// demuxBinding holds a single protocol's matcher and its lock-free session routing table.
type demuxBinding struct {
	name     string
	proto    udpProtocol
	mu       sync.Mutex
	sessions atomic.Pointer[map[uint32]*peerSink]
}

func newDemuxBinding(name string, proto udpProtocol) *demuxBinding {
	b := &demuxBinding{name: name, proto: proto}
	empty := make(map[uint32]*peerSink)
	b.sessions.Store(&empty)
	return b
}

// registerSession allocates a unique non-zero 32-bit session ID and binds it to sink.
func (b *demuxBinding) registerSession(sink *peerSink) (uint32, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	cur := *b.sessions.Load()
	var id uint32
	var raw [4]byte
	for tries := 0; tries < 64; tries++ {
		if _, err := rand.Read(raw[:]); err != nil {
			return 0, errors.WithStack(err)
		}
		candidate := binary.BigEndian.Uint32(raw[:])
		if candidate == 0 {
			continue
		}
		if _, exists := cur[candidate]; !exists {
			id = candidate
			break
		}
	}
	if id == 0 {
		return 0, errors.Errorf("failed to allocate unique %s session id", b.name)
	}

	next := make(map[uint32]*peerSink, len(cur)+1)
	for k, v := range cur {
		next[k] = v
	}
	next[id] = sink
	b.sessions.Store(&next)
	return id, nil
}

// unregisterSession removes sessionID from the lock-free receive table.
func (b *demuxBinding) unregisterSession(sessionID uint32) {
	b.mu.Lock()
	defer b.mu.Unlock()

	cur := *b.sessions.Load()
	if _, ok := cur[sessionID]; !ok {
		return
	}
	next := make(map[uint32]*peerSink, len(cur)-1)
	for k, v := range cur {
		if k != sessionID {
			next[k] = v
		}
	}
	b.sessions.Store(&next)
}

func (b *demuxBinding) lookup(sessionID uint32) (*peerSink, bool) {
	sink, ok := (*b.sessions.Load())[sessionID]
	return sink, ok
}

// Mux intercepts UDP sockets created via ListenUDP (e.g. libp2p's quicreuse.OverrideListenUDP)
// so direct-UDP transports can share the exact same hole-punched UDP port alongside QUIC.
type Mux struct {
	mu          sync.RWMutex
	sockets     map[string]*demuxSocket
	byPort      map[int]*demuxSocket
	defaultSock *demuxSocket
}

// New creates a new UDP socket multiplexer.
func New() *Mux {
	return &Mux{
		sockets: make(map[string]*demuxSocket),
		byPort:  make(map[int]*demuxSocket),
	}
}

// ListenUDP opens a UDP socket wrapped for demultiplexing. Its signature matches
// quicreuse.OverrideListenUDP.
func (m *Mux) ListenUDP(network string, laddr *net.UDPAddr) (net.PacketConn, error) {
	raw, err := net.ListenUDP(network, laddr)
	if err != nil {
		return nil, err
	}
	// Best-effort buffer sizing to reduce kernel UDP drops under multi-peer bursts.
	_ = raw.SetReadBuffer(udpSocketBufferSize)
	_ = raw.SetWriteBuffer(udpSocketBufferSize)

	sock := newDemuxSocket(raw, m)
	local := raw.LocalAddr().(*net.UDPAddr)

	m.mu.Lock()
	m.sockets[local.String()] = sock
	if local.IP.IsUnspecified() || m.byPort[local.Port] == nil {
		m.byPort[local.Port] = sock
	}
	if m.defaultSock == nil || local.IP.IsUnspecified() {
		m.defaultSock = sock
	}
	m.mu.Unlock()

	go sock.readLoop()
	return newDemuxPacketConn(sock), nil
}

// Dial establishes an outbound direct-UDP Transport over the shared socket backing cfg.LocalAddr.
func (m *Mux) Dial(cfg SessionConfig) (Transport, error) {
	return newSRTPTransport(m, cfg, true)
}

// Accept establishes an inbound direct-UDP Transport over the shared socket backing cfg.LocalAddr.
func (m *Mux) Accept(cfg SessionConfig) (Transport, error) {
	return newSRTPTransport(m, cfg, false)
}

// socketFor locates the demuxSocket backing a primary connection's local address.
func (m *Mux) socketFor(localAddr net.Addr) *demuxSocket {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if localAddr != nil {
		if sock, ok := m.sockets[localAddr.String()]; ok {
			return sock
		}
		if uaddr, ok := localAddr.(*net.UDPAddr); ok {
			if sock, ok := m.byPort[uaddr.Port]; ok {
				return sock
			}
		}
	}
	return m.defaultSock
}

func (m *Mux) unregisterSocket(sock *demuxSocket) {
	local := sock.raw.LocalAddr().(*net.UDPAddr)
	m.mu.Lock()
	if m.sockets[local.String()] == sock {
		delete(m.sockets, local.String())
	}
	if m.byPort[local.Port] == sock {
		delete(m.byPort, local.Port)
	}
	if m.defaultSock == sock {
		m.defaultSock = nil
		for _, other := range m.sockets {
			m.defaultSock = other
			break
		}
	}
	m.mu.Unlock()
}

// demuxSocket owns a single OS *net.UDPConn and splits incoming datagrams between
// registered direct-UDP protocol bindings (fast data plane) and the primary
// net.PacketConn consumer (e.g. quic-go control plane).
type demuxSocket struct {
	raw       *net.UDPConn
	mux       *Mux
	primaryCh chan udpPacket

	// Copy-on-write slice of protocol bindings so readLoop dispatches lock-free.
	bindMu   sync.Mutex
	bindings atomic.Pointer[[]*demuxBinding]

	bufPool   sync.Pool
	closed    chan struct{}
	closeOnce sync.Once
}

func newDemuxSocket(raw *net.UDPConn, mux *Mux) *demuxSocket {
	s := &demuxSocket{
		raw:       raw,
		mux:       mux,
		primaryCh: make(chan udpPacket, primaryRecvQueueSize),
		closed:    make(chan struct{}),
	}
	var empty []*demuxBinding
	s.bindings.Store(&empty)
	s.bufPool.New = func() any {
		b := make([]byte, udpReadBufSize)
		return &b
	}
	return s
}

// binding returns the existing demuxBinding for name or registers a new one with proto.
func (s *demuxSocket) binding(name string, proto udpProtocol) *demuxBinding {
	for _, b := range *s.bindings.Load() {
		if b.name == name {
			return b
		}
	}

	s.bindMu.Lock()
	defer s.bindMu.Unlock()

	cur := *s.bindings.Load()
	for _, b := range cur {
		if b.name == name {
			return b
		}
	}
	b := newDemuxBinding(name, proto)
	next := make([]*demuxBinding, len(cur)+1)
	copy(next, cur)
	next[len(cur)] = b
	s.bindings.Store(&next)
	return b
}

func (s *demuxSocket) getBuf() *[]byte {
	return s.bufPool.Get().(*[]byte)
}

func (s *demuxSocket) putBuf(b *[]byte) {
	if b != nil {
		s.bufPool.Put(b)
	}
}

// writeToUDP sends a raw UDP datagram directly on the shared socket, bypassing the primary consumer.
func (s *demuxSocket) writeToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	return s.raw.WriteToUDP(b, addr)
}

func (s *demuxSocket) dispatchDirect(bufPtr *[]byte, n int, raddr *net.UDPAddr) bool {
	data := (*bufPtr)[:n]
	for _, b := range *s.bindings.Load() {
		id, ok := b.proto.Match(data)
		if !ok {
			continue
		}
		sink, found := b.lookup(id)
		if !found {
			continue
		}
		select {
		case sink.recvCh <- udpPacket{buf: bufPtr, n: n, addr: raddr}:
		case <-sink.done:
			s.putBuf(bufPtr)
		default:
			// Drop only this overloaded peer's packet without blocking other peers.
			s.putBuf(bufPtr)
		}
		return true
	}
	return false
}

func (s *demuxSocket) readLoop() {
	for {
		bufPtr := s.getBuf()
		buf := *bufPtr
		n, raddr, err := s.raw.ReadFromUDP(buf)
		if err != nil {
			s.putBuf(bufPtr)
			select {
			case <-s.closed:
				return
			default:
			}
			// Ignore transient / oversized datagram read errors (e.g. WSAEMSGSIZE on Windows).
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}

		// Fast path: dispatch matching direct-UDP protocols to the peer's own
		// receive goroutine so decryption scales across CPU cores.
		if s.dispatchDirect(bufPtr, n, raddr) {
			continue
		}

		// Primary path: QUIC handshakes, DHT, hole-punching, and keepalives.
		select {
		case s.primaryCh <- udpPacket{buf: bufPtr, n: n, addr: raddr}:
		case <-s.closed:
			s.putBuf(bufPtr)
			return
		default:
			s.putBuf(bufPtr)
		}
	}
}

func (s *demuxSocket) close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.closed)
		s.mux.unregisterSocket(s)
		err = s.raw.Close()
	})
	return err
}

// demuxPacketConn adapts demuxSocket to net.PacketConn for the primary consumer (quic-go).
// Intentionally does not implement quic.OOBCapablePacketConn (ReadMsgUDP) so quic-go
// reads packets exclusively through ReadFrom rather than competing with readLoop.
type demuxPacketConn struct {
	sock     *demuxSocket
	dlMu     sync.Mutex
	readDL   time.Time
	dlUpdate chan struct{}
}

func newDemuxPacketConn(sock *demuxSocket) *demuxPacketConn {
	return &demuxPacketConn{
		sock:     sock,
		dlUpdate: make(chan struct{}, 1),
	}
}

func (c *demuxPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		c.dlMu.Lock()
		dl := c.readDL
		c.dlMu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(rem)
			timerCh = timer.C
		}

		select {
		case <-c.sock.closed:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-c.dlUpdate:
			if timer != nil {
				timer.Stop()
			}
		case <-timerCh:
			return 0, nil, os.ErrDeadlineExceeded
		case pkt := <-c.sock.primaryCh:
			if timer != nil {
				timer.Stop()
			}
			n := copy(p, (*pkt.buf)[:pkt.n])
			c.sock.putBuf(pkt.buf)
			return n, pkt.addr, nil
		}
	}
}

func (c *demuxPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	return c.sock.raw.WriteTo(p, addr)
}

func (c *demuxPacketConn) Close() error {
	return c.sock.close()
}

func (c *demuxPacketConn) LocalAddr() net.Addr {
	return c.sock.raw.LocalAddr()
}

func (c *demuxPacketConn) SetDeadline(t time.Time) error {
	return c.SetReadDeadline(t)
}

func (c *demuxPacketConn) SetReadDeadline(t time.Time) error {
	c.dlMu.Lock()
	c.readDL = t
	c.dlMu.Unlock()
	select {
	case c.dlUpdate <- struct{}{}:
	default:
	}
	return nil
}

func (c *demuxPacketConn) SetWriteDeadline(t time.Time) error {
	return c.sock.raw.SetWriteDeadline(t)
}

// SetReadBuffer and SetWriteBuffer satisfy quic-go's buffer-sizing checks cleanly.
func (c *demuxPacketConn) SetReadBuffer(bytes int) error {
	return c.sock.raw.SetReadBuffer(bytes)
}

func (c *demuxPacketConn) SetWriteBuffer(bytes int) error {
	return c.sock.raw.SetWriteBuffer(bytes)
}

var _ net.PacketConn = (*demuxPacketConn)(nil)
