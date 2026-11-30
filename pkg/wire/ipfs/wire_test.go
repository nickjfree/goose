package ipfs

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	quic_transport "github.com/libp2p/go-libp2p/p2p/transport/quic"
	"github.com/libp2p/go-libp2p/p2p/transport/quicreuse"
	ma "github.com/multiformats/go-multiaddr"
	"github.com/nickjfree/goose/pkg/message"
	"github.com/nickjfree/goose/pkg/wire"
	"github.com/nickjfree/goose/pkg/wire/udpmux"
)

func newTestLibp2pHost(t *testing.T) (host.Host, *udpmux.Mux, func()) {
	t.Helper()
	priv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateEd25519Key: %v", err)
	}
	mux := udpmux.New()
	var qcm *quicreuse.ConnManager
	h, err := libp2p.New(
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/udp/0/quic-v1"),
		libp2p.Identity(priv),
		libp2p.QUICReuse(
			newGooseQUICConnManagerFactory(func(cm *quicreuse.ConnManager) { qcm = cm }),
			quicreuse.OverrideListenUDP(mux.ListenUDP),
		),
		libp2p.Transport(quic_transport.NewTransport),
		libp2p.DisableMetrics(),
	)
	if err != nil {
		t.Fatalf("libp2p.New: %v", err)
	}
	cleanup := func() {
		_ = h.Close()
		if qcm != nil {
			_ = qcm.Close()
		}
	}
	return h, mux, cleanup
}

func TestUDPMuxEndToEndOverLibp2p(t *testing.T) {
	hA, muxA, cleanupA := newTestLibp2pHost(t)
	defer cleanupA()
	hB, muxB, cleanupB := newTestLibp2pHost(t)
	defer cleanupB()

	wireBCh := make(chan *IPFSWire, 1)
	hB.SetStreamHandler(protocolUDPMux, func(s network.Stream) {
		w, err := setupUDPMuxWire(muxB, s, false, false, func() error {
			_ = s.Close()
			return s.Conn().Close()
		})
		if err != nil {
			t.Errorf("setupUDPMuxWire B: %v", err)
			return
		}
		wireBCh <- w
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := hA.Connect(ctx, peer.AddrInfo{ID: hB.ID(), Addrs: hB.Addrs()}); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	sA, err := hA.NewStream(ctx, hB.ID(), protocolUDPMux, protocolUDPMuxLegacy, protocolLegacyIPFS)
	if err != nil {
		t.Fatalf("NewStream: %v", err)
	}
	if sA.Protocol() != protocolUDPMux {
		t.Fatalf("negotiated protocol = %s, want %s", sA.Protocol(), protocolUDPMux)
	}
	wA, err := setupUDPMuxWire(muxA, sA, true, false, func() error {
		_ = sA.Close()
		return sA.Conn().Close()
	})
	if err != nil {
		t.Fatalf("setupUDPMuxWire A: %v", err)
	}
	defer wA.Close()

	var wB *IPFSWire
	select {
	case wB = <-wireBCh:
		defer wB.Close()
	case <-ctx.Done():
		t.Fatal("timed out waiting for inbound udpmux wire on host B")
	}
	if !strings.HasPrefix(wA.Protocol(), "udpmux/") || wA.Protocol() != wB.Protocol() {
		t.Fatalf("unexpected udpmux wire protocol labels: A=%q B=%q", wA.Protocol(), wB.Protocol())
	}

	// 1. Send a 1400B IPv4 packet (previously killed legacy QUIC datagrams at 1095B!)
	bigPayload := make([]byte, 1400)
	for i := range bigPayload {
		bigPayload[i] = byte(i * 7)
	}
	sendMsg := message.Message{
		Type: message.MessageTypePacket,
		Payload: message.Packet{
			Src:  net.IPv4(192, 168, 32, 1),
			Dst:  net.IPv4(10, 5, 29, 245),
			TTL:  31,
			Data: bigPayload,
		},
	}
	if err := wA.Encode(&sendMsg); err != nil {
		t.Fatalf("Encode 1400B over udpmux: %v", err)
	}

	var got message.Message
	if err := wB.Decode(&got); err != nil {
		t.Fatalf("Decode on B: %v", err)
	}
	pkt := got.Payload.(message.Packet)
	if pkt.TTL != 31 || !bytes.Equal(pkt.Data, bigPayload) {
		t.Fatalf("received packet mismatch: ttl=%d len=%d", pkt.TTL, len(pkt.Data))
	}

	// 2. Test reverse direction (B -> A) with a Routing message
	_, ipnet, _ := net.ParseCIDR("10.5.29.245/32")
	routeMsg := message.Message{
		Type: message.MessageTypeRouting,
		Payload: message.Routing{
			Type:     message.MessageTypeRouting,
			Routings: []message.RoutingEntry{{Network: *ipnet, Metric: 1, Name: "hostB"}},
		},
	}
	if err := wB.Encode(&routeMsg); err != nil {
		t.Fatalf("Encode routing B->A: %v", err)
	}
	var gotRoute message.Message
	if err := wA.Decode(&gotRoute); err != nil {
		t.Fatalf("Decode routing on A: %v", err)
	}
	r := gotRoute.Payload.(message.Routing)
	if len(r.Routings) != 1 || r.Routings[0].Network.String() != "10.5.29.245/32" {
		t.Fatalf("unexpected routing on A: %+v", r)
	}

	// 3. Closing underlying QUIC conn automatically tears down udpmux transport and unblocks Decode.
	decodeErrCh := make(chan error, 1)
	go func() {
		var m message.Message
		decodeErrCh <- wB.Decode(&m)
	}()
	_ = wB.conn.CloseWithError(0, "peer gone")
	select {
	case err := <-decodeErrCh:
		if err != io.EOF {
			t.Fatalf("Decode after QUIC close returned %v, want io.EOF", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Decode did not unblock after underlying QUIC connection closed")
	}
}

func TestBackwardCompat_Legacy030Fallback(t *testing.T) {
	hNew, muxNew, cleanupNew := newTestLibp2pHost(t)
	defer cleanupNew()
	hOld030, muxOld030, cleanupOld := newTestLibp2pHost(t)
	defer cleanupOld()

	// Simulate an existing /goose/0.3.0 node that does not advertise /goose/udpmux.
	wireBCh := make(chan *IPFSWire, 1)
	hOld030.SetStreamHandler(protocolUDPMuxLegacy, func(s network.Stream) {
		w, err := setupUDPMuxWire(muxOld030, s, false, true, func() error {
			_ = s.Close()
			return s.Conn().Close()
		})
		if err != nil {
			t.Errorf("setupUDPMuxWire legacy inbound: %v", err)
			return
		}
		wireBCh <- w
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := hNew.Connect(ctx, peer.AddrInfo{ID: hOld030.ID(), Addrs: hOld030.Addrs()}); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	s, err := hNew.NewStream(ctx, hOld030.ID(), protocolUDPMux, protocolUDPMuxLegacy, protocolLegacyIPFS)
	if err != nil {
		t.Fatalf("NewStream: %v", err)
	}
	if s.Protocol() != protocolUDPMuxLegacy {
		t.Fatalf("protocol = %s, want fallback %s", s.Protocol(), protocolUDPMuxLegacy)
	}
	wNew, err := setupUDPMuxWire(muxNew, s, true, true, func() error {
		_ = s.Close()
		return s.Conn().Close()
	})
	if err != nil {
		t.Fatalf("setupUDPMuxWire legacy outbound: %v", err)
	}
	defer wNew.Close()
	wOld := <-wireBCh
	defer wOld.Close()

	if !strings.HasPrefix(wNew.Protocol(), "udpmux-compat/") || wNew.Protocol() != wOld.Protocol() {
		t.Fatalf("unexpected compat protocol labels: new=%q old=%q", wNew.Protocol(), wOld.Protocol())
	}

	payload := bytes.Repeat([]byte{0xab}, 1320)
	if err := wNew.Encode(&message.Message{
		Type: message.MessageTypePacket,
		Payload: message.Packet{
			Src:  net.IPv4(192, 168, 32, 1),
			Dst:  net.IPv4(10, 5, 29, 245),
			TTL:  32,
			Data: payload,
		},
	}); err != nil {
		t.Fatalf("Encode over compat link: %v", err)
	}
	var got message.Message
	if err := wOld.Decode(&got); err != nil {
		t.Fatalf("Decode on 0.3.0 peer: %v", err)
	}
	if !bytes.Equal(got.Payload.(message.Packet).Data, payload) {
		t.Fatal("payload mismatch over compat link")
	}
}

func TestFilterAdvertisedAddrs(t *testing.T) {
	// Even a non-RFC1918 local tunnel IP must be stripped.
	wire.SetLocalTunnelIP(net.IPv4(11, 22, 33, 44))
	addrs := []ma.Multiaddr{
		// Dropped: Goose TUN IP, RFC 1918 inner LAN, docker bridge, CGNAT, link-local, loopback, private IPv6, private relay
		ma.StringCast("/ip4/11.22.33.44/udp/4001/quic-v1"),
		ma.StringCast("/ip4/192.168.99.77/udp/4001/quic-v1"),
		ma.StringCast("/ip4/10.120.16.245/udp/4001/quic-v1"),
		ma.StringCast("/ip4/10.5.26.234/udp/4001/quic-v1"),
		ma.StringCast("/ip4/172.17.0.1/udp/4001/quic-v1"),
		ma.StringCast("/ip4/100.64.1.2/udp/4001/quic-v1"),
		ma.StringCast("/ip4/169.254.10.20/udp/4001/quic-v1"),
		ma.StringCast("/ip4/127.0.0.1/udp/4001/quic-v1"),
		ma.StringCast("/ip6/fd00::1/udp/4001/quic-v1"),
		ma.StringCast("/ip4/10.5.29.169/udp/4001/quic-v1/p2p/QmUmhVakFSTeGEL8jnYgPkX4ffzcjQWHyCE3i79wrDVwmn/p2p-circuit"),
		// Kept: public direct IPv4/IPv6, public /p2p-circuit relay, bare /p2p-circuit
		ma.StringCast("/ip4/175.178.59.130/udp/8802/quic-v1"),
		ma.StringCast("/ip6/2001:4860:4860::8888/udp/4001/quic-v1"),
		ma.StringCast("/ip4/175.178.59.130/udp/8802/quic-v1/p2p/QmT8huihz7rir54HJVXfVA6LvKWhHh93svoHp7KHv2MbBq/p2p-circuit"),
		ma.StringCast("/p2p/QmT8huihz7rir54HJVXfVA6LvKWhHh93svoHp7KHv2MbBq/p2p-circuit"),
	}
	got := filterAdvertisedAddrs(addrs)
	want := []string{
		"/ip4/175.178.59.130/udp/8802/quic-v1",
		"/ip6/2001:4860:4860::8888/udp/4001/quic-v1",
		"/ip4/175.178.59.130/udp/8802/quic-v1/p2p/QmT8huihz7rir54HJVXfVA6LvKWhHh93svoHp7KHv2MbBq/p2p-circuit",
		"/p2p/QmT8huihz7rir54HJVXfVA6LvKWhHh93svoHp7KHv2MbBq/p2p-circuit",
	}
	if len(got) != len(want) {
		t.Fatalf("filterAdvertisedAddrs kept %d addrs (%v), want %d (%v)", len(got), got, len(want), want)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Fatalf("got[%d] = %s, want %s", i, got[i], want[i])
		}
	}
}

func TestLegacyV020FallbackAndOversizedDrop(t *testing.T) {
	hDial, _, cleanupDial := newTestLibp2pHost(t)
	defer cleanupDial()
	hLegacy, _, cleanupLegacy := newTestLibp2pHost(t)
	defer cleanupLegacy()

	// Legacy host only registers /goose/0.2.0
	legacyWireCh := make(chan *IPFSWire, 1)
	hLegacy.SetStreamHandler(protocolLegacyIPFS, func(s network.Stream) {
		w, err := setupLegacyIPFSWire(s, false, func() error {
			_ = s.Close()
			return s.Conn().Close()
		})
		if err != nil {
			t.Errorf("setupLegacyIPFSWire inbound: %v", err)
			return
		}
		legacyWireCh <- w
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := hDial.Connect(ctx, peer.AddrInfo{ID: hLegacy.ID(), Addrs: hLegacy.Addrs()}); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	s, err := hDial.NewStream(ctx, hLegacy.ID(), protocolUDPMux, protocolUDPMuxLegacy, protocolLegacyIPFS)
	if err != nil {
		t.Fatalf("NewStream: %v", err)
	}
	if s.Protocol() != protocolLegacyIPFS {
		t.Fatalf("protocol = %s, want legacy fallback %s", s.Protocol(), protocolLegacyIPFS)
	}
	wDial, err := setupLegacyIPFSWire(s, true, func() error {
		_ = s.Close()
		return s.Conn().Close()
	})
	if err != nil {
		t.Fatalf("setupLegacyIPFSWire outbound: %v", err)
	}
	defer wDial.Close()
	wLegacy := <-legacyWireCh
	defer wLegacy.Close()
	if wDial.Protocol() != "ipfs/quic" || wLegacy.Protocol() != "ipfs/quic" {
		t.Fatalf("unexpected legacy wire protocol labels: dial=%q legacy=%q", wDial.Protocol(), wLegacy.Protocol())
	}

	// Oversized 1400B packet on legacy QUIC datagram must be dropped without erroring/closing!
	oversized := message.Message{
		Type: message.MessageTypePacket,
		Payload: message.Packet{
			Src:  net.IPv4(192, 168, 1, 1),
			Dst:  net.IPv4(10, 5, 29, 245),
			TTL:  32,
			Data: make([]byte, 1400),
		},
	}
	if err := wDial.Encode(&oversized); err != nil {
		t.Fatalf("oversized legacy datagram returned error (would close port): %v", err)
	}

	// Normal 900B packet immediately afterwards must still succeed on the same connection.
	normal := message.Message{
		Type: message.MessageTypePacket,
		Payload: message.Packet{
			Src:  net.IPv4(192, 168, 1, 1),
			Dst:  net.IPv4(10, 5, 29, 245),
			TTL:  32,
			Data: bytes.Repeat([]byte("a"), 900),
		},
	}
	if err := wDial.Encode(&normal); err != nil {
		t.Fatalf("Encode normal after oversized: %v", err)
	}
	var got message.Message
	if err := wLegacy.Decode(&got); err != nil {
		t.Fatalf("Decode on legacy peer: %v", err)
	}
	if len(got.Payload.(message.Packet).Data) != 900 {
		t.Fatalf("unexpected decoded len %d", len(got.Payload.(message.Packet).Data))
	}
}

func BenchmarkUDPMuxDirectUDP_1000B(b *testing.B) {
	privA, _, _ := crypto.GenerateEd25519Key(rand.Reader)
	privB, _, _ := crypto.GenerateEd25519Key(rand.Reader)
	muxA, muxB := udpmux.New(), udpmux.New()
	var qcmA, qcmB *quicreuse.ConnManager
	mk := func(priv crypto.PrivKey, mux *udpmux.Mux, dst **quicreuse.ConnManager) host.Host {
		h, err := libp2p.New(
			libp2p.ListenAddrStrings("/ip4/127.0.0.1/udp/0/quic-v1"),
			libp2p.Identity(priv),
			libp2p.QUICReuse(
				newGooseQUICConnManagerFactory(func(cm *quicreuse.ConnManager) { *dst = cm }),
				quicreuse.OverrideListenUDP(mux.ListenUDP),
			),
			libp2p.Transport(quic_transport.NewTransport),
			libp2p.DisableMetrics(),
		)
		if err != nil {
			b.Fatal(err)
		}
		return h
	}
	hA := mk(privA, muxA, &qcmA)
	defer func() { _ = hA.Close(); _ = qcmA.Close() }()
	hB := mk(privB, muxB, &qcmB)
	defer func() { _ = hB.Close(); _ = qcmB.Close() }()

	wireBCh := make(chan *IPFSWire, 1)
	hB.SetStreamHandler(protocolUDPMux, func(s network.Stream) {
		w, err := setupUDPMuxWire(muxB, s, false, false, func() error {
			_ = s.Close()
			return s.Conn().Close()
		})
		if err == nil {
			wireBCh <- w
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := hA.Connect(ctx, peer.AddrInfo{ID: hB.ID(), Addrs: hB.Addrs()}); err != nil {
		b.Fatal(err)
	}
	sA, err := hA.NewStream(ctx, hB.ID(), protocolUDPMux)
	if err != nil {
		b.Fatal(err)
	}
	wA, err := setupUDPMuxWire(muxA, sA, true, false, func() error {
		_ = sA.Close()
		return sA.Conn().Close()
	})
	if err != nil {
		b.Fatal(err)
	}
	defer wA.Close()
	wB := <-wireBCh
	defer wB.Close()

	var recvd int64
	doneRecv := make(chan struct{})
	go func() {
		defer close(doneRecv)
		var m message.Message
		for {
			if err := wB.Decode(&m); err != nil {
				return
			}
			recvd++
		}
	}()

	msg := message.Message{
		Type: message.MessageTypePacket,
		Payload: message.Packet{
			Src:  net.IPv4(192, 168, 32, 1),
			Dst:  net.IPv4(10, 5, 29, 245),
			TTL:  32,
			Data: make([]byte, 1000),
		},
	}
	b.SetBytes(1000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := wA.Encode(&msg); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	_ = wB.Close()
	<-doneRecv
}
