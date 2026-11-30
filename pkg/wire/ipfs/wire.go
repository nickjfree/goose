// connect to server through ipfs network
package ipfs

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"

	dht "github.com/libp2p/go-libp2p-kad-dht"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/core/routing"
	dis_routing "github.com/libp2p/go-libp2p/p2p/discovery/routing"
	"github.com/libp2p/go-libp2p/p2p/host/autorelay"
	"github.com/libp2p/go-libp2p/p2p/host/observedaddrs"
	rcmgr "github.com/libp2p/go-libp2p/p2p/host/resource-manager"
	quic_transport "github.com/libp2p/go-libp2p/p2p/transport/quic"
	"github.com/libp2p/go-libp2p/p2p/transport/quicreuse"
	ma "github.com/multiformats/go-multiaddr"
	manet "github.com/multiformats/go-multiaddr/net"
	"github.com/quic-go/quic-go"

	"github.com/nickjfree/goose/pkg/message"
	"github.com/nickjfree/goose/pkg/options"
	"github.com/nickjfree/goose/pkg/wire"
	"github.com/nickjfree/goose/pkg/wire/udpmux"
	"github.com/pkg/errors"
)

// ipfs bootstrap node
var (
	bootstraps = []string{
		// "/dnsaddr/bootstrap.libp2p.io/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN",
		// "/dnsaddr/bootstrap.libp2p.io/p2p/QmQCU2EcMqAqQPR2i9bChDtGNJchTbq5TbXJJ16u19uLTa",
		// "/dnsaddr/bootstrap.libp2p.io/p2p/QmbLHAnMoJPWSCR5Zhtx6BHJX9KiKNN6tpvbUcqanj75Nb",
		// "/dnsaddr/bootstrap.libp2p.io/p2p/QmcZf59bWwK5XFi76CZX8cbJ4BhTzzA3gU1ZjYZcYW3dwt",
		// "/ip4/104.131.131.82/tcp/4001/p2p/QmaCpDMGvV2BGHeYERUEnRQAwe3N8SzbUtfsmvsqQLuvuJ",
		// "/ip4/104.131.131.82/udp/4001/quic-v1/p2p/QmaCpDMGvV2BGHeYERUEnRQAwe3N8SzbUtfsmvsqQLuvuJ",
	}
)

const (
	// connection protection tag
	connectionTag = "goose"
	// primary direct-UDP transport protocol with capability negotiation
	protocolUDPMux = "/goose/udpmux"
	// backward-compatible direct-UDP protocol for older 0.3.0 peers
	protocolUDPMuxLegacy = "/goose/0.3.0"
	// legacy IPFS/QUIC datagram protocol for older 0.2.0 peers
	protocolLegacyIPFS = "/goose/0.2.0"
	// transient error string
	transientErrorString = "limited connection"
	// key size
	keyBits = 2048
)

var (
	logger = log.New(os.Stdout, "ipfswire: ", log.LstdFlags|log.Lshortfile)

	// manager
	ipfsWireManager *IPFSWireManager
)

// register ipfs wire manager
func init() {

	// only need 1 peer to get the observed address
	observedaddrs.ActivationThresh = 1

	if len(options.Bootstraps) > 0 {
		bootstraps = strings.Split(options.Bootstraps, ",")
	}

	ipfsWireManager = newIPFSWireManager()
	wire.RegisterWireManager(ipfsWireManager)
}

func isP2PCircuitAddress(addr ma.Multiaddr) bool {
	for _, p := range addr.Protocols() {
		if p.Name == "p2p-circuit" {
			return true
		}
	}
	return false
}

// get the quic connection used to send datagrams
func getQuicConn(c network.Conn) *quic.Conn {
	var qconn *quic.Conn
	if c.As(&qconn) {
		return qconn
	}
	return nil
}

// quicDatagramTransport implements udpmux.Transport over legacy QUIC datagrams (/goose/0.2.0).
type quicDatagramTransport struct {
	conn        *quic.Conn
	endpoint    string
	mtuWarnOnce sync.Once
}

func (t *quicDatagramTransport) Protocol() string {
	return "quic"
}

func (t *quicDatagramTransport) Send(msg *message.Message) error {
	buf, err := msg.Encode()
	if err != nil {
		return err
	}
	if err := t.conn.SendDatagram(buf); err != nil {
		// Dropping an oversized forwarded packet (e.g. >1094B UDP from eth0 MTU 1500)
		// is far safer than tearing down the entire peer connection.
		var tooLarge *quic.DatagramTooLargeError
		if errors.As(err, &tooLarge) {
			t.mtuWarnOnce.Do(func() {
				logger.Printf("dropping oversized legacy datagram (%dB > max %dB) to %s",
					len(buf), tooLarge.MaxDatagramPayloadSize, t.endpoint)
			})
			return nil
		}
		return errors.WithStack(err)
	}
	return nil
}

func (t *quicDatagramTransport) Receive(msg *message.Message) error {
	buf, err := t.conn.ReceiveDatagram(context.Background())
	if err != nil {
		return errors.WithStack(err)
	}
	return msg.Decode(buf)
}

func (t *quicDatagramTransport) RemoteIP() net.IP {
	if addr, ok := t.conn.RemoteAddr().(*net.UDPAddr); ok {
		return addr.IP
	}
	return nil
}

func (t *quicDatagramTransport) Close() error {
	return nil
}

var _ udpmux.Transport = (*quicDatagramTransport)(nil)

// IPFSWire bridges a libp2p peer connection to the Goose router, delegating packet
// framing and transport to its embedded udpmux.Transport.
type IPFSWire struct {
	wire.BaseWire
	udpmux.Transport
	s         network.Stream
	conn      *quic.Conn
	closeFunc func() error
	closeOnce sync.Once
}

func (w *IPFSWire) Endpoint() string {
	return fmt.Sprintf("ipfs/%s", w.s.Conn().RemotePeer())
}

func (w *IPFSWire) Address() net.IP {
	if ip := w.Transport.RemoteIP(); ip != nil {
		return ip
	}
	peerAddr := w.s.Conn().RemoteMultiaddr()
	ip, _ := peerAddr.ValueForProtocol(ma.P_IP4)
	return net.ParseIP(ip)
}

// Protocol returns a human-readable transport label for the routing table
// (e.g. "udpmux/<transport>", "udpmux-compat/<transport>", or "ipfs/quic").
func (w *IPFSWire) Protocol() string {
	var transportProto string
	if w.Transport != nil {
		transportProto = w.Transport.Protocol()
	}
	if w.s == nil {
		return transportProto
	}
	switch w.s.Protocol() {
	case protocolUDPMux:
		if transportProto != "" {
			return "udpmux/" + transportProto
		}
		return "udpmux"
	case protocolUDPMuxLegacy:
		if transportProto != "" {
			return "udpmux-compat/" + transportProto
		}
		return "udpmux-compat"
	case protocolLegacyIPFS:
		if transportProto != "" {
			return "ipfs/" + transportProto
		}
		return "ipfs"
	default:
		if transportProto != "" {
			return string(w.s.Protocol()) + "/" + transportProto
		}
		return string(w.s.Protocol())
	}
}

// Encode splits periodic routing updates if needed and sends each message via Transport.
func (w *IPFSWire) Encode(msg *message.Message) error {
	if msg.Type == message.MessageTypeRouting {
		msgs, err := msg.Split()
		if err != nil {
			return err
		}
		for i := range msgs {
			if err := w.Transport.Send(&msgs[i]); err != nil {
				return err
			}
		}
		return nil
	}
	return w.Transport.Send(msg)
}

// Decode receives the next message from Transport.
func (w *IPFSWire) Decode(msg *message.Message) error {
	return w.Transport.Receive(msg)
}

// Close tears down the datagram transport and underlying libp2p stream/connection.
func (w *IPFSWire) Close() error {
	w.closeOnce.Do(func() {
		if w.Transport != nil {
			_ = w.Transport.Close()
		}
		if w.closeFunc != nil {
			_ = w.closeFunc()
		}
	})
	return nil
}

// requireDirectQuicConn rejects relayed (p2p-circuit) or non-QUIC peer connections
// and returns the underlying *quic.Conn.
func requireDirectQuicConn(c network.Conn) (*quic.Conn, error) {
	if isP2PCircuitAddress(c.RemoteMultiaddr()) {
		return nil, errors.Errorf("ignore unlimited relay %+v", c)
	}
	qconn := getQuicConn(c)
	if qconn == nil {
		return nil, errors.Errorf("peer connection is not quic: %s", c)
	}
	return qconn, nil
}

// setupUDPMuxWire creates an IPFSWire backed by udpmux's direct-UDP transport.
// When legacy is true, it uses the original /goose/0.3.0 compatibility handshake.
func setupUDPMuxWire(mux *udpmux.Mux, s network.Stream, outbound, legacy bool, cleanup func() error) (*IPFSWire, error) {
	qconn, err := requireDirectQuicConn(s.Conn())
	if err != nil {
		return nil, err
	}
	cfg := udpmux.SessionConfig{
		Context:    qconn.Context(),
		Stream:     s,
		TLSState:   qconn.ConnectionState().TLS,
		LocalAddr:  qconn.LocalAddr(),
		RemoteAddr: qconn.RemoteAddr(),
		Legacy:     legacy,
	}
	var dt udpmux.Transport
	if outbound {
		dt, err = mux.Dial(cfg)
	} else {
		dt, err = mux.Accept(cfg)
	}
	if err != nil {
		return nil, err
	}
	return &IPFSWire{
		Transport: dt,
		s:         s,
		conn:      qconn,
		closeFunc: cleanup,
	}, nil
}

// setupLegacyIPFSWire creates a legacy v0.2.0 IPFSWire backed by QUIC datagrams,
// exchanging the original "hello" stream handshake.
func setupLegacyIPFSWire(s network.Stream, outbound bool, cleanup func() error) (*IPFSWire, error) {
	if outbound {
		if _, err := s.Write([]byte("hello")); err != nil {
			return nil, errors.WithStack(err)
		}
	} else {
		buf := make([]byte, 32)
		if _, err := s.Read(buf); err != nil {
			return nil, errors.WithStack(err)
		}
	}
	qconn, err := requireDirectQuicConn(s.Conn())
	if err != nil {
		return nil, err
	}
	return &IPFSWire{
		Transport: &quicDatagramTransport{
			conn:     qconn,
			endpoint: fmt.Sprintf("ipfs/%s", s.Conn().RemotePeer()),
		},
		s:         s,
		conn:      qconn,
		closeFunc: cleanup,
	}, nil
}

// IPFS wire manager
type IPFSWireManager struct {
	wire.BaseWireManager
	*P2PHost
}

func GetP2PHost() *P2PHost {
	return ipfsWireManager.P2PHost
}

func newIPFSWireManager() *IPFSWireManager {
	host, err := NewP2PHost()
	if err != nil {
		logger.Fatalf("Error: %s", err)
	}
	// do background relay refresh jobs
	go host.Background()
	m := &IPFSWireManager{
		P2PHost:         host,
		BaseWireManager: wire.NewBaseWireManager(),
	}

	// Register supported wire protocols:
	//   - /goose/udpmux: capability-negotiated direct-UDP transport sharing libp2p's socket.
	//   - /goose/0.3.0: backward-compatible direct-UDP transport for older peers.
	//   - /goose/0.2.0: legacy QUIC datagrams for backward compatibility.
	m.SetStreamHandler(protocolUDPMux, m.handleInboundStream)
	m.SetStreamHandler(protocolUDPMuxLegacy, m.handleInboundStream)
	m.SetStreamHandler(protocolLegacyIPFS, m.handleInboundStream)
	return m
}

// protectStream protects the peer connection from ConnManager trimming and returns
// a cleanup callback that unprotects and closes the stream and underlying connection.
func (m *IPFSWireManager) protectStream(s network.Stream) func() error {
	peerID := s.Conn().RemotePeer()
	m.ConnManager().Protect(peerID, connectionTag)
	return func() error {
		m.ConnManager().Unprotect(peerID, connectionTag)
		_ = s.Close()
		_ = s.Conn().Close()
		return nil
	}
}

// upgradeStream constructs an IPFSWire for the negotiated stream protocol,
// cleaning up automatically on error.
func (m *IPFSWireManager) upgradeStream(s network.Stream, outbound bool) (*IPFSWire, error) {
	cleanup := m.protectStream(s)
	var (
		w   *IPFSWire
		err error
	)
	switch s.Protocol() {
	case protocolUDPMux:
		w, err = setupUDPMuxWire(m.P2PHost.mux, s, outbound, false, cleanup)
	case protocolUDPMuxLegacy:
		w, err = setupUDPMuxWire(m.P2PHost.mux, s, outbound, true, cleanup)
	case protocolLegacyIPFS:
		w, err = setupLegacyIPFSWire(s, outbound, cleanup)
	default:
		err = errors.Errorf("unsupported wire protocol %s", s.Protocol())
	}
	if err != nil {
		_ = cleanup()
		return nil, err
	}
	return w, nil
}

func (m *IPFSWireManager) handleInboundStream(s network.Stream) {
	w, err := m.upgradeStream(s, false)
	if err != nil {
		logger.Printf("error accepting %s stream from %s: %s", s.Protocol(), s.Conn().RemotePeer(), err)
		return
	}
	logger.Printf("accepted %s (%s) wire stream(%s) peer(%s)", s.Protocol(), w.Protocol(), s.ID(), s.Conn().RemotePeer())
	m.In <- w
}

// openStream opens a stream to peerID, preferring /goose/udpmux and falling back
// to older protocols, retrying while the peer is behind a limited relay.
func (m *IPFSWireManager) openStream(peerID peer.ID) (network.Stream, error) {
	for retries := 30; ; retries-- {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second*300)
		s, err := m.NewStream(ctx, peerID, protocolUDPMux, protocolUDPMuxLegacy, protocolLegacyIPFS)
		cancel()
		if err == nil {
			return s, nil
		}
		if retries > 0 && strings.Contains(err.Error(), transientErrorString) {
			logger.Printf("limited connection, try again for %s", peerID)
			time.Sleep(time.Second * 15)
			continue
		}
		return nil, errors.WithStack(err)
	}
}

func (m *IPFSWireManager) Dial(endpoint string) error {
	peerID, err := peer.Decode(endpoint)
	if err != nil {
		return errors.WithStack(err)
	}
	s, err := m.openStream(peerID)
	if err != nil {
		return err
	}
	w, err := m.upgradeStream(s, true)
	if err != nil {
		return err
	}
	logger.Printf("dialed %s (%s) wire peer(%s)", s.Protocol(), w.Protocol(), s.Conn().RemotePeer())
	m.Out <- w
	return nil
}

func (m *IPFSWireManager) Protocol() string {
	return "ipfs"
}

// p2p host
type P2PHost struct {
	// libp2p host
	host.Host
	// discovery
	*dis_routing.RoutingDiscovery
	// dht
	dht *dht.IpfsDHT
	// shared udpmux backing the QUIC transport
	mux *udpmux.Mux
	// custom quicreuse conn manager closed alongside the host
	qcm *quicreuse.ConnManager
	// peer info channel for auto relay
	peerChan chan peer.AddrInfo
	// host context
	ctx context.Context
	// cancel
	cancel context.CancelFunc
	// advertise namespace
	namespace string
	// allowedlist of peers
	allowedPeers map[string]ma.Multiaddr
}

func NewP2PHost() (*P2PHost, error) {
	// create peer chan
	peerChan := make(chan peer.AddrInfo, 100)

	// this is the callback for AutoRelay
	peerSource := func(ctx context.Context, numPeers int) <-chan peer.AddrInfo {
		c := make(chan peer.AddrInfo, 100)
		go func() {
			for {
				select {
				case <-ctx.Done():
					// AutoRelay is satisfied, close the channel
					close(c)
					return
				case peer := <-peerChan:
					c <- peer
				}
			}
		}()
		return c
	}
	// create p2p host
	host, idht, mux, qcm, err := createHost(peerSource)
	if err != nil {
		return nil, err
	}
	routingDiscovery := dis_routing.NewRoutingDiscovery(idht)
	ctx, cancel := context.WithCancel(context.Background())
	h := &P2PHost{
		Host:             host,
		RoutingDiscovery: routingDiscovery,
		dht:              idht,
		mux:              mux,
		qcm:              qcm,
		ctx:              ctx,
		peerChan:         peerChan,
		cancel:           cancel,
		allowedPeers:     make(map[string]ma.Multiaddr),
	}
	if err := h.Bootstrap(bootstraps); err != nil {
		return nil, err
	}
	return h, nil
}

// Close shuts down the libp2p host and its custom QUIC connection manager.
func (h *P2PHost) Close() error {
	if h.cancel != nil {
		h.cancel()
	}
	err := h.Host.Close()
	if h.qcm != nil {
		_ = h.qcm.Close()
	}
	return err
}

// bootstrap with public peers
func (h *P2PHost) Bootstrap(peers []string) error {
	// bootstrap timeout
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*300)
	defer cancel()

	if len(peers) < 1 {
		logger.Printf("not enough bootstrap peers")
		return nil
	}
	errs := make(chan error, len(peers))
	var wg sync.WaitGroup
	for _, str := range peers {
		maddr := ma.StringCast(str)
		p, err := peer.AddrInfoFromP2pAddr(maddr)
		if err != nil {
			logger.Fatalln(err)
		}
		wg.Add(1)
		go func(p peer.AddrInfo) {
			defer wg.Done()

			logger.Printf("%s bootstrapping to %s", h.ID(), p.ID)

			h.Peerstore().AddAddrs(p.ID, p.Addrs, peerstore.PermanentAddrTTL)
			if err := h.Connect(ctx, p); err != nil {
				logger.Printf("failed to bootstrap with %s: %s", p.ID, err)
				errs <- err
				return
			}
			logger.Printf("bootstrapped with %s", p.ID)
		}(*p)
	}
	wg.Wait()
	// our failure condition is when no connection attempt succeeded.
	// So drain the errs channel, counting the results.
	close(errs)
	count := 0
	var err error
	for err = range errs {
		if err != nil {
			count++
		}
	}
	if count == len(peers) {
		return fmt.Errorf("failed to bootstrap. %s", err)
	}
	logger.Printf("bootstrap with %d node", len(peers)-count)
	return nil
}

// run some background jobs
func (h *P2PHost) Background() error {

	// state ticker
	ticker := time.NewTicker(time.Second * 60)
	defer ticker.Stop()
	// bootstrap ticker
	bootstrapTicker := time.NewTicker(time.Second * 900)
	defer bootstrapTicker.Stop()

	for {
		select {
		case <-h.ctx.Done():
			return nil
		case <-ticker.C:
			// show network state
			peers := h.Network().Peers()
			peerList := []peer.AddrInfo{}
			for _, peer := range peers {
				peerList = append(peerList, h.Peerstore().PeerInfo(peer))
			}
			// find relays
			for _, peer := range peerList {
				select {
				case h.peerChan <- peer:
				case <-h.ctx.Done():
					return nil
				default:
					continue
				}
			}
			logger.Printf("%d peers(ipfs)", len(peerList))
			addrText, err := json.MarshalIndent(h.Addrs(), "", "  ")
			if err != nil {
				logger.Printf("error %s", errors.WithStack(err))
			}
			logger.Printf("peerid: %s\naddrs: %s\n", h.ID(), addrText)
		case <-bootstrapTicker.C:
			// bootstrap refesh
			if err := h.Bootstrap(bootstraps); err != nil {
				logger.Printf("bootstrap error %s", err)
			}
		}
	}
}

// add peer to allowlist of resource manager
func (h *P2PHost) AllowPeer(peer string) error {
	addr := fmt.Sprintf("/ip4/0.0.0.0/ipcidr/0/p2p/%s", peer)
	if _, ok := h.allowedPeers[addr]; ok {
		return nil
	} else {
		al := rcmgr.GetAllowlist(h.Host.Network().ResourceManager())
		maAddr := ma.StringCast(addr)
		if err := al.Add(maAddr); err != nil {
			return errors.WithStack(err)
		}
	}
	return nil
}

func (h *P2PHost) PutValue(ctx context.Context, key string, value []byte, opts ...routing.Option) (err error) {
	return h.dht.PutValue(ctx, key, value, opts...)
}

func (h *P2PHost) GetValue(ctx context.Context, key string, opts ...routing.Option) ([]byte, error) {
	return h.dht.GetValue(ctx, key, opts...)
}

// get privkey, save it to local path
func getPrivKey(path string) (crypto.PrivKey, error) {
	if _, err := os.Stat(path); err != nil {
		// file not exists, create a new one
		keyFile, err := os.Create(path)
		if err != nil {
			return nil, errors.WithStack(err)
		}
		defer keyFile.Close()
		priv, _, err := crypto.GenerateKeyPairWithReader(crypto.RSA, keyBits, rand.Reader)
		if err != nil {
			return nil, errors.WithStack(err)
		}
		raw, err := crypto.MarshalPrivateKey(priv)
		if err != nil {
			return nil, errors.WithStack(err)
		}
		if _, err := keyFile.Write(raw); err != nil {
			return nil, errors.WithStack(err)
		}
	}
	// open key file
	keyFile, err := os.Open(path)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	defer keyFile.Close()
	if data, err := io.ReadAll(keyFile); err != nil {
		return nil, errors.WithStack(err)
	} else {
		privKey, err := crypto.UnmarshalPrivateKey(data)
		if err != nil {
			return nil, errors.WithStack(err)
		}
		return privKey, nil
	}
}

// newGooseQUICConnManagerFactory builds a libp2p.QUICReuse constructor that preserves
// go-libp2p's default ResourceManager ConnContext and VerifySourceAddress hooks while
// allowing quicreuse.OverrideListenUDP to intercept UDP sockets.
func newGooseQUICConnManagerFactory(onCreated func(*quicreuse.ConnManager)) func(quic.StatelessResetKey, quic.TokenGeneratorKey, network.ResourceManager, ...quicreuse.Option) (*quicreuse.ConnManager, error) {
	return func(
		key quic.StatelessResetKey,
		tokenGenerator quic.TokenGeneratorKey,
		rm network.ResourceManager,
		opts ...quicreuse.Option,
	) (*quicreuse.ConnManager, error) {
		baseOpts := []quicreuse.Option{
			quicreuse.ConnContext(func(ctx context.Context, clientInfo *quic.ClientInfo) (context.Context, error) {
				addr, err := quicreuse.ToQuicMultiaddr(clientInfo.RemoteAddr, quic.Version1)
				if err != nil {
					addr = nil
				}
				scope, err := rm.OpenConnection(network.DirInbound, false, addr)
				if err != nil {
					return ctx, err
				}
				ctx = network.WithConnManagementScope(ctx, scope)
				context.AfterFunc(ctx, func() {
					scope.Done()
				})
				return ctx, nil
			}),
			quicreuse.VerifySourceAddress(func(addr net.Addr) bool {
				return rm.VerifySourceAddress(addr)
			}),
		}
		baseOpts = append(baseOpts, opts...)
		cm, err := quicreuse.NewConnManager(key, tokenGenerator, baseOpts...)
		if err != nil {
			return nil, err
		}
		if onCreated != nil {
			onCreated(cm)
		}
		return cm, nil
	}
}

func hasIPOrDNSComponent(addr ma.Multiaddr) bool {
	if len(addr) == 0 {
		return false
	}
	first, _ := ma.SplitFirst(addr)
	if first == nil {
		return false
	}
	switch first.Protocol().Code {
	case ma.P_IP4, ma.P_IP6, ma.P_IP6ZONE, ma.P_DNS, ma.P_DNS4, ma.P_DNS6, ma.P_DNSADDR:
		return true
	}
	return false
}

// filterAdvertisedAddrs strips non-public (private/inner LAN, CGNAT, loopback,
// link-local) addresses and Goose's own virtual TUN interface addresses from
// libp2p's advertised multiaddrs. Keeping only globally routable addresses and
// public /p2p-circuit relay addresses prevents peers from dialing inner IPs
// through forwarded Goose CIDRs (Goose-over-Goose hairpins).
func filterAdvertisedAddrs(addrs []ma.Multiaddr) []ma.Multiaddr {
	var tunIfIPs []net.IP
	if iface, err := net.InterfaceByName("goose"); err == nil {
		if ifAddrs, err := iface.Addrs(); err == nil {
			for _, a := range ifAddrs {
				if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
					tunIfIPs = append(tunIfIPs, ipNet.IP)
				}
			}
		}
	}
	var cfgIP net.IP
	if options.LocalAddr != "" {
		if ip, _, err := net.ParseCIDR(options.LocalAddr); err == nil {
			cfgIP = ip
		}
	}

	out := make([]ma.Multiaddr, 0, len(addrs))
	for _, addr := range addrs {
		// Drop any IP/DNS multiaddr that is not globally routable (RFC 1918,
		// RFC 6598 CGNAT, loopback, link-local, ULA, etc.). Public /p2p-circuit
		// and bare /p2p-circuit multiaddrs are preserved.
		if hasIPOrDNSComponent(addr) && !manet.IsPublicAddr(addr) {
			continue
		}
		if ipStr, err := addr.ValueForProtocol(ma.P_IP4); err == nil {
			if ip := net.ParseIP(ipStr); ip != nil {
				if wire.IsLocalTunnelIP(ip) || (cfgIP != nil && cfgIP.Equal(ip)) {
					continue
				}
				isTunIf := false
				for _, tip := range tunIfIPs {
					if tip.Equal(ip) {
						isTunIf = true
						break
					}
				}
				if isTunIf {
					continue
				}
			}
		}
		out = append(out, addr)
	}
	return out
}

// create libp2p node
// circuit relay need to be enabled to hide the real server ip.
func createHost(peerSource func(ctx context.Context, numPeers int) <-chan peer.AddrInfo) (host.Host, *dht.IpfsDHT, *udpmux.Mux, *quicreuse.ConnManager, error) {

	folder := fmt.Sprintf("data/%s", strings.ReplaceAll(options.Namespace, "-", "_"))
	if err := os.MkdirAll(folder, 0644); err != nil {
		return nil, nil, nil, nil, errors.WithStack(err)
	}
	keyPath := fmt.Sprintf("%s/keyfile", folder)
	priv, err := getPrivKey(keyPath)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	// resource manager
	limits := getResourceLimits()
	mgr, err := rcmgr.NewResourceManager(
		rcmgr.NewFixedLimiter(limits),
		rcmgr.WithLimitPerSubnet(
			[]rcmgr.ConnLimitPerSubnet{
				{
					ConnCount:    128,
					PrefixLength: 32,
				},
			},
			nil,
		),
	)
	if err != nil {
		return nil, nil, nil, nil, errors.WithStack(err)
	}

	listenAddr := "/ip4/0.0.0.0/udp/4001/quic-v1"
	if testing.Testing() {
		// Use an ephemeral loopback port during go test so parallel test packages
		// and any live goose instance on :4001 never collide.
		listenAddr = "/ip4/127.0.0.1/udp/0/quic-v1"
	}

	mux := udpmux.New()
	var qcm *quicreuse.ConnManager
	var idht *dht.IpfsDHT
	opts := []libp2p.Option{
		libp2p.ListenAddrStrings(listenAddr),
		libp2p.AddrsFactory(filterAdvertisedAddrs),
		libp2p.NonPublicAddrPublishing(false),
		libp2p.Identity(priv),
		// Share the underlying UDP socket between libp2p QUIC and udpmux direct-UDP transports.
		libp2p.QUICReuse(
			newGooseQUICConnManagerFactory(func(cm *quicreuse.ConnManager) { qcm = cm }),
			quicreuse.OverrideListenUDP(mux.ListenUDP),
		),
		// enable relay
		libp2p.EnableRelay(),
		// enable node to use relay for wire communication
		libp2p.EnableAutoRelay(autorelay.WithPeerSource(peerSource), autorelay.WithNumRelays(4), autorelay.WithMinCandidates(1)),
		libp2p.EnableRelayService(),
		// hole punching
		libp2p.EnableHolePunching(),
		libp2p.ResourceManager(mgr),
		// must disable metrics, because metrics is buggy
		libp2p.DisableMetrics(),
		// disable blackhole detector
		libp2p.UDPBlackHoleSuccessCounter(nil),
		libp2p.IPv6BlackHoleSuccessCounter(nil),
		libp2p.Transport(quic_transport.NewTransport),
		// libp2p.DefaultTransports,
		libp2p.DefaultMuxers,
		libp2p.DefaultSecurity,
		// enable routing
		libp2p.Routing(func(h host.Host) (routing.PeerRouting, error) {
			ctx := context.Background()
			idht, err = dht.New(h, dht.Mode(dht.ModeServer))
			if err != nil {
				return nil, err
			}
			if err = idht.Bootstrap(ctx); err != nil {
				logger.Fatal(err)
			}
			return idht, err
		}),
	}

	if options.Private {
		opts = append(opts, libp2p.ForceReachabilityPrivate())
	} else {
		opts = append(opts, libp2p.ForceReachabilityPublic())
	}

	h, err := libp2p.New(opts...)
	if err != nil {
		return nil, nil, nil, nil, errors.WithStack(err)
	}
	return h, idht, mux, qcm, nil
}
