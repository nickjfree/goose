package routing

import (
	"context"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nickjfree/goose/pkg/message"
	"github.com/nickjfree/goose/pkg/routing/fakeip"
	"github.com/nickjfree/goose/pkg/wire"
)

func announced(t *testing.T, r *Router, p *Port) string {
	t.Helper()
	routings, err := r.getRoutingsForPort(p)
	if err != nil {
		t.Fatalf("getRoutingsForPort: %s", err)
	}
	parts := make([]string, 0, len(routings))
	for _, entry := range routings {
		parts = append(parts, entry.Network.String())
	}
	return strings.Join(parts, ",")
}

func countNetwork(list, network string) int {
	if list == "" {
		return 0
	}
	n := 0
	for _, item := range strings.Split(list, ",") {
		if item == network {
			n++
		}
	}
	return n
}

// fake-ip host routes stay on the tunnel announce with or without 0.0.0.0/0
func TestFakeIPRoutingsStayWithoutDefaultRoute(t *testing.T) {

	r := testRouter(t)
	r.fakeIP = fakeip.NewFakeIPManager("11.0.0.0/16", "", "")
	tunnel := testPort("tun/goose")
	exit := testPort("ipfs/QmExit")
	peer := testPort("ipfs/QmPeer")

	got := announced(t, r, tunnel)
	if countNetwork(got, "11.0.0.0/16") != 1 || countNetwork(got, "8.8.8.8/32") != 1 {
		t.Errorf("empty table: got %s, want 11.0.0.0/16 and 8.8.8.8/32 once", got)
	}

	addRoute(t, r, "0.0.0.0/0", exit, 1, "", "")
	addRoute(t, r, "10.1.1.0/24", exit, 1, "", "")
	got = announced(t, r, tunnel)
	if countNetwork(got, "11.0.0.0/16") != 1 || countNetwork(got, "8.8.8.8/32") != 1 {
		t.Errorf("with default route: got %s, want fake range and 8.8.8.8/32 once", got)
	}
	if countNetwork(got, "0.0.0.0/0") != 0 {
		t.Errorf("tunnel announce included 0.0.0.0/0: %s", got)
	}
	if countNetwork(got, "10.1.1.0/24") != 1 {
		t.Errorf("tunnel announce dropped 10.1.1.0/24: %s", got)
	}

	got = announced(t, r, peer)
	if countNetwork(got, "0.0.0.0/0") != 1 || countNetwork(got, "10.1.1.0/24") != 1 {
		t.Errorf("peer announce: got %s, want 0.0.0.0/0 and 10.1.1.0/24", got)
	}
	if countNetwork(got, "8.8.8.8/32") != 0 || countNetwork(got, "11.0.0.0/16") != 0 {
		t.Errorf("fake-ip prefixes leaked to a peer: %s", got)
	}
}

type chanWire struct {
	wire.BaseWire
	endpoint string
	inCh     chan message.Message
	closed   chan struct{}
	once     sync.Once
	rateBps  int64
	outBytes atomic.Int64
}

func newChanWire(endpoint string, cap int, rateBps int64) *chanWire {
	return &chanWire{
		endpoint: endpoint,
		inCh:     make(chan message.Message, cap),
		closed:   make(chan struct{}),
		rateBps:  rateBps,
	}
}

func (w *chanWire) Endpoint() string { return w.endpoint }
func (w *chanWire) Address() net.IP  { return net.IPv4(127, 0, 0, 1) }

func (w *chanWire) Decode(msg *message.Message) error {
	select {
	case m := <-w.inCh:
		*msg = m
		return nil
	case <-w.closed:
		return io.EOF
	}
}

func (w *chanWire) Encode(msg *message.Message) error {
	if msg.Type == message.MessageTypePacket {
		pkt := msg.Payload.(message.Packet)
		if w.rateBps > 0 {
			dur := time.Duration(float64(len(pkt.Data)*8) / float64(w.rateBps) * float64(time.Second))
			select {
			case <-time.After(dur):
			case <-w.closed:
				return io.EOF
			}
		}
		w.outBytes.Add(int64(len(pkt.Data)))
	}
	return nil
}

func (w *chanWire) Close() error {
	w.once.Do(func() { close(w.closed) })
	return nil
}

// A congested slow peer must never stall handleTraffic or cause drops for fast peers
// sharing the same ingress port.
func TestWritePacketNonBlockingIsolatesSlowPeer(t *testing.T) {
	origOut := logger.Writer()
	logger.SetOutput(io.Discard)
	defer logger.SetOutput(origOut)

	r := NewRouter("192.168.85.1/24", WithMaxMetric(5))
	defer r.Close()

	attach := func(w wire.Wire) *Port {
		ctx, cancel := context.WithCancel(context.Background())
		p := &Port{
			w:        w,
			router:   r,
			output:   make(chan message.Packet, portBufferSize),
			announce: make(chan message.Routing, 8),
			closeFunc: func() error {
				cancel()
				return w.Close()
			},
			ctx: ctx,
		}
		go func() { _ = p.handleOutput() }()
		_ = r.RegisterPort(p)
		return p
	}

	ingress := newChanWire("ipfs/QmUpstream", 128, 0)
	_ = attach(ingress)
	defer ingress.Close()

	slowW := newChanWire("ipfs/QmSlow", 64, 5_000_000) // 5 Mbps cap
	fastW := newChanWire("ipfs/QmFast", 64, 0)         // unconstrained
	slowP := attach(slowW)
	fastP := attach(fastW)
	defer slowP.Close()
	defer fastP.Close()

	addRoute(t, r, "192.168.100.1/32", slowP, 2, "", "")
	addRoute(t, r, "192.168.100.2/32", fastP, 2, "", "")

	payload := make([]byte, 1000)
	slowDst := net.IPv4(192, 168, 100, 1)
	fastDst := net.IPv4(192, 168, 100, 2)
	src := net.IPv4(8, 8, 8, 8)

	// Flood slow peer (20 Mbps > 5 Mbps cap) and fast peer (30 Mbps) simultaneously.
	// With non-blocking WritePacket, slowP drops its own excess while fastP loses 0 packets.
	var fastSent, fastIngressDrop atomic.Int64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	sendLoop := func(dst net.IP, mbps float64, track bool) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			step := time.Duration(float64(len(payload)*8) / (mbps * 1e6) * float64(time.Second))
			ticker := time.NewTicker(step)
			defer ticker.Stop()
			for {
				select {
				case <-stop:
					return
				case <-ticker.C:
					msg := message.Message{
						Type: message.MessageTypePacket,
						Payload: message.Packet{
							Src: src, Dst: dst, TTL: 32, Data: payload,
						},
					}
					if track {
						fastSent.Add(1)
					}
					select {
					case ingress.inCh <- msg:
					default:
						if track {
							fastIngressDrop.Add(1)
						}
					}
				}
			}
		}()
	}

	sendLoop(slowDst, 20.0, false)
	sendLoop(fastDst, 30.0, true)

	time.Sleep(1200 * time.Millisecond)
	close(stop)
	wg.Wait()
	time.Sleep(30 * time.Millisecond)

	if slowP.pktDrop.Load() == 0 {
		t.Fatalf("expected slow peer to drop excess packets when saturated, got 0 drops")
	}
	if fastIngressDrop.Load() > 0 {
		t.Fatalf("fast peer suffered %d/%d ingress drops due to slow peer HoL blocking",
			fastIngressDrop.Load(), fastSent.Load())
	}
	fastGot := fastW.outBytes.Load() / int64(len(payload))
	if fastGot < fastSent.Load()-5 {
		t.Fatalf("fast peer delivered %d/%d packets, expected full delivery", fastGot, fastSent.Load())
	}
}

// Verify RWMutex FindDestPort runs safely concurrently with refreshRoutings.
func TestConcurrentFindDestPortAndRefresh(t *testing.T) {
	r := testRouter(t)
	p := testPort("ipfs/QmPeer1")
	_, network, _ := net.ParseCIDR("10.5.29.245/32")
	if err := r.routeTable.Insert(&routingEntry{
		network:   *network,
		port:      p,
		metric:    2,
		origin:    "QmPeer1",
		name:      "peer1",
		updatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("insert route: %v", err)
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dst := net.IPv4(10, 5, 29, 245)
			for {
				select {
				case <-stop:
					return
				default:
					got, err := r.FindDestPort(dst)
					if err != nil || got != p {
						t.Errorf("FindDestPort = (%v, %v), want (%v, nil)", got, err, p)
						return
					}
				}
			}
		}()
	}

	for i := 0; i < 5; i++ {
		if err := r.refreshRoutings(); err != nil {
			t.Fatalf("refreshRoutings: %v", err)
		}
	}
	close(stop)
	wg.Wait()
}
