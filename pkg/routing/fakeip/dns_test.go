package fakeip

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/nickjfree/goose/pkg/message"
)

func appendDNSName(buf []byte, name string) []byte {
	for _, label := range bytes.Split([]byte(name), []byte(".")) {
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	return append(buf, 0)
}

func appendRR(buf []byte, name string, typ uint16, rdata []byte) []byte {
	buf = appendDNSName(buf, name)
	hdr := make([]byte, 10)
	binary.BigEndian.PutUint16(hdr[0:], typ)
	binary.BigEndian.PutUint16(hdr[2:], 1)
	binary.BigEndian.PutUint32(hdr[4:], 60)
	binary.BigEndian.PutUint16(hdr[8:], uint16(len(rdata)))
	buf = append(buf, hdr...)
	return append(buf, rdata...)
}

// qr marks a response. qtype is the question type. answers and additionals are raw rdata records.
func dnsPacket(t *testing.T, qr bool, qtype uint16, answers, additionals [][2]interface{}) []byte {
	t.Helper()
	payload := make([]byte, 12)
	binary.BigEndian.PutUint16(payload[0:], 0x1234)
	if qr {
		binary.BigEndian.PutUint16(payload[2:], 0x8180)
	} else {
		binary.BigEndian.PutUint16(payload[2:], 0x0100)
	}
	binary.BigEndian.PutUint16(payload[4:], 1)
	binary.BigEndian.PutUint16(payload[6:], uint16(len(answers)))
	binary.BigEndian.PutUint16(payload[10:], uint16(len(additionals)))
	payload = appendDNSName(payload, "example.com")
	q := make([]byte, 4)
	binary.BigEndian.PutUint16(q[0:], qtype)
	binary.BigEndian.PutUint16(q[2:], 1)
	payload = append(payload, q...)
	for _, rr := range answers {
		payload = appendRR(payload, "example.com", rr[0].(uint16), rr[1].([]byte))
	}
	for _, rr := range additionals {
		payload = appendRR(payload, "example.com", rr[0].(uint16), rr[1].([]byte))
	}

	ip := &layers.IPv4{
		Version:  4,
		TTL:      64,
		Protocol: layers.IPProtocolUDP,
		SrcIP:    net.IPv4(8, 8, 8, 8),
		DstIP:    net.IPv4(10, 0, 0, 2),
	}
	udp := &layers.UDP{SrcPort: 53, DstPort: 5353}
	if !qr {
		udp.SrcPort = 5353
		udp.DstPort = 53
	}
	udp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{
		ComputeChecksums: true,
		FixLengths:       true,
	}, ip, udp, gopacket.Payload(payload))
	if err != nil {
		t.Fatalf("serialize: %s", err)
	}
	return buf.Bytes()
}

// priority 1, owner name as target, ipv4hint
func httpsRData(ip net.IP) []byte {
	return append([]byte{0x00, 0x01, 0x00, 0x00, 0x04, 0x00, 0x04}, ip.To4()...)
}

func answerIP(t *testing.T, data []byte) net.IP {
	t.Helper()
	packet := gopacket.NewPacket(data, layers.LayerTypeIPv4, gopacket.Default)
	dnsLayer := packet.Layer(layers.LayerTypeDNS)
	if dnsLayer == nil {
		t.Fatal("dns layer missing")
	}
	dns := dnsLayer.(*layers.DNS)
	if len(dns.Answers) != 1 || dns.Answers[0].Type != layers.DNSTypeA {
		t.Fatalf("answers = %+v", dns.Answers)
	}
	return dns.Answers[0].IP
}

func TestEgressDropsSVCBAndHTTPSResponses(t *testing.T) {
	manager := NewFakeIPManager("11.0.0.0/16", "", "")
	real := net.IPv4(1, 2, 3, 4).To4()
	hint := net.IPv4(9, 9, 9, 9).To4()

	a := dnsPacket(t, true, 1, [][2]interface{}{{uint16(1), []byte(real)}}, nil)
	packet := &message.Packet{Data: append([]byte(nil), a...)}
	drop, err := manager.Egress(packet)
	if err != nil || drop {
		t.Fatalf("A response drop=%v err=%v", drop, err)
	}
	if got := answerIP(t, packet.Data); !got.Equal(net.IPv4(11, 0, 0, 1)) {
		t.Fatalf("rewritten A = %s, want 11.0.0.1", got)
	}

	cases := []struct {
		name        string
		qtype       uint16
		answers     [][2]interface{}
		additionals [][2]interface{}
	}{
		{"https answer", 65, [][2]interface{}{{uint16(65), httpsRData(hint)}}, nil},
		{"svcb answer", 64, [][2]interface{}{{uint16(64), httpsRData(hint)}}, nil},
		{"https nodata", 65, nil, nil},
		{"a plus https additional", 1, [][2]interface{}{{uint16(1), []byte(real)}}, [][2]interface{}{{uint16(65), httpsRData(hint)}}},
	}
	for _, tc := range cases {
		raw := dnsPacket(t, true, tc.qtype, tc.answers, tc.additionals)
		original := append([]byte(nil), raw...)
		pkt := &message.Packet{Data: raw}
		drop, err := manager.Egress(pkt)
		if err != nil {
			t.Fatalf("%s: %s", tc.name, err)
		}
		if !drop {
			t.Fatalf("%s: response was forwarded", tc.name)
		}
		if !bytes.Equal(pkt.Data, original) {
			t.Fatalf("%s: dropped packet was modified", tc.name)
		}
	}

	query := dnsPacket(t, false, 65, nil, nil)
	queryOriginal := append([]byte(nil), query...)
	queryPacket := &message.Packet{Data: query}
	drop, err = manager.Egress(queryPacket)
	if err != nil || drop {
		t.Fatalf("HTTPS query drop=%v err=%v", drop, err)
	}
	if !bytes.Equal(queryPacket.Data, queryOriginal) {
		t.Fatal("HTTPS query was modified")
	}
}

func TestFakeIPExpirationAndPoolReuse(t *testing.T) {
	manager := NewFakeIPManager("11.0.0.0/30", "", "")
	real1 := net.IPv4(1, 1, 1, 1)
	real2 := net.IPv4(2, 2, 2, 2)
	real3 := net.IPv4(3, 3, 3, 3)

	fake1, err := manager.alloc("one.example", real1)
	if err != nil {
		t.Fatalf("alloc real1: %s", err)
	}
	fake2, err := manager.alloc("two.example", real2)
	if err != nil {
		t.Fatalf("alloc real2: %s", err)
	}

	// age both entries by 20h, then touch fake1 so its timer resets
	base := time.Now()
	manager.mu.Lock()
	for _, item := range manager.trackings {
		item.Updated.Store(base.Add(-20 * time.Hour).UnixNano())
	}
	manager.mu.Unlock()

	if got := manager.toReal(fake1); got == nil || !got.Equal(real1) {
		t.Fatalf("toReal(fake1) = %v, want %s", got, real1)
	}

	// 5h later: real2 is 25h old (>= 24h) and expires; real1 was recently touched and stays
	manager.expire(base.Add(5 * time.Hour))

	if got := manager.toReal(fake2); got != nil {
		t.Fatalf("expected fake2 to expire, still mapped to %s", got)
	}
	if got := manager.Domain(real2); got != "" {
		t.Fatalf("expected domain for real2 to be cleared, got %s", got)
	}
	if got := manager.toReal(fake1); got == nil || !got.Equal(real1) {
		t.Fatalf("expected fake1 to remain active, got %v", got)
	}

	// freed fake2 IP is returned to the pool and reused for real3
	fake3, err := manager.alloc("three.example", real3)
	if err != nil {
		t.Fatalf("alloc real3: %s", err)
	}
	if !fake3.Equal(fake2) {
		t.Fatalf("expected reused fake IP %s, got %s", fake2, fake3)
	}

	// expired custom name records are removed from nameServer map
	manager.SetNameRecord("peer.goose", net.IPv4(192, 168, 1, 10))
	manager.expire(time.Now().Add(4 * time.Minute))
	manager.mu.Lock()
	_, exists := manager.nameServer["peer.goose"]
	manager.mu.Unlock()
	if exists {
		t.Fatal("expected expired nameServer entry to be deleted")
	}
}

func TestNATIncrementalChecksumMatchesGopacket(t *testing.T) {
	mgr := NewFakeIPManager("11.0.0.0/16", "", "")
	realIP := net.IPv4(142, 250, 80, 46).To4()
	clientIP := net.IPv4(192, 168, 32, 10).To4()

	// Seed realIP -> fakeIP mapping via a DNS A response.
	dnsResp := dnsPacket(t, true, 1, [][2]interface{}{{uint16(1), []byte(realIP)}}, nil)
	dnsPkt := &message.Packet{Data: append([]byte(nil), dnsResp...)}
	if drop, err := mgr.Egress(dnsPkt); err != nil || drop {
		t.Fatalf("seed DNS response: drop=%v err=%v", drop, err)
	}
	fakeIP := answerIP(t, dnsPkt.Data).To4()

	serialize := func(l ...gopacket.SerializableLayer) []byte {
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{
			ComputeChecksums: true,
			FixLengths:       true,
		}, l...); err != nil {
			t.Fatalf("serialize: %v", err)
		}
		return append([]byte(nil), buf.Bytes()...)
	}

	payload := gopacket.Payload(make([]byte, 960))
	for i := range payload {
		payload[i] = byte(i*3 + 1)
	}

	// 1. TCP dNAT (client -> fakeIP becomes client -> realIP)
	ipOut := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: clientIP, DstIP: fakeIP}
	tcpOut := &layers.TCP{SrcPort: 54321, DstPort: 443, Seq: 100, Ack: 200, ACK: true, Window: 65535}
	_ = tcpOut.SetNetworkLayerForChecksum(ipOut)
	rawTCP := serialize(ipOut, tcpOut, payload)

	ipOutWant := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: clientIP, DstIP: realIP}
	tcpOutWant := &layers.TCP{SrcPort: 54321, DstPort: 443, Seq: 100, Ack: 200, ACK: true, Window: 65535}
	_ = tcpOutWant.SetNetworkLayerForChecksum(ipOutWant)
	wantTCP := serialize(ipOutWant, tcpOutWant, payload)

	pkt := &message.Packet{Src: clientIP, Dst: fakeIP, Data: rawTCP}
	if drop, err := mgr.Ingress(pkt); err != nil || drop {
		t.Fatalf("TCP Ingress dNAT: drop=%v err=%v", drop, err)
	}
	if !pkt.Dst.Equal(realIP) || !bytes.Equal(pkt.Data, wantTCP) {
		t.Fatalf("TCP dNAT mismatch:\ngot  dst=%v ipCsum=%x tcpCsum=%x\nwant dst=%v ipCsum=%x tcpCsum=%x",
			pkt.Dst, pkt.Data[10:12], pkt.Data[36:38], realIP, wantTCP[10:12], wantTCP[36:38])
	}

	// 2. TCP sNAT (realIP -> client becomes fakeIP -> client)
	ipIn := &layers.IPv4{Version: 4, IHL: 5, TTL: 56, Protocol: layers.IPProtocolTCP, SrcIP: realIP, DstIP: clientIP}
	tcpIn := &layers.TCP{SrcPort: 443, DstPort: 54321, Seq: 200, Ack: 100, ACK: true, Window: 65535}
	_ = tcpIn.SetNetworkLayerForChecksum(ipIn)
	rawTCPIn := serialize(ipIn, tcpIn, payload)

	ipInWant := &layers.IPv4{Version: 4, IHL: 5, TTL: 56, Protocol: layers.IPProtocolTCP, SrcIP: fakeIP, DstIP: clientIP}
	tcpInWant := &layers.TCP{SrcPort: 443, DstPort: 54321, Seq: 200, Ack: 100, ACK: true, Window: 65535}
	_ = tcpInWant.SetNetworkLayerForChecksum(ipInWant)
	wantTCPIn := serialize(ipInWant, tcpInWant, payload)

	pktIn := &message.Packet{Src: realIP, Dst: clientIP, Data: rawTCPIn}
	if drop, err := mgr.Egress(pktIn); err != nil || drop {
		t.Fatalf("TCP Egress sNAT: drop=%v err=%v", drop, err)
	}
	if !pktIn.Src.Equal(fakeIP) || !bytes.Equal(pktIn.Data, wantTCPIn) {
		t.Fatalf("TCP sNAT mismatch:\ngot  src=%v ipCsum=%x tcpCsum=%x\nwant src=%v ipCsum=%x tcpCsum=%x",
			pktIn.Src, pktIn.Data[10:12], pktIn.Data[36:38], fakeIP, wantTCPIn[10:12], wantTCPIn[36:38])
	}

	// 3. UDP with non-zero checksum and UDP with zero checksum (RFC 768)
	ipUDP := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: clientIP, DstIP: fakeIP}
	udp := &layers.UDP{SrcPort: 12345, DstPort: 443}
	_ = udp.SetNetworkLayerForChecksum(ipUDP)
	rawUDP := serialize(ipUDP, udp, payload)

	ipUDPWant := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: clientIP, DstIP: realIP}
	udpWant := &layers.UDP{SrcPort: 12345, DstPort: 443}
	_ = udpWant.SetNetworkLayerForChecksum(ipUDPWant)
	wantUDP := serialize(ipUDPWant, udpWant, payload)

	pktUDP := &message.Packet{Src: clientIP, Dst: fakeIP, Data: append([]byte(nil), rawUDP...)}
	if _, err := mgr.Ingress(pktUDP); err != nil {
		t.Fatalf("UDP Ingress dNAT: %v", err)
	}
	if !bytes.Equal(pktUDP.Data, wantUDP) {
		t.Fatalf("UDP dNAT mismatch: got csum=%x want=%x", pktUDP.Data[26:28], wantUDP[26:28])
	}

	rawUDPZero := append([]byte(nil), rawUDP...)
	rawUDPZero[26], rawUDPZero[27] = 0, 0
	pktUDPZero := &message.Packet{Src: clientIP, Dst: fakeIP, Data: rawUDPZero}
	if _, err := mgr.Ingress(pktUDPZero); err != nil {
		t.Fatalf("UDP zero-csum Ingress: %v", err)
	}
	if pktUDPZero.Data[26] != 0 || pktUDPZero.Data[27] != 0 {
		t.Fatalf("zero UDP checksum was modified to %x", pktUDPZero.Data[26:28])
	}
}

func BenchmarkFakeIPFastPath_PassThrough_1000B(b *testing.B) {
	mgr := NewFakeIPManager("11.0.0.0/16", "", "")
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(10, 5, 29, 245), DstIP: net.IPv4(192, 168, 32, 10)}
	tcp := &layers.TCP{SrcPort: 443, DstPort: 50000}
	_ = tcp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	_ = gopacket.SerializeLayers(buf, gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}, ip, tcp, gopacket.Payload(make([]byte, 960)))
	raw := append([]byte(nil), buf.Bytes()...)

	pkt := message.Packet{Src: ip.SrcIP, Dst: ip.DstIP, Data: raw}
	b.SetBytes(1000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = mgr.Ingress(&pkt)
		_, _ = mgr.Egress(&pkt)
	}
}

func BenchmarkFakeIPFastPath_Rewrite_1000B(b *testing.B) {
	mgr := NewFakeIPManager("11.0.0.0/16", "", "")
	realIP := net.IPv4(142, 250, 80, 46).To4()
	clientIP := net.IPv4(192, 168, 32, 10).To4()
	fakeIP, err := mgr.alloc("bench.example.com", realIP)
	if err != nil {
		b.Fatal(err)
	}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: clientIP, DstIP: fakeIP}
	tcp := &layers.TCP{SrcPort: 50000, DstPort: 443}
	_ = tcp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	_ = gopacket.SerializeLayers(buf, gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}, ip, tcp, gopacket.Payload(make([]byte, 960)))
	outRaw := append([]byte(nil), buf.Bytes()...)

	ipIn := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: realIP, DstIP: clientIP}
	tcpIn := &layers.TCP{SrcPort: 443, DstPort: 50000}
	_ = tcpIn.SetNetworkLayerForChecksum(ipIn)
	bufIn := gopacket.NewSerializeBuffer()
	_ = gopacket.SerializeLayers(bufIn, gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}, ipIn, tcpIn, gopacket.Payload(make([]byte, 960)))
	inRaw := append([]byte(nil), bufIn.Bytes()...)

	b.SetBytes(1000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		copy(outRaw[16:20], fakeIP.To4())
		outPkt := message.Packet{Src: clientIP, Dst: fakeIP, Data: outRaw}
		_, _ = mgr.Ingress(&outPkt)

		copy(inRaw[12:16], realIP)
		inPkt := message.Packet{Src: realIP, Dst: clientIP, Data: inRaw}
		_, _ = mgr.Egress(&inPkt)
	}
}
