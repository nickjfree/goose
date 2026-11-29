package fakeip

import (
	"encoding/binary"
	"log"
	"net"
	"os"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/pkg/errors"

	"github.com/nickjfree/goose/pkg/message"
)

var (
	logger = log.New(os.Stdout, "fakeip: ", log.LstdFlags|log.Lshortfile)
)

// RFC 9460. gopacket has no names for these. An HTTPS or SVCB answer can
// carry the real address in ipv4hint and send the client around the fake A record.
const (
	dnsTypeSVCB  layers.DNSType = 64
	dnsTypeHTTPS layers.DNSType = 65
)

func responseCarriesSVCB(dns *layers.DNS) bool {
	for _, q := range dns.Questions {
		if q.Type == dnsTypeSVCB || q.Type == dnsTypeHTTPS {
			return true
		}
	}
	for _, section := range [][]layers.DNSResourceRecord{dns.Answers, dns.Authorities, dns.Additionals} {
		for _, rr := range section {
			if rr.Type == dnsTypeSVCB || rr.Type == dnsTypeHTTPS {
				return true
			}
		}
	}
	return false
}

// checksum layer
type ChecksumLayer interface {
	SetNetworkLayerForChecksum(gopacket.NetworkLayer) error
}

// isUDPPort53Response quickly checks raw IPv4+UDP header bytes to avoid invoking
// gopacket on non-DNS traffic (which accounts for >99% of packets).
func isUDPPort53Response(data []byte) bool {
	if len(data) < 28 || (data[0]>>4) != 4 || data[9] != 17 {
		return false
	}
	ihl := int(data[0]&0x0f) * 4
	if ihl < 20 || len(data) < ihl+8 {
		return false
	}
	// DNS responses arrive from UDP source port 53 (or destination port 53 if swapped).
	srcPort := binary.BigEndian.Uint16(data[ihl : ihl+2])
	dstPort := binary.BigEndian.Uint16(data[ihl+2 : ihl+4])
	return srcPort == 53 || dstPort == 53
}

// csumUpdate16 incrementally updates an RFC 1071/1624 1's-complement checksum when
// replacing a 16-bit word oldVal with newVal.
func csumUpdate16(hc, oldVal, newVal uint16) uint16 {
	sum := uint32(^hc) + uint32(^oldVal) + uint32(newVal)
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// rewriteIPv4Addr updates either the IPv4 source (isSrc=true) or destination address
// in-place and fixes the IPv4 header and TCP/UDP pseudo-header checksums per RFC 1624.
func rewriteIPv4Addr(data []byte, isSrc bool, newIP net.IP) bool {
	if len(data) < 20 || (data[0]>>4) != 4 {
		return false
	}
	ihl := int(data[0]&0x0f) * 4
	if ihl < 20 || len(data) < ihl {
		return false
	}
	new4 := newIP.To4()
	if new4 == nil {
		return false
	}

	off := 16
	if isSrc {
		off = 12
	}
	oldHi := binary.BigEndian.Uint16(data[off : off+2])
	oldLo := binary.BigEndian.Uint16(data[off+2 : off+4])
	newHi := binary.BigEndian.Uint16(new4[0:2])
	newLo := binary.BigEndian.Uint16(new4[2:4])

	copy(data[off:off+4], new4)

	ipCsum := binary.BigEndian.Uint16(data[10:12])
	ipCsum = csumUpdate16(ipCsum, oldHi, newHi)
	ipCsum = csumUpdate16(ipCsum, oldLo, newLo)
	binary.BigEndian.PutUint16(data[10:12], ipCsum)

	// Only update L4 checksums on the first IP fragment (fragment offset == 0).
	if binary.BigEndian.Uint16(data[6:8])&0x1fff != 0 {
		return true
	}
	switch data[9] {
	case 6: // TCP
		if len(data) >= ihl+18 {
			tcpCsum := binary.BigEndian.Uint16(data[ihl+16 : ihl+18])
			tcpCsum = csumUpdate16(tcpCsum, oldHi, newHi)
			tcpCsum = csumUpdate16(tcpCsum, oldLo, newLo)
			binary.BigEndian.PutUint16(data[ihl+16:ihl+18], tcpCsum)
		}
	case 17: // UDP
		if len(data) >= ihl+8 {
			udpCsum := binary.BigEndian.Uint16(data[ihl+6 : ihl+8])
			// RFC 768: 0x0000 means checksum disabled; non-zero checksum yielding 0 becomes 0xFFFF.
			if udpCsum != 0 {
				udpCsum = csumUpdate16(udpCsum, oldHi, newHi)
				udpCsum = csumUpdate16(udpCsum, oldLo, newLo)
				if udpCsum == 0 {
					udpCsum = 0xffff
				}
				binary.BigEndian.PutUint16(data[ihl+6:ihl+8], udpCsum)
			}
		}
	}
	return true
}

func (manager *FakeIPManager) fakeDnsResponse(p *message.Packet) (bool, error) {
	if !isUDPPort53Response(p.Data) {
		return false, nil
	}

	packet := gopacket.NewPacket(p.Data, layers.LayerTypeIPv4, gopacket.Default)

	modified := false

	if ipLayer := packet.Layer(layers.LayerTypeIPv4); ipLayer != nil {
		ip := ipLayer.(*layers.IPv4)
		// must be udp packet
		if udpLayer := packet.Layer(layers.LayerTypeUDP); udpLayer != nil {
			udp := udpLayer.(*layers.UDP)
			// decode dns layer
			if dnsLayer := packet.Layer(layers.LayerTypeDNS); dnsLayer != nil {
				dns := dnsLayer.(*layers.DNS)
				// we only want response packet
				if !dns.QR {
					return false, nil
				}
				// block SVCB/HTTPS responses. the client then uses the rewritten A record
				if responseCarriesSVCB(dns) {
					return true, nil
				}
				// modify the dns answers
				for i, ans := range dns.Answers {
					if ans.Type == layers.DNSTypeA && !ans.IP.Equal(net.IPv4(8, 8, 8, 8)) && !ans.IP.Equal(net.IPv4(8, 8, 4, 4)) {
						// skip matched name or ip
						if manager.rule != nil {
							if manager.rule.MatchDomain(string(ans.Name)) {
								return false, nil
							}
							if manager.rule.MatchDomain(ans.IP.String()) {
								return false, nil
							}
						}
						fakeIP, err := manager.alloc(string(ans.Name), ans.IP)
						if err != nil {
							return false, err
						}
						// replace anwser to fake ip
						dns.Answers[i].IP = fakeIP
						modified = true
					}
				}
				// handle NXDomain
				// we apply custome dns records here as a fallback, if there are any.
				if dns.ResponseCode == layers.DNSResponseCodeNXDomain {
					if len(dns.Questions) == 1 {
						ips := manager.GetNameRecord(string(dns.Questions[0].Name))
						if len(ips) > 0 {
							for _, ip := range ips {
								aRecord := layers.DNSResourceRecord{
									Name:  dns.Questions[0].Name, // Name of the domain
									Type:  layers.DNSTypeA,       // Type A (IPv4 address)
									Class: layers.DNSClassIN,     // Class IN (Internet)
									TTL:   180,                   // Time to Live
									IP:    ip,                    // IPv4 address
								}
								// Add the A record to the answer section
								dns.Answers = append(dns.Answers, aRecord)
							}
							dns.ANCount = uint16(len(ips))
							dns.ResponseCode = layers.DNSResponseCodeNoErr
							modified = true
						}
					}
				}
				// serialize the modifyed packet
				if modified {
					buffer := gopacket.NewSerializeBuffer()
					options := gopacket.SerializeOptions{
						ComputeChecksums: true,
						FixLengths:       true,
					}
					udp.SetNetworkLayerForChecksum(ip)
					if err := gopacket.SerializePacket(buffer, options, packet); err != nil {
						return false, errors.WithStack(err)
					}
					p.Data = buffer.Bytes()
				}
			}
		}
	}
	return false, nil
}

// replace fake ip to real ip
func (manager *FakeIPManager) dNAT(p *message.Packet) error {
	if len(p.Data) < 20 || (p.Data[0]>>4) != 4 {
		return nil
	}
	if dst := manager.toReal(net.IP(p.Data[16:20])); dst != nil {
		if rewriteIPv4Addr(p.Data, false, *dst) {
			p.Dst = *dst
		}
	}
	return nil
}

// replace real src ip to fake ip
func (manager *FakeIPManager) sNAT(p *message.Packet) error {
	if len(p.Data) < 20 || (p.Data[0]>>4) != 4 {
		return nil
	}
	if src := manager.toFake(net.IP(p.Data[12:16])); src != nil {
		if rewriteIPv4Addr(p.Data, true, *src) {
			p.Src = *src
		}
	}
	return nil
}

// replace dst ipaddress
func (manager *FakeIPManager) Ingress(p *message.Packet) (bool, error) {
	return false, manager.dNAT(p)
}

// replace src ipaddress
func (manager *FakeIPManager) Egress(p *message.Packet) (bool, error) {
	drop, err := manager.fakeDnsResponse(p)
	if err != nil || drop {
		return drop, err
	}
	// replace src ip to fake ip
	if err := manager.sNAT(p); err != nil {
		return false, err
	}
	return false, nil
}
