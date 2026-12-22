package proto

import (
	"encoding/binary"
	"fmt"
	"net"
)

const (
	ethTypeIPv4 = 0x0800
	ethTypeIPv6 = 0x86dd
	ethTypeARP  = 0x0806
	ethTypeVLAN = 0x8100
	ethTypeQinQ = 0x88a8

	protoICMP  = 1
	protoTCP   = 6
	protoUDP   = 17
	protoICMP6 = 58
	protoARP   = 255
)

type Parsed struct {
	// Frame-relative offsets; zero means the corresponding header was not located.
	NetworkOffset   int
	TransportOffset int
	DNSOffset       int

	EthType uint16
	SrcMAC  string
	DstMAC  string

	L4Proto uint8

	SrcIP net.IP
	DstIP net.IP
	IPv4  *IPv4Info
	IPv6  *IPv6Info
	TCP   *TCPInfo
	UDP   *UDPInfo
	ICMP  *ICMPInfo
	ARP   *ARPInfo
	DNS   *DNSInfo
	HTTP  *HTTPInfo
}

func (p *Parsed) TransportPayload() []byte {
	switch {
	case p.TCP != nil:
		return p.TCP.Payload
	case p.UDP != nil:
		return p.UDP.Payload
	}
	return nil
}

func (p *Parsed) SrcPort() uint16 {
	switch {
	case p.TCP != nil:
		return p.TCP.SrcPort
	case p.UDP != nil:
		return p.UDP.SrcPort
	}
	return 0
}

func (p *Parsed) DstPort() uint16 {
	switch {
	case p.TCP != nil:
		return p.TCP.DstPort
	case p.UDP != nil:
		return p.UDP.DstPort
	}
	return 0
}

type IPv4Info struct {
	TTL      uint8
	FlagsFrag uint16
	TotLen   uint16
}

type IPv6Info struct {
	HopLimit uint8
}

type TCPInfo struct {
	HeaderLen int
	SrcPort uint16
	DstPort uint16
	Seq     uint32
	Ack     uint32
	Flags   uint8
	Window  uint16
	Payload []byte
}

func (t *TCPInfo) Has(flag uint8) bool { return t.Flags&flag != 0 }

const (
	TCPFin = 0x01
	TCPSyn = 0x02
	TCPRst = 0x04
	TCPPsh = 0x08
	TCPAck = 0x10
)

type UDPInfo struct {
	SrcPort uint16
	DstPort uint16
	Payload []byte
}

type ICMPInfo struct {
	Type uint8
	Code uint8
}

type ARPInfo struct {
	Op        uint16
	SenderMAC string
	SenderIP  string
	TargetMAC string
	TargetIP  string
}

func Parse(data []byte) *Parsed {
	p := &Parsed{}
	if len(data) < 14 {
		return p
	}
	p.DstMAC = formatMAC(data[0:6])
	p.SrcMAC = formatMAC(data[6:12])
	ethertype := binary.BigEndian.Uint16(data[12:14])
	offset := 14
	for ethertype == ethTypeVLAN || ethertype == ethTypeQinQ {
		if len(data) < offset+4 {
			return p
		}
		ethertype = binary.BigEndian.Uint16(data[offset+2 : offset+4])
		offset += 4
	}
	p.EthType = ethertype
	p.NetworkOffset = offset

	switch ethertype {
	case ethTypeARP:
		p.ARP = parseARP(data[offset:])
		p.L4Proto = protoARP
	case ethTypeIPv4:
		p.parseIPv4(data[offset:])
	case ethTypeIPv6:
		p.parseIPv6(data[offset:])
	}
	return p
}

func (p *Parsed) parseIPv4(b []byte) {
	if len(b) < 20 {
		return
	}
	ver := b[0] >> 4
	if ver != 4 {
		return
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 || len(b) < ihl {
		return
	}
	p.SrcIP = net.IP(copyBytes(b[12:16]))
	p.DstIP = net.IP(copyBytes(b[16:20]))
	p.IPv4 = &IPv4Info{
		TTL:      b[8],
		FlagsFrag: binary.BigEndian.Uint16(b[6:8]),
		TotLen:   binary.BigEndian.Uint16(b[2:4]),
	}
	fragOffset := p.IPv4.FlagsFrag & 0x1fff
	if fragOffset != 0 {
		return
	}
	p.TransportOffset = p.NetworkOffset + ihl
	p.parseL4(int(b[9]), b[ihl:])
}

func (p *Parsed) parseIPv6(b []byte) {
	if len(b) < 40 {
		return
	}
	if b[0]>>4 != 6 {
		return
	}
	p.SrcIP = net.IP(copyBytes(b[8:24]))
	p.DstIP = net.IP(copyBytes(b[24:40]))
	p.IPv6 = &IPv6Info{HopLimit: b[7]}
	p.TransportOffset = p.NetworkOffset + 40
	p.parseL4(int(b[6]), b[40:])
}

func (p *Parsed) parseL4(proto int, b []byte) {
	p.L4Proto = uint8(proto)
	switch uint8(proto) {
	case protoTCP:
		p.TCP = parseTCP(b)
		if p.TCP != nil && p.SrcIP != nil {
			p.detectDNS(protoTCP)
			p.HTTP = parseHTTPRequest(p.TCP.Payload)
			if p.HTTP == nil {
				p.HTTP = parseHTTPResponse(p.TCP.Payload)
			}
		}
	case protoUDP:
		p.UDP = parseUDP(b)
		if p.UDP != nil && p.SrcIP != nil {
			p.detectDNS(protoUDP)
		}
	case protoICMP, protoICMP6:
		if len(b) >= 2 {
			p.ICMP = &ICMPInfo{Type: b[0], Code: b[1]}
		}
	}
}

func (p *Parsed) detectDNS(l4proto int) {
	if p.UDP == nil && l4proto != protoTCP {
		return
	}
	var payload []byte
	var port uint16
	if l4proto == protoUDP {
		payload = p.UDP.Payload
		port = p.UDP.DstPort
		if isResponsePort(p.UDP.SrcPort) {
			port = p.UDP.SrcPort
		}
	} else if p.TCP != nil {
		payload = p.TCP.Payload
		port = p.TCP.DstPort
		if isResponsePort(p.TCP.SrcPort) {
			port = p.TCP.SrcPort
		}
	}
	if port != 53 || len(payload) < 12 {
		return
	}
	if l4proto == protoTCP {
		if len(payload) < 14 {
			return
		}
		messageLen := int(binary.BigEndian.Uint16(payload[:2]))
		if messageLen < 12 || messageLen > len(payload)-2 {
			return
		}
		payload = payload[2 : 2+messageLen]
	}
	p.DNS = parseDNS(payload)
	if p.DNS != nil {
		if l4proto == protoTCP {
			p.DNSOffset = p.TransportOffset + p.TCP.HeaderLen + 2
		} else {
			p.DNSOffset = p.TransportOffset + 8
		}
	}
}

func isResponsePort(port uint16) bool { return port == 53 }

func parseTCP(b []byte) *TCPInfo {
	if len(b) < 20 {
		return nil
	}
	dataOff := int(b[12]>>4) * 4
	if dataOff < 20 || dataOff > len(b) {
		return nil
	}
	return &TCPInfo{
		HeaderLen: dataOff,
		SrcPort: binary.BigEndian.Uint16(b[0:2]),
		DstPort: binary.BigEndian.Uint16(b[2:4]),
		Seq:     binary.BigEndian.Uint32(b[4:8]),
		Ack:     binary.BigEndian.Uint32(b[8:12]),
		Flags:   b[13],
		Window:  binary.BigEndian.Uint16(b[14:16]),
		Payload: b[dataOff:],
	}
}

func parseUDP(b []byte) *UDPInfo {
	if len(b) < 8 {
		return nil
	}
	return &UDPInfo{
		SrcPort: binary.BigEndian.Uint16(b[0:2]),
		DstPort: binary.BigEndian.Uint16(b[2:4]),
		Payload: b[8:],
	}
}

func parseARP(b []byte) *ARPInfo {
	if len(b) < 28 {
		return nil
	}
	htype := binary.BigEndian.Uint16(b[0:2])
	ptype := binary.BigEndian.Uint16(b[2:4])
	if htype != 1 || ptype != ethTypeIPv4 {
		return nil
	}
	return &ARPInfo{
		Op:        binary.BigEndian.Uint16(b[6:8]),
		SenderMAC: formatMAC(b[8:14]),
		SenderIP:  net.IP(b[14:18]).String(),
		TargetMAC: formatMAC(b[18:24]),
		TargetIP:  net.IP(b[24:28]).String(),
	}
}

func formatMAC(b []byte) string {
	if len(b) != 6 {
		return ""
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x",
		b[0], b[1], b[2], b[3], b[4], b[5])
}

func copyBytes(b []byte) []byte {
	out := make([]byte, len(b))
	copy(out, b)
	return out
}
