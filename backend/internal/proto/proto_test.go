package proto

import (
	"encoding/binary"
	"testing"
)

func buildEth(ethertype uint16, payload []byte) []byte {
	out := make([]byte, 14+len(payload))
	copy(out[0:6], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	copy(out[6:12], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	binary.BigEndian.PutUint16(out[12:14], ethertype)
	copy(out[14:], payload)
	return out
}

func buildIPv4(proto byte, src, dst [4]byte, l4 []byte, fragOffset uint16) []byte {
	ip := make([]byte, 20+len(l4))
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
	ip[8] = 64
	ip[9] = proto
	copy(ip[12:16], src[:])
	copy(ip[16:20], dst[:])
	binary.BigEndian.PutUint16(ip[6:8], fragOffset)
	copy(ip[20:], l4)
	return buildEth(ethTypeIPv4, ip)
}

func buildTCP(srcPort, dstPort uint16, flags byte, payload []byte) []byte {
	tcp := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	tcp[12] = 5 << 4
	tcp[13] = flags
	copy(tcp[20:], payload)
	return tcp
}

func buildUDP(srcPort, dstPort uint16, payload []byte) []byte {
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)
	return udp
}

func TestParseTCP(t *testing.T) {
	raw := buildIPv4(protoTCP, [4]byte{192, 168, 1, 10}, [4]byte{10, 0, 0, 5},
		buildTCP(54321, 80, TCPSyn, nil), 0)
	p := Parse(raw)
	if p.TCP == nil || p.SrcIP == nil {
		t.Fatalf("failed to parse TCP: %+v", p)
	}
	if p.TCP.SrcPort != 54321 || p.TCP.DstPort != 80 {
		t.Fatalf("ports: %d -> %d", p.TCP.SrcPort, p.TCP.DstPort)
	}
	if !p.TCP.Has(TCPSyn) || p.TCP.Has(TCPAck) {
		t.Fatalf("flags: %02x", p.TCP.Flags)
	}
	if p.SrcMAC != "aa:bb:cc:dd:ee:ff" || p.DstMAC != "00:11:22:33:44:55" {
		t.Fatalf("macs: %s %s", p.SrcMAC, p.DstMAC)
	}
	if p.SrcIP.String() != "192.168.1.10" || p.DstIP.String() != "10.0.0.5" {
		t.Fatalf("ips: %s %s", p.SrcIP, p.DstIP)
	}
}

func TestParseUDPAndDNS(t *testing.T) {
	dnsMsg := make([]byte, 12+1+7+1+7+1+3+4)
	binary.PutUvarint(dnsMsg, 0)
	dnsMsg[2] = 0x01
	binary.BigEndian.PutUint16(dnsMsg[4:6], 1)
	dnsName := "\x07example\x03com\x00"
	copy(dnsMsg[12:], dnsName)
	binary.BigEndian.PutUint16(dnsMsg[12+len(dnsName):], 1)
	binary.BigEndian.PutUint16(dnsMsg[12+len(dnsName)+2:], 1)

	raw := buildIPv4(protoUDP, [4]byte{10, 0, 0, 1}, [4]byte{8, 8, 8, 8},
		buildUDP(55555, 53, dnsMsg), 0)
	p := Parse(raw)
	if p.UDP == nil || p.DNS == nil {
		t.Fatalf("failed to parse DNS: %+v", p)
	}
	if p.DNS.QueryName != "example.com" {
		t.Fatalf("query name: %q", p.DNS.QueryName)
	}
	if p.DNS.QueryType != 1 {
		t.Fatalf("query type: %d", p.DNS.QueryType)
	}
	if p.DNS.IsResponse {
		t.Fatal("expected query not response")
	}
	if p.DNS.QueryLen != len("example.com") {
		t.Fatalf("query len: %d", p.DNS.QueryLen)
	}
}

func TestParseDNSResponse(t *testing.T) {
	dnsMsg := make([]byte, 12)
	dnsMsg[2] = 0x80
	binary.BigEndian.PutUint16(dnsMsg[6:8], 2)
	raw := buildIPv4(protoUDP, [4]byte{8, 8, 8, 8}, [4]byte{10, 0, 0, 1},
		buildUDP(53, 55555, dnsMsg), 0)
	p := Parse(raw)
	if p.DNS == nil || !p.DNS.IsResponse || p.DNS.Answers != 2 {
		t.Fatalf("dns response: %+v", p.DNS)
	}
}

func TestParseARP(t *testing.T) {
	arp := make([]byte, 28)
	binary.BigEndian.PutUint16(arp[0:2], 1)
	binary.BigEndian.PutUint16(arp[2:4], ethTypeIPv4)
	binary.BigEndian.PutUint16(arp[6:8], 2)
	copy(arp[8:14], []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02})
	copy(arp[14:18], []byte{192, 168, 1, 66})
	raw := buildEth(ethTypeARP, arp)
	p := Parse(raw)
	if p.ARP == nil {
		t.Fatalf("failed to parse ARP")
	}
	if p.ARP.Op != 2 || p.ARP.SenderIP != "192.168.1.66" || p.ARP.SenderMAC != "de:ad:be:ef:01:02" {
		t.Fatalf("arp fields: %+v", p.ARP)
	}
	if p.SrcIP != nil {
		t.Fatal("ARP packet should have no IP layer")
	}
}

func TestParseICMP(t *testing.T) {
	icmp := []byte{8, 0, 0x12, 0x34, 0, 0, 0, 1}
	raw := buildIPv4(protoICMP, [4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, icmp, 0)
	p := Parse(raw)
	if p.ICMP == nil || p.ICMP.Type != 8 {
		t.Fatalf("icmp: %+v", p.ICMP)
	}
}

func TestParseIPv6UDP(t *testing.T) {
	ip6 := make([]byte, 40+8)
	ip6[0] = 0x60
	ip6[6] = protoUDP
	ip6[7] = 32
	copy(ip6[8:24], []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	copy(ip6[24:40], []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2})
	copy(ip6[40:], buildUDP(1000, 2000, []byte("payload")))
	raw := buildEth(ethTypeIPv6, ip6)
	p := Parse(raw)
	if p.UDP == nil || p.SrcIP == nil {
		t.Fatalf("ipv6 udp: %+v", p)
	}
	if p.UDP.DstPort != 2000 || p.SrcIP.String() != "2001:db8::1" {
		t.Fatalf("ipv6 fields: port=%d ip=%s", p.UDP.DstPort, p.SrcIP)
	}
}

func TestParseVLAN(t *testing.T) {
	inner := buildIPv4(protoTCP, [4]byte{1, 2, 3, 4}, [4]byte{5, 6, 7, 8}, buildTCP(1, 2, TCPSyn, nil), 0)
	framed := make([]byte, 14, 14+len(inner))
	copy(framed[0:12], inner[0:12])
	binary.BigEndian.PutUint16(framed[12:14], ethTypeVLAN)
	framed = append(framed, 0x00, 0x0a)
	framed = append(framed, inner[12:]...)
	p := Parse(framed)
	if p.TCP == nil {
		t.Fatal("vlan tagged frame should parse")
	}
}

func TestParseHTTPGet(t *testing.T) {
	req := "GET /search?id=1%27%20OR%201%3D1 HTTP/1.1\r\nHost: victim.example\r\nUser-Agent: x\r\n\r\n"
	raw := buildIPv4(protoTCP, [4]byte{10, 0, 0, 9}, [4]byte{10, 0, 0, 5},
		buildTCP(40000, 80, TCPAck, []byte(req)), 0)
	p := Parse(raw)
	if p.HTTP == nil || !p.HTTP.IsRequest {
		t.Fatalf("http: %+v", p.HTTP)
	}
	if p.HTTP.Method != "GET" || p.HTTP.Host != "victim.example" {
		t.Fatalf("method/host: %+v", p.HTTP)
	}
	if p.HTTP.Path != "/search" || p.HTTP.Query != "id=1%27%20OR%201%3D1" {
		t.Fatalf("path/query: %+v", p.HTTP)
	}
}

func TestParseHTTPResponse(t *testing.T) {
	resp := "HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\n\r\nUnauthorized"
	raw := buildIPv4(protoTCP, [4]byte{10, 0, 0, 5}, [4]byte{10, 0, 0, 9},
		buildTCP(80, 40000, TCPAck, []byte(resp)), 0)
	p := Parse(raw)
	if p.HTTP == nil || p.HTTP.IsRequest || p.HTTP.StatusCode != 401 {
		t.Fatalf("http response: %+v", p.HTTP)
	}
	if p.HTTP.RespLen != len(resp) {
		t.Fatalf("resp len: %d", p.HTTP.RespLen)
	}
}

func TestParseFragmentSkipsL4(t *testing.T) {
	raw := buildIPv4(protoTCP, [4]byte{1, 1, 1, 1}, [4]byte{2, 2, 2, 2}, []byte{1, 2, 3, 4}, 0x0010)
	p := Parse(raw)
	if p.TCP != nil {
		t.Fatal("non-first fragment should have no TCP layer")
	}
	if p.SrcIP == nil {
		t.Fatal("fragment should still have IP layer")
	}
}

func TestParseGarbageTolerant(t *testing.T) {
	for _, garbage := range [][]byte{
		nil,
		make([]byte, 5),
		make([]byte, 14),
		buildIPv4(protoTCP, [4]byte{1, 1, 1, 1}, [4]byte{2, 2, 2, 2}, []byte{0x05}, 0),
		{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	} {
		p := Parse(garbage)
		if p == nil {
			t.Fatalf("Parse must return non-nil for garbage input %v", garbage)
		}
	}
}
