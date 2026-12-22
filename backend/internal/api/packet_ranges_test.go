package api

import (
	"encoding/binary"
	"testing"

	"github.com/kongbowoo/pcap-analyzer/backend/internal/store"
)

func checkRange(t *testing.T, d packetDetail, layerName, field string, offset, length int) {
	t.Helper()
	for _, l := range d.Layers {
		if l.Name == layerName {
			if got, ok := l.Ranges[field]; !ok || got != (byteRange{offset, length}) {
				t.Fatalf("%s.%s: got %+v, want offset=%d len=%d", layerName, field, got, offset, length)
			}
			return
		}
	}
	t.Fatalf("missing layer %s", layerName)
}

func TestPacketRangesVLANIPv4OptionsTCPDNS(t *testing.T) {
	// Two VLAN tags, 24-byte IPv4 and TCP headers, DNS over TCP.
	const ip, tcp, dns = 22, 46, 72
	msg := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1}
	frame := make([]byte, dns+len(msg))
	binary.BigEndian.PutUint16(frame[12:], 0x88a8)
	binary.BigEndian.PutUint16(frame[16:], 0x8100)
	binary.BigEndian.PutUint16(frame[20:], 0x0800)
	frame[ip] = 0x46
	binary.BigEndian.PutUint16(frame[ip+2:], uint16(len(frame)-ip))
	frame[ip+8], frame[ip+9] = 64, 6
	binary.BigEndian.PutUint16(frame[tcp:], 40000)
	binary.BigEndian.PutUint16(frame[tcp+2:], 53)
	frame[tcp+12], frame[tcp+13] = 0x60, 0x10
	binary.BigEndian.PutUint16(frame[dns-2:], uint16(len(msg)))
	copy(frame[dns:], msg)
	d := parsePacketDTO(frame, store.PacketRow{}, uint32(len(frame)))
	checkRange(t, d, "Ethernet", "ethertype", 20, 2)
	checkRange(t, d, "IPv4", "src", 34, 4)
	checkRange(t, d, "TCP", "flags", 59, 1)
	checkRange(t, d, "TCP", "seq", 50, 4)
	checkRange(t, d, "DNS", "id", 72, 2)
	checkRange(t, d, "DNS", "query", 84, 3)
	checkRange(t, d, "DNS", "query_type", 87, 2)
	if d.BytesHex[144:148] != "1234" { t.Fatalf("wrong raw byte representation") }
	for _, l := range d.Layers {
		if _, ok := l.Ranges["payload_len"]; ok { t.Fatal("derived length must not map to a header field") }
	}
}

func TestPacketRangesIPv6ICMP(t *testing.T) {
	frame := make([]byte, 62)
	binary.BigEndian.PutUint16(frame[12:], 0x86dd)
	frame[14], frame[20], frame[21] = 0x60, 58, 64
	binary.BigEndian.PutUint16(frame[18:], 8)
	frame[54] = 128
	d := parsePacketDTO(frame, store.PacketRow{}, uint32(len(frame)))
	checkRange(t, d, "IPv6", "next_header", 20, 1)
	checkRange(t, d, "IPv6", "dst", 38, 16)
	checkRange(t, d, "ICMP", "type", 54, 1)
}

func TestPacketRangesTruncationAndPreview(t *testing.T) {
	for n := 0; n < 26; n++ {
		frame := make([]byte, n)
		if n >= 14 { binary.BigEndian.PutUint16(frame[12:], 0x8100) }
		d := parsePacketDTO(frame, store.PacketRow{}, uint32(n))
		for _, l := range d.Layers {
			for _, r := range l.Ranges {
				if r.Offset < 0 || r.Length <= 0 || r.Offset+r.Length > n { t.Fatalf("out-of-bounds range %+v for %d bytes", r, n) }
			}
		}
	}
	d := parsePacketDTO(make([]byte, 1200), store.PacketRow{}, 1500)
	if len(d.BytesHex) != 2048 || d.CapturedBytes != 1200 { t.Fatal("preview length mismatch") }
}

func TestPacketRangesUDPDNS(t *testing.T) {
	const ip, udp, dns = 14, 34, 42
	msg := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1}
	frame := make([]byte, dns+len(msg))
	binary.BigEndian.PutUint16(frame[12:], 0x0800)
	frame[ip], frame[ip+8], frame[ip+9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(frame[ip+2:], uint16(len(frame)-ip))
	binary.BigEndian.PutUint16(frame[udp:], 40000)
	binary.BigEndian.PutUint16(frame[udp+2:], 53)
	binary.BigEndian.PutUint16(frame[udp+4:], uint16(len(frame)-udp))
	copy(frame[dns:], msg)
	d := parsePacketDTO(frame, store.PacketRow{}, uint32(len(frame)))
	checkRange(t, d, "UDP", "dst_port", 36, 2)
	checkRange(t, d, "DNS", "query", 54, 3)
	checkRange(t, d, "DNS", "query_type", 57, 2)
}
