package flow

import (
	"encoding/binary"
	"testing"

	"github.com/kongbowoo/pcap-analyzer/backend/internal/proto"
)

func buildEthPayload(t *testing.T, ethertype uint16, payload []byte) []byte {
	t.Helper()
	out := make([]byte, 14+len(payload))
	copy(out[0:6], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	copy(out[6:12], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	binary.BigEndian.PutUint16(out[12:14], ethertype)
	copy(out[14:], payload)
	return out
}

func buildIPv4Payload(t *testing.T, protoNum byte, src, dst [4]byte, l4 []byte) []byte {
	t.Helper()
	ip := make([]byte, 20+len(l4))
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
	ip[9] = protoNum
	copy(ip[12:16], src[:])
	copy(ip[16:20], dst[:])
	copy(ip[20:], l4)
	return buildEthPayload(t, 0x0800, ip)
}

func tcpPayload(srcPort, dstPort uint16, flags byte, body []byte) []byte {
	tcp := make([]byte, 20+len(body))
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	tcp[12] = 5 << 4
	tcp[13] = flags
	copy(tcp[20:], body)
	return tcp
}

func udpPayload(srcPort, dstPort uint16, body []byte) []byte {
	udp := make([]byte, 8+len(body))
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], body)
	return udp
}

func TestFlowBidirectionalMerge(t *testing.T) {
	agg := NewAggregator()

	pktA := buildIPv4Payload(t, 6, [4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, tcpPayload(1234, 80, 0x02, nil))
	pktB := buildIPv4Payload(t, 6, [4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, tcpPayload(80, 1234, 0x12, nil))
	pktA2 := buildIPv4Payload(t, 6, [4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, tcpPayload(1234, 80, 0x10, nil))

	id1, _ := agg.Assign(proto.Parse(pktA), 54, 100)
	id2, _ := agg.Assign(proto.Parse(pktB), 64, 200)
	id3, _ := agg.Assign(proto.Parse(pktA2), 54, 300)
	if id1 != id2 || id1 != id3 {
		t.Fatalf("bidirectional packets should merge into one flow: %d %d %d", id1, id2, id3)
	}
	if agg.Count() != 1 {
		t.Fatalf("flow count = %d, want 1", agg.Count())
	}
}

func TestFlowDistinctSessions(t *testing.T) {
	agg := NewAggregator()
	pkts := [][]byte{
		buildIPv4Payload(t, 6, [4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, tcpPayload(1234, 80, 0x02, nil)),
		buildIPv4Payload(t, 6, [4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, tcpPayload(1235, 80, 0x02, nil)),
		buildIPv4Payload(t, 17, [4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, udpPayload(1234, 53, nil)),
		buildIPv4Payload(t, 6, [4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 3}, tcpPayload(1234, 80, 0x02, nil)),
		buildIPv4Payload(t, 6, [4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, tcpPayload(1236, 80, 0x02, nil)),
	}
	ids := map[int64]bool{}
	for _, p := range pkts {
		id, ok := agg.Assign(proto.Parse(p), 60, 100)
		if !ok {
			t.Fatal("assign failed")
		}
		ids[id] = true
	}
	if len(ids) != 5 || agg.Count() != 5 {
		t.Fatalf("expected 5 distinct flows, got %d (count=%d)", len(ids), agg.Count())
	}
}

func TestCollectorHTTPEventPairing(t *testing.T) {
	agg := NewAggregator()
	c := NewEventCollector(agg)

	reqBytes := []byte("GET /login?u=admin&p=pass123 HTTP/1.1\r\nHost: site.example\r\n\r\n")
	respBytes := []byte("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")

	req := buildIPv4Payload(t, 6, [4]byte{10, 0, 0, 9}, [4]byte{10, 0, 0, 5}, tcpPayload(40000, 80, 0x18, reqBytes))
	resp := buildIPv4Payload(t, 6, [4]byte{10, 0, 0, 5}, [4]byte{10, 0, 0, 9}, tcpPayload(80, 40000, 0x18, respBytes))

	c.Process(0, 100, int32(len(req)), proto.Parse(req))
	c.Process(1, 200, int32(len(resp)), proto.Parse(resp))

	httpRows, dnsRows, arpRows := c.Rows()
	if len(dnsRows) != 0 || len(arpRows) != 0 {
		t.Fatalf("unexpected rows: dns=%d arp=%d", len(dnsRows), len(arpRows))
	}
	if len(httpRows) != 1 {
		t.Fatalf("expected 1 paired http event, got %d", len(httpRows))
	}
	row := httpRows[0]
	if row.Method != "GET" || row.Host != "site.example" || row.Path != "/login" {
		t.Fatalf("http fields: %+v", row)
	}
	if row.Query != "u=admin&p=pass123" {
		t.Fatalf("query: %q", row.Query)
	}
	if row.StatusCode != 200 || row.RespLen != int64(len(respBytes)) {
		t.Fatalf("response pairing: code=%d respLen=%d", row.StatusCode, row.RespLen)
	}
}

func TestCollectorDNSAndARP(t *testing.T) {
	agg := NewAggregator()
	c := NewEventCollector(agg)

	dnsMsg := make([]byte, 12+1+3+1+3+1+4)
	copy(dnsMsg[12:], "\x03www\x03org\x00")
	binary.BigEndian.PutUint16(dnsMsg[4:6], 1)
	binary.BigEndian.PutUint16(dnsMsg[21:23], 1)
	dnsQuery := buildIPv4Payload(t, 17, [4]byte{10, 0, 0, 1}, [4]byte{8, 8, 8, 8}, udpPayload(55555, 53, dnsMsg))

	arpPkt := make([]byte, 28)
	binary.BigEndian.PutUint16(arpPkt[0:2], 1)
	binary.BigEndian.PutUint16(arpPkt[2:4], 0x0800)
	binary.BigEndian.PutUint16(arpPkt[6:8], 1)
	copy(arpPkt[8:14], []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02})
	copy(arpPkt[14:18], []byte{192, 168, 1, 66})
	arpFrame := buildEthPayload(t, 0x0806, arpPkt)

	c.Process(0, 100, 100, proto.Parse(dnsQuery))
	c.Process(1, 150, 42, proto.Parse(arpFrame))

	_, dnsRows, arpRows := c.Rows()
	if len(dnsRows) != 1 {
		t.Fatalf("expected 1 dns event, got %d", len(dnsRows))
	}
	if dnsRows[0].QueryName != "www.org" || dnsRows[0].QueryType != 1 {
		t.Fatalf("dns fields: %+v", dnsRows[0])
	}
	if len(arpRows) != 1 || arpRows[0].SenderIP != "192.168.1.66" {
		t.Fatalf("arp fields: %+v", arpRows)
	}
}

func TestSnapshotCountsAndOrdering(t *testing.T) {
	agg := NewAggregator()
	c := NewEventCollector(agg)

	a2b := buildIPv4Payload(t, 6, [4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, tcpPayload(1000, 80, 0x02, nil))
	b2a := buildIPv4Payload(t, 6, [4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, tcpPayload(80, 1000, 0x12, nil))

	c.Process(0, 100, 60, proto.Parse(a2b))
	c.Process(1, 200, 500, proto.Parse(b2a))

	rows := c.Snapshot()
	if len(rows) != 1 {
		t.Fatalf("expected 1 flow row, got %d", len(rows))
	}
	r := rows[0]
	if r.PktCount != 2 || r.ByteCount != 560 {
		t.Fatalf("counts: pkt=%d bytes=%d", r.PktCount, r.ByteCount)
	}
	if r.FirstTsUs != 100 || r.LastTsUs != 200 {
		t.Fatalf("timestamps: %d - %d", r.FirstTsUs, r.LastTsUs)
	}
	if r.SrcIP != "10.0.0.1" || r.DstIP != "10.0.0.2" || r.SrcPort != 1000 {
		t.Fatalf("display direction should be first-seen: %+v", r)
	}
	if r.FlowID != 1 {
		t.Fatalf("flow id: %d", r.FlowID)
	}
}
