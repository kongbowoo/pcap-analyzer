package api

import (
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/kongbowoo/pcap-analyzer/backend/internal/proto"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/store"
)

func timeNow() int64 { return time.Now().Unix() }

func ipStr(b []byte) string {
	if len(b) == 4 || len(b) == 16 {
		return net.IP(b).String()
	}
	return ""
}

var protoNames = map[uint8]string{
	1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6", 255: "ARP",
}

func protoName(p uint8) string {
	if n, ok := protoNames[p]; ok {
		return n
	}
	return fmt.Sprintf("Proto-%d", p)
}

type packetListItem struct {
	Seq        int64  `json:"seq"`
	TsOffsetUs int64  `json:"ts_offset_us"`
	SrcIP      string `json:"src_ip"`
	DstIP      string `json:"dst_ip"`
	SrcPort    uint16 `json:"src_port"`
	DstPort    uint16 `json:"dst_port"`
	Proto      string `json:"proto"`
	Length     int32  `json:"length"`
	FlowID     int64  `json:"flow_id"`
}

type layer struct {
	Name   string            `json:"name"`
	Fields map[string]string `json:"fields"`
}

type packetDetail struct {
	Seq        int64   `json:"seq"`
	TsOffsetUs int64   `json:"ts_offset_us"`
	SrcIP      string  `json:"src_ip"`
	DstIP      string  `json:"dst_ip"`
	SrcPort    uint16  `json:"src_port"`
	DstPort    uint16  `json:"dst_port"`
	Proto      string  `json:"proto"`
	Length     int32   `json:"length"`
	OrigLen    uint32  `json:"orig_len"`
	FlowID     int64   `json:"flow_id"`
	Layers     []layer `json:"layers"`
	HexDump    string  `json:"hex_dump"`
}

func toListItem(p store.PacketRow) packetListItem {
	return packetListItem{
		Seq: p.Seq, TsOffsetUs: p.TsOffsetUs,
		SrcIP: ipStr(p.SrcIP), DstIP: ipStr(p.DstIP),
		SrcPort: p.SrcPort, DstPort: p.DstPort,
		Proto: protoName(p.Proto), Length: p.Length, FlowID: p.FlowID,
	}
}

func hexDump(data []byte, maxBytes int) string {
	n := len(data)
	if n > maxBytes {
		n = maxBytes
	}
	var sb strings.Builder
	for i := 0; i < n; i += 16 {
		end := i + 16
		if end > n {
			end = n
		}
		sb.WriteString(fmt.Sprintf("%04x  ", i))
		for j := i; j < i+16; j++ {
			if j < end {
				sb.WriteString(fmt.Sprintf("%02x ", data[j]))
			} else {
				sb.WriteString("   ")
			}
			if (j-i)%8 == 7 {
				sb.WriteByte(' ')
			}
		}
		sb.WriteString(" |")
		for j := i; j < end; j++ {
			c := data[j]
			if c >= 0x20 && c < 0x7f {
				sb.WriteByte(c)
			} else {
				sb.WriteByte('.')
			}
		}
		sb.WriteString("|\n")
	}
	if len(data) > n {
		sb.WriteString(fmt.Sprintf("... 共 %d 字节（已截断显示 %d 字节）\n", len(data), n))
	}
	return sb.String()
}

const hexDumpLimit = 1024

func parsePacketDTO(data []byte, row store.PacketRow, origLen uint32) packetDetail {
	p := proto.Parse(data)
	detail := packetDetail{
		Seq: row.Seq, TsOffsetUs: row.TsOffsetUs,
		SrcIP: ipStr(row.SrcIP), DstIP: ipStr(row.DstIP),
		SrcPort: row.SrcPort, DstPort: row.DstPort,
		Proto: protoName(row.Proto), Length: row.Length,
		OrigLen: origLen, FlowID: row.FlowID,
	}

	if p.DstMAC != "" {
		detail.Layers = append(detail.Layers, layer{
			Name: "Ethernet",
			Fields: map[string]string{
				"src_mac": p.SrcMAC, "dst_mac": p.DstMAC,
				"ethertype": fmt.Sprintf("0x%04x", p.EthType),
			},
		})
	}
	if p.IPv4 != nil {
		detail.Layers = append(detail.Layers, layer{
			Name: "IPv4",
			Fields: map[string]string{
				"src": p.SrcIP.String(), "dst": p.DstIP.String(),
				"ttl": fmt.Sprint(p.IPv4.TTL), "proto": protoName(p.L4Proto),
			},
		})
	} else if p.IPv6 != nil {
		detail.Layers = append(detail.Layers, layer{
			Name: "IPv6",
			Fields: map[string]string{
				"src": p.SrcIP.String(), "dst": p.DstIP.String(),
				"hop_limit": fmt.Sprint(p.IPv6.HopLimit), "proto": protoName(p.L4Proto),
			},
		})
	}
	if p.ARP != nil {
		detail.Layers = append(detail.Layers, layer{
			Name: "ARP",
			Fields: map[string]string{
				"op": arpOpName(p.ARP.Op),
				"sender_mac": p.ARP.SenderMAC, "sender_ip": p.ARP.SenderIP,
				"target_mac": p.ARP.TargetMAC, "target_ip": p.ARP.TargetIP,
			},
		})
	}
	if p.TCP != nil {
		detail.Layers = append(detail.Layers, layer{
			Name: "TCP",
			Fields: map[string]string{
				"src_port": fmt.Sprint(p.TCP.SrcPort), "dst_port": fmt.Sprint(p.TCP.DstPort),
				"seq": fmt.Sprint(p.TCP.Seq), "ack": fmt.Sprint(p.TCP.Ack),
				"flags": tcpFlagNames(p.TCP.Flags), "payload_len": fmt.Sprint(len(p.TCP.Payload)),
			},
		})
	}
	if p.UDP != nil {
		detail.Layers = append(detail.Layers, layer{
			Name: "UDP",
			Fields: map[string]string{
				"src_port": fmt.Sprint(p.UDP.SrcPort), "dst_port": fmt.Sprint(p.UDP.DstPort),
				"payload_len": fmt.Sprint(len(p.UDP.Payload)),
			},
		})
	}
	if p.ICMP != nil {
		detail.Layers = append(detail.Layers, layer{
			Name:   "ICMP",
			Fields: map[string]string{"type": fmt.Sprint(p.ICMP.Type), "code": fmt.Sprint(p.ICMP.Code)},
		})
	}
	if p.DNS != nil {
		detail.Layers = append(detail.Layers, layer{
			Name: "DNS",
			Fields: map[string]string{
				"type": dnsTypeName(p.DNS.IsResponse),
				"query": p.DNS.QueryName,
				"query_type": fmt.Sprint(p.DNS.QueryType),
				"answers": fmt.Sprint(p.DNS.Answers),
			},
		})
	}
	if p.HTTP != nil {
		summary := "响应"
		if p.HTTP.IsRequest {
			summary = fmt.Sprintf("%s %s%s", p.HTTP.Method, p.HTTP.Path, hostSuffix(p.HTTP.Host))
		} else if p.HTTP.StatusCode > 0 {
			summary = fmt.Sprintf("HTTP %d", p.HTTP.StatusCode)
		}
		detail.Layers = append(detail.Layers, layer{
			Name:   "HTTP",
			Fields: map[string]string{"summary": summary},
		})
	}

	detail.HexDump = hexDump(data, hexDumpLimit)
	return detail
}

func hostSuffix(host string) string {
	if host == "" {
		return ""
	}
	return " (Host: " + host + ")"
}

func arpOpName(op uint16) string {
	if op == 1 {
		return "request"
	}
	if op == 2 {
		return "reply"
	}
	return fmt.Sprint(op)
}

func tcpFlagNames(f uint8) string {
	var out []string
	if f&0x02 != 0 {
		out = append(out, "SYN")
	}
	if f&0x10 != 0 {
		out = append(out, "ACK")
	}
	if f&0x01 != 0 {
		out = append(out, "FIN")
	}
	if f&0x04 != 0 {
		out = append(out, "RST")
	}
	if f&0x08 != 0 {
		out = append(out, "PSH")
	}
	return strings.Join(out, ",")
}

func dnsTypeName(isResp bool) string {
	if isResp {
		return "response"
	}
	return "query"
}
