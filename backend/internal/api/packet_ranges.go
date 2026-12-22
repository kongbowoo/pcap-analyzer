package api

import "github.com/kongbowoo/pcap-analyzer/backend/internal/proto"

// byteRange describes a frame-relative half-open byte span, not a bit span.
// Computed or non-contiguous values do not receive a synthetic range.
type byteRange struct {
	Offset int `json:"offset"`
	Length int `json:"length"`
}

func attachRanges(d *packetDetail, p *proto.Parsed, captured int) {
	for i := range d.Layers {
		l := &d.Layers[i]
		add := func(key string, offset, length int) {
			if _, exists := l.Fields[key]; !exists || offset < 0 || length <= 0 || offset > captured || length > captured-offset {
				return
			}
			if l.Ranges == nil {
				l.Ranges = make(map[string]byteRange)
			}
			l.Ranges[key] = byteRange{offset, length}
		}
		n, t, dns := p.NetworkOffset, p.TransportOffset, p.DNSOffset
		switch l.Name {
		case "Ethernet":
			add("dst_mac", 0, 6)
			add("src_mac", 6, 6)
			if n >= 14 {
				add("ethertype", n-2, 2)
			}
		case "IPv4":
			add("src", n+12, 4)
			add("dst", n+16, 4)
			add("ttl", n+8, 1)
			add("proto", n+9, 1)
		case "IPv6":
			add("src", n+8, 16)
			add("dst", n+24, 16)
			add("hop_limit", n+7, 1)
			add("next_header", n+6, 1)
		case "ARP":
			add("op", n+6, 2)
			add("sender_mac", n+8, 6)
			add("sender_ip", n+14, 4)
			add("target_mac", n+18, 6)
			add("target_ip", n+24, 4)
		case "TCP":
			add("src_port", t, 2)
			add("dst_port", t+2, 2)
			add("seq", t+4, 4)
			add("ack", t+8, 4)
			add("flags", t+13, 1)
			add("window", t+14, 2)
		case "UDP":
			add("src_port", t, 2)
			add("dst_port", t+2, 2)
		case "ICMP":
			add("type", t, 1)
			add("code", t+1, 1)
		case "DNS":
			if dns == 0 {
				continue
			}
			add("id", dns, 2)
			add("type", dns+2, 1)
			add("answers", dns+6, 2)
			add("query", dns+12, p.DNS.QuestionNameLen)
			if p.DNS.QuestionTypeOffset > 0 {
				add("query_type", dns+p.DNS.QuestionTypeOffset, 2)
			}
		}
	}
}
