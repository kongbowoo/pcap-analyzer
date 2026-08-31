package flow

import (
	"net"

	"github.com/kongbowoo/pcap-analyzer/backend/internal/proto"
)

type Key struct {
	SrcIP   string
	DstIP   string
	SrcPort uint16
	DstPort uint16
	Proto   uint8
}

type state struct {
	pktCount  int64
	byteCount int64
	firstTsUs int64
	lastTsUs  int64
	firstKey  Key
}

type Aggregator struct {
	flows  map[Key]*state
	ids    map[Key]int64
	nextID int64
}

func NewAggregator() *Aggregator {
	return &Aggregator{
		flows: make(map[Key]*state),
		ids:   make(map[Key]int64),
	}
}

func endpointKey(ip net.IP, port uint16) (string, uint16) {
	return ip.String(), port
}

func canonical(a, b Key) (Key, bool) {
	if a.SrcIP < b.SrcIP || (a.SrcIP == b.SrcIP && a.SrcPort <= b.SrcPort) {
		return a, true
	}
	return b, false
}

func (a *Aggregator) Assign(p *proto.Parsed, length int32, tsUs int64) (int64, bool) {
	if p.SrcIP == nil || p.DstIP == nil {
		return 0, false
	}
	srcIP, srcPort := endpointKey(p.SrcIP, p.SrcPort())
	dstIP, dstPort := endpointKey(p.DstIP, p.DstPort())
	protoNum := uint8(0)
	switch {
	case p.TCP != nil:
		protoNum = 6
	case p.UDP != nil:
		protoNum = 17
	case p.ICMP != nil:
		if p.IPv6 != nil {
			protoNum = 58
		} else {
			protoNum = 1
		}
	default:
		protoNum = 255
	}
	fwd := Key{SrcIP: srcIP, DstIP: dstIP, SrcPort: srcPort, DstPort: dstPort, Proto: protoNum}
	key, _ := canonical(fwd, Key{SrcIP: dstIP, DstIP: srcIP, SrcPort: dstPort, DstPort: srcPort, Proto: protoNum})

	st, ok := a.flows[key]
	if !ok {
		a.nextID++
		id := a.nextID
		a.flows[key] = &state{
			pktCount: 1, byteCount: int64(length),
			firstTsUs: tsUs, lastTsUs: tsUs,
			firstKey: fwd,
		}
		a.ids[key] = id
		return id, true
	}
	st.pktCount++
	st.byteCount += int64(length)
	st.lastTsUs = tsUs
	return a.ids[key], true
}

func (a *Aggregator) Count() int { return len(a.flows) }
