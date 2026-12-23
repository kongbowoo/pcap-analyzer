package flow

import (
	"github.com/kongbowoo/pcap-analyzer/backend/internal/proto"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/store"
)

type pendingHTTP struct {
	Seq    int64
	Method string
	Host   string
	Path   string
	Query  string
	ReqLen int64
	TsUs   int64
	Body   []byte
}

type EventCollector struct {
	agg        *Aggregator
	httpRows   []store.HTTPEventRow
	dnsRows    []store.DNSEventRow
	arpRows    []store.ARPEventRow
	synRows    []store.SYNEventRow
	pendingReq map[int64]*pendingHTTP
}

func NewEventCollector(agg *Aggregator) *EventCollector {
	return &EventCollector{
		agg:        agg,
		pendingReq: make(map[int64]*pendingHTTP),
	}
}

func (c *EventCollector) Process(seq int64, tsUs int64, length int32, p *proto.Parsed) int64 {
	flowID, _ := c.agg.Assign(p, length, tsUs)

	if p.ARP != nil {
		c.arpRows = append(c.arpRows, store.ARPEventRow{
			Seq: seq, Op: int64(p.ARP.Op),
			SenderMAC: p.ARP.SenderMAC, SenderIP: p.ARP.SenderIP,
			TsOffsetUs: tsUs,
		})
	}

	if p.TCP != nil {
		flags := p.TCP.Flags
		switch {
		case flags&proto.TCPSyn != 0 && flags&proto.TCPAck == 0:
			c.synRows = append(c.synRows, store.SYNEventRow{
				Seq: seq, SrcIP: ipBytes(p.SrcIP), DstIP: ipBytes(p.DstIP),
				SrcPort: p.TCP.SrcPort, DstPort: p.TCP.DstPort,
				Kind: "syn", TsOffsetUs: tsUs,
			})
		case flags&proto.TCPSyn != 0 && flags&proto.TCPAck != 0:
			c.synRows = append(c.synRows, store.SYNEventRow{
				Seq: seq, SrcIP: ipBytes(p.SrcIP), DstIP: ipBytes(p.DstIP),
				SrcPort: p.TCP.SrcPort, DstPort: p.TCP.DstPort,
				Kind: "synack", TsOffsetUs: tsUs,
			})
		}
	}

	if p.DNS != nil {
		c.dnsRows = append(c.dnsRows, store.DNSEventRow{
			Seq: seq, FlowID: flowID,
			QueryName: p.DNS.QueryName, QueryType: int64(p.DNS.QueryType),
			QueryLen: int64(p.DNS.QueryLen), AnswerCount: int64(p.DNS.Answers),
			TsOffsetUs: tsUs,
		})
	}

	if h := p.HTTP; h != nil {
		if h.IsRequest {
			if prev, ok := c.pendingReq[flowID]; ok {
				c.httpRows = append(c.httpRows, store.HTTPEventRow{
					Seq: prev.Seq, FlowID: flowID,
					Method: prev.Method, Host: prev.Host, Path: prev.Path, Query: prev.Query,
					ReqLen: prev.ReqLen, TsOffsetUs: prev.TsUs, BodyPreview: prev.Body,
				})
			}
			c.pendingReq[flowID] = &pendingHTTP{
				Seq: seq, Method: h.Method, Host: h.Host, Path: h.Path, Query: h.Query,
				ReqLen: int64(h.ReqLen), TsUs: tsUs, Body: h.Body,
			}
		} else if req, ok := c.pendingReq[flowID]; ok {
			c.httpRows = append(c.httpRows, store.HTTPEventRow{
				Seq: req.Seq, FlowID: flowID,
				Method: req.Method, Host: req.Host, Path: req.Path, Query: req.Query,
				ReqLen: req.ReqLen, StatusCode: int64(h.StatusCode), RespLen: int64(h.RespLen),
				TsOffsetUs: req.TsUs, BodyPreview: req.Body,
			})
			delete(c.pendingReq, flowID)
		}
	}
	return flowID
}

func ipBytes(ip []byte) []byte {
	if ip == nil {
		return []byte{}
	}
	return ip
}

func (c *EventCollector) Rows() (http []store.HTTPEventRow, dns []store.DNSEventRow, arp []store.ARPEventRow) {
	for flowID, req := range c.pendingReq {
		c.httpRows = append(c.httpRows, store.HTTPEventRow{
			Seq: req.Seq, FlowID: flowID,
			Method: req.Method, Host: req.Host, Path: req.Path, Query: req.Query,
			ReqLen: req.ReqLen, TsOffsetUs: req.TsUs, BodyPreview: req.Body,
		})
	}
	c.pendingReq = make(map[int64]*pendingHTTP)
	return c.httpRows, c.dnsRows, c.arpRows
}

func (c *EventCollector) SYNRows() []store.SYNEventRow {
	return c.synRows
}

func (c *EventCollector) Snapshot() []store.FlowRow {
	out := make([]store.FlowRow, 0, c.agg.Count())
	for key, st := range c.agg.flows {
		out = append(out, store.FlowRow{
			FlowID: c.agg.ids[key],
			SrcIP:  st.firstKey.SrcIP, DstIP: st.firstKey.DstIP,
			SrcPort: st.firstKey.SrcPort, DstPort: st.firstKey.DstPort,
			Proto:    st.firstKey.Proto,
			PktCount: st.pktCount, ByteCount: st.byteCount,
			FirstTsUs: st.firstTsUs, LastTsUs: st.lastTsUs,
		})
	}
	return out
}
