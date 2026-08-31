package rule

import (
	"context"
	"net"
	"strconv"

	"github.com/kongbowoo/pcap-analyzer/backend/internal/store"
)

func ipString(b []byte) string {
	if len(b) == 4 || len(b) == 16 {
		return net.IP(b).String()
	}
	return ""
}

func severityFor(count, threshold int64) string {
	if count >= threshold*2 {
		return "high"
	}
	return "medium"
}

type evRow struct {
	seq, ts, dstPort int64
}

// samplePacketsForSrc 取某源 IP 指定协议集的包样本作为告警证据。
// protoSet 为固定枚举字符串（如 "6,17"），来自代码内常量，无注入风险。
func samplePacketsForSrc(ctx context.Context, st *store.Store, taskID, protoSet string, src []byte, limit int) ([]evRow, error) {
	q := `SELECT seq, ts_offset_us, dst_port FROM packet_index
	      WHERE task_id = ? AND src_ip = ? AND proto IN (` + protoSet + `)
	      ORDER BY seq LIMIT ?`
	rows, err := st.DB().QueryContext(ctx, q, taskID, src, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []evRow
	for rows.Next() {
		var r evRow
		if err := rows.Scan(&r.seq, &r.ts, &r.dstPort); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ---- 规则 1: 端口扫描 ----

type portScanRule struct{}

func (r *portScanRule) Name() string     { return "Port Scan" }
func (r *portScanRule) Category() string { return "reconnaissance" }

func (r *portScanRule) Evaluate(ctx context.Context, taskID string, st *store.Store, p Params) ([]AlertResult, error) {
	pp := p.PortScan
	if pp.MinPorts <= 0 || pp.WindowSec <= 0 {
		return nil, nil
	}
	windowUs := pp.WindowSec * 1_000_000

	q := `SELECT src_ip, COUNT(DISTINCT dst_port)
	      FROM packet_index
	      WHERE task_id = ? AND proto IN (6, 17)
	      GROUP BY src_ip, (ts_offset_us / ?)
	      HAVING COUNT(DISTINCT dst_port) >= ?`
	rows, err := st.DB().QueryContext(ctx, q, taskID, windowUs, pp.MinPorts)
	if err != nil {
		return nil, err
	}
	type hit struct {
		src []byte
		cnt int64
	}
	var hits []hit
	for rows.Next() {
		var h hit
		if err := rows.Scan(&h.src, &h.cnt); err != nil {
			rows.Close()
			return nil, err
		}
		hits = append(hits, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	var out []AlertResult
	for _, h := range hits {
		ev, err := samplePacketsForSrc(ctx, st, taskID, "6,17", h.src, 500)
		if err != nil {
			return nil, err
		}
		seqs := make([]int64, 0, len(ev))
		events := make([]store.AlertEventRow, 0, len(ev))
		for _, e := range ev {
			seqs = append(seqs, e.seq)
			events = append(events, store.AlertEventRow{
				Seq: e.seq, TsOffsetUs: e.ts,
				Detail: mustJSON(map[string]any{"dst_port": e.dstPort}),
			})
		}
		out = append(out, AlertResult{
			Severity: severityFor(h.cnt, pp.MinPorts),
			Entities: map[string]string{"src": ipString(h.src)},
			Events:   events,
			Evidence: Evidence{
				Description: "源主机在窗口内向大量不同端口发起连接尝试",
				PacketSeqs:  seqs,
				Stats: map[string]any{
					"distinct_ports": h.cnt, "window_sec": pp.WindowSec,
					"threshold": pp.MinPorts,
				},
			},
		})
	}
	return out, nil
}

// ---- 规则 2: 主机发现 / 横向探测 ----

type hostDiscoRule struct{}

func (r *hostDiscoRule) Name() string     { return "Host Discovery" }
func (r *hostDiscoRule) Category() string { return "reconnaissance" }

func (r *hostDiscoRule) Evaluate(ctx context.Context, taskID string, st *store.Store, p Params) ([]AlertResult, error) {
	hp := p.HostDisco
	if hp.MinHosts <= 0 || hp.WindowSec <= 0 {
		return nil, nil
	}
	windowUs := hp.WindowSec * 1_000_000

	q := `SELECT src_ip, COUNT(DISTINCT dst_ip)
	      FROM packet_index
	      WHERE task_id = ? AND proto IN (1, 6, 17, 58) AND length(dst_ip) > 0
	      GROUP BY src_ip, (ts_offset_us / ?)
	      HAVING COUNT(DISTINCT dst_ip) >= ?`
	rows, err := st.DB().QueryContext(ctx, q, taskID, windowUs, hp.MinHosts)
	if err != nil {
		return nil, err
	}
	type hit struct {
		src []byte
		cnt int64
	}
	var hits []hit
	for rows.Next() {
		var h hit
		if err := rows.Scan(&h.src, &h.cnt); err != nil {
			rows.Close()
			return nil, err
		}
		hits = append(hits, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	var out []AlertResult
	for _, h := range hits {
		ev, err := samplePacketsForSrc(ctx, st, taskID, "1,6,17,58", h.src, 500)
		if err != nil {
			return nil, err
		}
		seqs := make([]int64, 0, len(ev))
		events := make([]store.AlertEventRow, 0, len(ev))
		for _, e := range ev {
			seqs = append(seqs, e.seq)
			events = append(events, store.AlertEventRow{Seq: e.seq, TsOffsetUs: e.ts})
		}
		out = append(out, AlertResult{
			Severity: severityFor(h.cnt, hp.MinHosts),
			Entities: map[string]string{"src": ipString(h.src)},
			Events:   events,
			Evidence: Evidence{
				Description: "源主机在窗口内向大量不同目标 IP 发起探测",
				PacketSeqs:  seqs,
				Stats: map[string]any{
					"distinct_hosts": h.cnt, "window_sec": hp.WindowSec,
					"threshold": hp.MinHosts,
				},
			},
		})
	}
	return out, nil
}

// ---- 规则 3: SYN 泛洪 ----

type synFloodRule struct{}

func (r *synFloodRule) Name() string     { return "SYN Flood" }
func (r *synFloodRule) Category() string { return "dos" }

func (r *synFloodRule) Evaluate(ctx context.Context, taskID string, st *store.Store, p Params) ([]AlertResult, error) {
	sp := p.SYNFlood
	if sp.MinSYN <= 0 || sp.WindowSec <= 0 {
		return nil, nil
	}
	windowUs := sp.WindowSec * 1_000_000

	// SYN 按 (dst_ip, dst_port) 分组计数；SYN-ACK 的源即 SYN 的目的，
	// 用 (src_ip, src_port) 分组后按同窗口 JOIN 对齐，才能算出真实握手比例。
	q := `SELECT s.dst_ip, s.dst_port, s.syns, COALESCE(a.synacks, 0) FROM (
	          SELECT dst_ip, dst_port, (ts_offset_us / ?) AS window, COUNT(*) AS syns
	          FROM syn_events
	          WHERE task_id = ? AND kind = 'syn'
	          GROUP BY dst_ip, dst_port, window
	      ) s
	      LEFT JOIN (
	          SELECT src_ip, src_port, (ts_offset_us / ?) AS window, COUNT(*) AS synacks
	          FROM syn_events
	          WHERE task_id = ? AND kind = 'synack'
	          GROUP BY src_ip, src_port, window
	      ) a ON a.src_ip = s.dst_ip AND a.src_port = s.dst_port AND a.window = s.window
	      WHERE s.syns >= ?`
	rows, err := st.DB().QueryContext(ctx, q,
		windowUs, taskID, // s 子查询
		windowUs, taskID, // a 子查询
		sp.MinSYN)
	if err != nil {
		return nil, err
	}
	type hit struct {
		dst     []byte
		port    int64
		syns    int64
		synacks int64
	}
	var hits []hit
	for rows.Next() {
		var h hit
		if err := rows.Scan(&h.dst, &h.port, &h.syns, &h.synacks); err != nil {
			rows.Close()
			return nil, err
		}
		if sp.MaxHandshakeR > 0 && float64(h.synacks)/float64(h.syns) >= sp.MaxHandshakeR {
			continue // 握手完成比例正常，非泛洪
		}
		hits = append(hits, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	var out []AlertResult
	for _, h := range hits {
		ev, err := synEvidence(ctx, st, taskID, h.dst, h.port, 200)
		if err != nil {
			return nil, err
		}
		seqs := make([]int64, 0, len(ev))
		events := make([]store.AlertEventRow, 0, len(ev))
		for _, e := range ev {
			seqs = append(seqs, e.seq)
			events = append(events, store.AlertEventRow{
				Seq: e.seq, TsOffsetUs: e.ts,
				Detail: mustJSON(map[string]any{"kind": "syn", "dst_port": h.port}),
			})
		}
		ratio := 0.0
		if h.syns > 0 {
			ratio = float64(h.synacks) / float64(h.syns)
		}
		out = append(out, AlertResult{
			Severity: "high",
			Entities: map[string]string{"target": ipString(h.dst) + ":" + strconv.FormatInt(h.port, 10)},
			Events:   events,
			Evidence: Evidence{
				Description: "目标端口在窗口内收到大量 SYN 且握手完成比例极低",
				PacketSeqs:  seqs,
				Stats: map[string]any{
					"syn_count": h.syns, "synack_count": h.synacks,
					"handshake_ratio": ratio, "window_sec": sp.WindowSec,
					"threshold": sp.MinSYN,
				},
			},
		})
	}
	return out, nil
}

func synEvidence(ctx context.Context, st *store.Store, taskID string, dst []byte, port int64, limit int) ([]evRow, error) {
	q := `SELECT seq, ts_offset_us, src_port FROM syn_events
	      WHERE task_id = ? AND kind = 'syn' AND dst_ip = ? AND dst_port = ?
	      ORDER BY seq LIMIT ?`
	rows, err := st.DB().QueryContext(ctx, q, taskID, dst, port, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []evRow
	for rows.Next() {
		var r evRow
		if err := rows.Scan(&r.seq, &r.ts, &r.dstPort); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
