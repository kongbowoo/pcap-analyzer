package rule

import (
	"context"
	"sort"
	"strings"

	"github.com/kongbowoo/pcap-analyzer/backend/internal/store"
)

// ---- 规则 7: DNS 隧道 / DGA ----

type dnsTunnelRule struct{}

func (r *dnsTunnelRule) Name() string     { return "DNS Tunneling / DGA" }
func (r *dnsTunnelRule) Category() string { return "dns" }

func (r *dnsTunnelRule) Evaluate(ctx context.Context, taskID string, st *store.Store, p Params) ([]AlertResult, error) {
	dp := p.DNSTunnel
	if dp.MaxNameLen <= 0 || dp.MaxLabelLen <= 0 {
		return nil, nil
	}

	names, err := distinctQueryNames(ctx, st, taskID)
	if err != nil {
		return nil, err
	}
	suspects := make(map[string][]string)
	for _, name := range names {
		reasons := dnsNameReasons(name, dp)
		if len(reasons) > 0 {
			suspects[name] = reasons
		}
	}

	// 频率维度：按 60s 窗口分桶取每个域名的最大查询次数
	if dp.QueriesPerMin > 0 {
		freq, err := dnsMaxBucketCount(ctx, st, taskID)
		if err != nil {
			return nil, err
		}
		for name, cnt := range freq {
			if cnt >= dp.QueriesPerMin {
				suspects[name] = append(suspects[name], "high_frequency")
			}
		}
	}
	if len(suspects) == 0 {
		return nil, nil
	}

	// 按域名稳定排序保证输出确定性（P5）
	ordered := make([]string, 0, len(suspects))
	for name := range suspects {
		ordered = append(ordered, name)
	}
	sort.Strings(ordered)

	var out []AlertResult
	for _, name := range ordered {
		reasons := suspects[name]
		ev, err := dnsEvidence(ctx, st, taskID, name, 100)
		if err != nil {
			return nil, err
		}
		events, seqs := finalizeEvents(ev)
		out = append(out, AlertResult{
			Severity: dnsSeverity(reasons),
			Entities: map[string]string{"domain": name},
			Events:   events,
			Evidence: Evidence{
				Description: "DNS 查询行为命中隧道/DGA 特征",
				PacketSeqs:  seqs,
				Stats: map[string]any{
					"reasons": reasons, "domain": name,
					"max_name_len": dp.MaxNameLen, "max_label_len": dp.MaxLabelLen,
					"min_entropy": dp.MinEntropy, "queries_per_min": dp.QueriesPerMin,
				},
			},
		})
	}
	return out, nil
}

func dnsNameReasons(name string, dp DNSTunnelParams) []string {
	var reasons []string
	if len(name) > dp.MaxNameLen {
		reasons = append(reasons, "long_name")
	}
	longest := ""
	for _, label := range strings.Split(name, ".") {
		if len(label) > len(longest) {
			longest = label
		}
	}
	if len(longest) > dp.MaxLabelLen {
		reasons = append(reasons, "long_label")
	}
	if len(longest) >= 8 && ShannonEntropy(longest) > dp.MinEntropy {
		reasons = append(reasons, "high_entropy")
	}
	return reasons
}

func distinctQueryNames(ctx context.Context, st *store.Store, taskID string) ([]string, error) {
	q := `SELECT DISTINCT query_name FROM dns_events WHERE task_id = ?`
	rows, err := st.DB().QueryContext(ctx, q, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func dnsMaxBucketCount(ctx context.Context, st *store.Store, taskID string) (map[string]int64, error) {
	windowUs := int64(60_000_000)
	q := `SELECT query_name, MAX(cnt) FROM (
	          SELECT query_name, COUNT(*) AS cnt FROM dns_events
	          WHERE task_id = ? GROUP BY query_name, (ts_offset_us / ?)
	      ) GROUP BY query_name`
	rows, err := st.DB().QueryContext(ctx, q, taskID, windowUs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]int64)
	for rows.Next() {
		var n string
		var c int64
		if err := rows.Scan(&n, &c); err != nil {
			return nil, err
		}
		out[n] = c
	}
	return out, rows.Err()
}

func dnsEvidence(ctx context.Context, st *store.Store, taskID, name string, limit int) ([]evRow, error) {
	q := `SELECT seq, ts_offset_us, query_len FROM dns_events
	      WHERE task_id = ? AND query_name = ? ORDER BY seq LIMIT ?`
	rows, err := st.DB().QueryContext(ctx, q, taskID, name, limit)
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

func dnsSeverity(reasons []string) string {
	if len(reasons) >= 2 {
		return "high"
	}
	return "medium"
}

// ---- 规则 8: ARP 欺骗 ----

type arpSpoofRule struct{}

func (r *arpSpoofRule) Name() string     { return "ARP Spoofing" }
func (r *arpSpoofRule) Category() string { return "spoofing" }

func (r *arpSpoofRule) Evaluate(ctx context.Context, taskID string, st *store.Store, p Params) ([]AlertResult, error) {
	ap := p.ARPSpoof
	if ap.MaxIPsPerMAC <= 0 {
		return nil, nil
	}
	q := `SELECT seq, ts_offset_us, sender_mac, sender_ip FROM arp_events WHERE task_id = ? ORDER BY seq`
	rows, err := st.DB().QueryContext(ctx, q, taskID)
	if err != nil {
		return nil, err
	}
	type arpRow struct {
		evRow
		mac, ip string
	}
	byMAC := make(map[string][]arpRow)
	var macOrder []string
	for rows.Next() {
		var a arpRow
		if err := rows.Scan(&a.seq, &a.ts, &a.mac, &a.ip); err != nil {
			rows.Close()
			return nil, err
		}
		if _, seen := byMAC[a.mac]; !seen {
			macOrder = append(macOrder, a.mac)
		}
		byMAC[a.mac] = append(byMAC[a.mac], a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	var out []AlertResult
	for _, mac := range macOrder {
		rowsForMAC := byMAC[mac]
		ips := make(map[string]bool)
		for _, a := range rowsForMAC {
			if a.ip != "" {
				ips[a.ip] = true
			}
		}
		if len(ips) <= ap.MaxIPsPerMAC {
			continue
		}
		ipList := make([]string, 0, len(ips))
		for ip := range ips {
			ipList = append(ipList, ip)
		}
		sort.Strings(ipList)
		events := make([]store.AlertEventRow, 0, len(rowsForMAC))
		seqs := make([]int64, 0, len(rowsForMAC))
		for _, a := range rowsForMAC {
			events = append(events, store.AlertEventRow{
				Seq: a.seq, TsOffsetUs: a.ts,
				Detail: mustJSON(map[string]any{"sender_mac": a.mac, "sender_ip": a.ip}),
			})
			seqs = append(seqs, a.seq)
		}
		out = append(out, AlertResult{
			Severity: "high",
			Entities: map[string]string{"mac": mac, "ips": strings.Join(ipList, ",")},
			Events:   events,
			Evidence: Evidence{
				Description: "同一 MAC 地址在抓包时段内声明了多个不同 IP",
				PacketSeqs:  seqs,
				Stats: map[string]any{
					"distinct_ips": len(ips), "ips": ipList,
					"max_ips_per_mac": ap.MaxIPsPerMAC,
				},
			},
		})
	}
	return out, nil
}
