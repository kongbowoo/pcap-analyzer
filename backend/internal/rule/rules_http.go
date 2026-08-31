package rule

import (
	"context"
	"net/url"
	"regexp"
	"sort"

	"github.com/kongbowoo/pcap-analyzer/backend/internal/store"
)

// urlDecode 对 URI 片段做 URL 解码，失败时返回原串。
func urlDecode(s string) string {
	if d, err := url.PathUnescape(s); err == nil {
		return d
	}
	return s
}

func defaultSQLiPatterns() []string {
	return []string{
		`(?i)\bunion\b[\s\S]{0,64}?\bselect\b`,
		`(?i)\bselect\b[\s\S]{0,64}?\bfrom\b`,
		`(?i)('|%27)\s*(or|and)\s*('|%27|\d)`,
		`(?i)\b(or|and)\s+\d+\s*=\s*\d+`,
		`(?i);\s*(drop|delete|update|insert)\b`,
		`(?i)\bdrop\s+table\b`,
		`(?i)\bsleep\s*\(\s*\d+`,
		`(?i)\bbenchmark\s*\(`,
		`(?i)\bwaitfor\s+delay\b`,
	}
}

func defaultXSSPatterns() []string {
	return []string{
		`(?i)<script\b`,
		`(?i)javascript\s*:`,
		`(?i)\bon(error|load|click|mouseover|focus)\s*=`,
		`(?i)<iframe\b`,
		`(?i)document\s*\.\s*cookie`,
		`(?i)\balert\s*\(\s*\d*\s*\)`,
		`(?i)\beval\s*\(`,
	}
}

func defaultSensLeakPatterns() []string {
	return []string{
		`(?i)(password|passwd|pwd)\s*[:=]\s*[^\s&;]{1,64}`,
		`\b[1-9]\d{5}(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b`,
		`\b[3-6]\d{15,18}\b`,
	}
}

type httpEvent struct {
	seq, flowID, ts, status int64
	method, host, path      string
	query                   string
	body                    []byte
}

func loadHTTPEvents(ctx context.Context, st *store.Store, taskID string) ([]httpEvent, error) {
	q := `SELECT seq, flow_id, ts_offset_us, status_code, method, host, path, query, body_preview
	      FROM http_events WHERE task_id = ? ORDER BY seq`
	rows, err := st.DB().QueryContext(ctx, q, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []httpEvent
	for rows.Next() {
		var e httpEvent
		if err := rows.Scan(&e.seq, &e.flowID, &e.ts, &e.status, &e.method, &e.host, &e.path, &e.query, &e.body); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// loadFlowSrcs 返回 flow_id -> 源 IP 字符串映射，用于为 HTTP 事件补充攻击者实体。
func loadFlowSrcs(ctx context.Context, st *store.Store, taskID string) (map[int64]string, error) {
	q := `SELECT flow_id, src_ip FROM flows WHERE task_id = ?`
	rows, err := st.DB().QueryContext(ctx, q, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int64]string)
	for rows.Next() {
		var id int64
		var src string
		if err := rows.Scan(&id, &src); err != nil {
			return nil, err
		}
		out[id] = src
	}
	return out, rows.Err()
}

func compilePatterns(patterns []string) ([]*regexp.Regexp, error) {
	var out []*regexp.Regexp
	for _, p := range patterns {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, err
		}
		out = append(out, re)
	}
	return out, nil
}

// matchTarget 返回第一个命中的正则下标，-1 表示无命中。
func matchTarget(res []*regexp.Regexp, targets ...string) int {
	for i, re := range res {
		for _, t := range targets {
			if t != "" && re.MatchString(t) {
				return i
			}
		}
	}
	return -1
}

func finalizeEvents(rows []evRow) ([]store.AlertEventRow, []int64) {
	sort.Slice(rows, func(i, j int) bool { return rows[i].seq < rows[j].seq })
	events := make([]store.AlertEventRow, 0, len(rows))
	seqs := make([]int64, 0, len(rows))
	for _, e := range rows {
		events = append(events, store.AlertEventRow{Seq: e.seq, TsOffsetUs: e.ts})
		seqs = append(seqs, e.seq)
	}
	return events, seqs
}

// ---- 规则 4: SQL 注入 ----

type sqliRule struct{}

func (r *sqliRule) Name() string     { return "SQL Injection" }
func (r *sqliRule) Category() string { return "web_attack" }

func (r *sqliRule) Evaluate(ctx context.Context, taskID string, st *store.Store, p Params) ([]AlertResult, error) {
	res, err := compilePatterns(p.SQLi.Patterns)
	if err != nil {
		return nil, err
	}
	evs, err := loadHTTPEvents(ctx, st, taskID)
	if err != nil {
		return nil, err
	}
	srcs, err := loadFlowSrcs(ctx, st, taskID)
	if err != nil {
		return nil, err
	}

	bySrc := make(map[string][]evRow)
	var order []string
	for _, e := range evs {
		if e.method == "" || e.path == "" {
			continue
		}
		idx := matchTarget(res, urlDecode(e.path), urlDecode(e.query))
		if idx < 0 {
			continue
		}
		src := srcs[e.flowID]
		if _, seen := bySrc[src]; !seen {
			order = append(order, src)
		}
		bySrc[src] = append(bySrc[src], evRow{seq: e.seq, ts: e.ts})
	}

	var out []AlertResult
	for _, src := range order {
		events, seqs := finalizeEvents(bySrc[src])
		out = append(out, AlertResult{
			Severity: "high",
			Entities: map[string]string{"src": src},
			Events:   events,
			Evidence: Evidence{
				Description: "HTTP 请求的 URI 或参数命中 SQL 注入特征",
				PacketSeqs:  seqs,
				Stats:       map[string]any{"request_count": len(seqs), "patterns": len(res)},
			},
		})
	}
	return out, nil
}

// ---- 规则 5: XSS ----

type xssRule struct{}

func (r *xssRule) Name() string     { return "XSS" }
func (r *xssRule) Category() string { return "web_attack" }

func (r *xssRule) Evaluate(ctx context.Context, taskID string, st *store.Store, p Params) ([]AlertResult, error) {
	res, err := compilePatterns(p.XSS.Patterns)
	if err != nil {
		return nil, err
	}
	evs, err := loadHTTPEvents(ctx, st, taskID)
	if err != nil {
		return nil, err
	}
	srcs, err := loadFlowSrcs(ctx, st, taskID)
	if err != nil {
		return nil, err
	}

	bySrc := make(map[string][]evRow)
	var order []string
	for _, e := range evs {
		if e.method == "" {
			continue
		}
		idx := matchTarget(res, urlDecode(e.path), urlDecode(e.query))
		if idx < 0 {
			continue
		}
		src := srcs[e.flowID]
		if _, seen := bySrc[src]; !seen {
			order = append(order, src)
		}
		bySrc[src] = append(bySrc[src], evRow{seq: e.seq, ts: e.ts})
	}

	var out []AlertResult
	for _, src := range order {
		events, seqs := finalizeEvents(bySrc[src])
		out = append(out, AlertResult{
			Severity: "medium",
			Entities: map[string]string{"src": src},
			Events:   events,
			Evidence: Evidence{
				Description: "HTTP 请求参数命中 XSS 载荷特征",
				PacketSeqs:  seqs,
				Stats:       map[string]any{"request_count": len(seqs), "patterns": len(res)},
			},
		})
	}
	return out, nil
}

// ---- 规则 6: 暴力破解 ----

type bruteForceRule struct{}

func (r *bruteForceRule) Name() string     { return "Brute Force" }
func (r *bruteForceRule) Category() string { return "credential_access" }

func (r *bruteForceRule) Evaluate(ctx context.Context, taskID string, st *store.Store, p Params) ([]AlertResult, error) {
	bp := p.BruteForce
	if bp.MinFailures <= 0 || bp.WindowSec <= 0 {
		return nil, nil
	}
	loginRe, err := regexp.Compile(bp.LoginPathRe)
	if err != nil {
		return nil, err
	}
	windowUs := bp.WindowSec * 1_000_000

	evs, err := loadHTTPEvents(ctx, st, taskID)
	if err != nil {
		return nil, err
	}
	srcs, err := loadFlowSrcs(ctx, st, taskID)
	if err != nil {
		return nil, err
	}

	type key struct {
		src, path string
		bucket    int64
	}
	groups := make(map[key][]evRow)
	for _, e := range evs {
		if e.method != "POST" && e.method != "PUT" {
			continue
		}
		if e.status != 401 && e.status != 403 {
			continue
		}
		if !loginRe.MatchString(e.path) {
			continue
		}
		src := srcs[e.flowID]
		k := key{src: src, path: e.path, bucket: e.ts / windowUs}
		groups[k] = append(groups[k], evRow{seq: e.seq, ts: e.ts})
	}

	var out []AlertResult
	for k, rows := range groups {
		if int64(len(rows)) < bp.MinFailures {
			continue
		}
		events, seqs := finalizeEvents(rows)
		out = append(out, AlertResult{
			Severity: severityFor(int64(len(rows)), bp.MinFailures),
			Entities: map[string]string{"src": k.src, "endpoint": k.path},
			Events:   events,
			Evidence: Evidence{
				Description: "同一源对同一登录端点的失败认证次数超过阈值",
				PacketSeqs:  seqs,
				Stats: map[string]any{
					"failures": len(rows), "window_sec": bp.WindowSec,
					"threshold": bp.MinFailures,
				},
			},
		})
	}
	return out, nil
}

// ---- 规则 9: 敏感信息泄露 ----

var sensLeakTypes = []string{"password", "id_card", "bank_card"}

type sensLeakRule struct{}

func (r *sensLeakRule) Name() string     { return "Sensitive Data Leak" }
func (r *sensLeakRule) Category() string { return "data_leak" }

func (r *sensLeakRule) Evaluate(ctx context.Context, taskID string, st *store.Store, p Params) ([]AlertResult, error) {
	res, err := compilePatterns(p.SensLeak.Patterns)
	if err != nil {
		return nil, err
	}
	if len(res) != len(sensLeakTypes) {
		// 参数数量与类型映射不一致时截断处理，避免越界
		res = res[:min(len(res), len(sensLeakTypes))]
	}
	evs, err := loadHTTPEvents(ctx, st, taskID)
	if err != nil {
		return nil, err
	}
	srcs, err := loadFlowSrcs(ctx, st, taskID)
	if err != nil {
		return nil, err
	}

	type leakKey struct {
		src    string
		typeID int
	}
	groups := make(map[leakKey][]evRow)
	var order []leakKey
	for _, e := range evs {
		if e.method == "" && e.status == 0 {
			continue
		}
		for ti, re := range res {
			if re.Match(e.body) {
				k := leakKey{src: srcs[e.flowID], typeID: ti}
				if _, seen := groups[k]; !seen {
					order = append(order, k)
				}
				groups[k] = append(groups[k], evRow{seq: e.seq, ts: e.ts})
				break
			}
		}
	}

	var out []AlertResult
	for _, k := range order {
		rows := groups[k]
		events, seqs := finalizeEvents(rows)
		out = append(out, AlertResult{
			Severity: sensLeakSeverity(sensLeakTypes[k.typeID]),
			Entities: map[string]string{"src": k.src, "type": sensLeakTypes[k.typeID]},
			Events:   events,
			Evidence: Evidence{
				Description: "HTTP 明文内容命中敏感信息特征: " + sensLeakTypes[k.typeID],
				PacketSeqs:  seqs,
				Stats:       map[string]any{"match_count": len(seqs)},
			},
		})
	}
	return out, nil
}

func sensLeakSeverity(typeName string) string {
	if typeName == "password" {
		return "medium"
	}
	return "high"
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
