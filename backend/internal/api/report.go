package api

import (
	"fmt"
	"io"
	"strings"

	"github.com/kongbowoo/pcap-analyzer/backend/internal/store"
)

func esc(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	s = strings.ReplaceAll(s, `"`, "&quot;")
	return s
}

func fmtTs(us int64) string {
	return fmt.Sprintf("%.3fs", float64(us)/1e6)
}

func fmtBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.2f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.2f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.2f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

func renderReportHTML(w io.Writer, t store.Task, ov store.Overview, alerts []alertDTO) {
	var sb strings.Builder
	sb.WriteString("<!DOCTYPE html><html lang=\"zh\"><head><meta charset=\"utf-8\">")
	sb.WriteString("<title>pcap 分析报告 - " + esc(t.Filename) + "</title>")
	sb.WriteString(`<style>
body{font-family:-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;margin:2rem;color:#1a1a2e;background:#fafafa}
h1{font-size:1.5rem;border-bottom:2px solid #4a6cf7;padding-bottom:.5rem}
h2{font-size:1.15rem;margin-top:1.8rem;color:#4a6cf7}
table{border-collapse:collapse;width:100%;margin:.6rem 0;font-size:.9rem}
th,td{border:1px solid #ddd;padding:.4rem .6rem;text-align:left}
th{background:#eef1fb}
.meta{color:#555;font-size:.9rem}
.badge{display:inline-block;padding:.1rem .5rem;border-radius:.6rem;font-size:.8rem;color:#fff}
.sev-critical{background:#c0392b}.sev-high{background:#e67e22}.sev-medium{background:#f1c40f;color:#333}.sev-low{background:#27ae60}
</style></head><body>`)

	sb.WriteString("<h1>pcap 分析报告</h1>")
	sb.WriteString(fmt.Sprintf(
		`<p class="meta">文件: <b>%s</b> · 大小: %s · 状态: %s · 数据包: %d（跳过 %d）· 解析耗时: %d ms</p>`,
		esc(t.Filename), fmtBytes(t.SizeBytes), t.Status, t.PacketTotal, t.PacketSkipped, t.ParseDurationMs))

	sb.WriteString("<h2>流量概览</h2>")
	sb.WriteString("<table><tr><th>指标</th><th>值</th></tr>")
	sb.WriteString(fmt.Sprintf("<tr><td>数据包总数</td><td>%d</td></tr>", ov.PacketTotal))
	sb.WriteString(fmt.Sprintf("<tr><td>字节总数</td><td>%s</td></tr>", fmtBytes(ov.ByteTotal)))
	sb.WriteString(fmt.Sprintf("<tr><td>会话数</td><td>%d</td></tr>", ov.FlowCount))
	if ov.PacketTotal > 0 {
		sb.WriteString(fmt.Sprintf("<tr><td>时间范围</td><td>%s ~ %s</td></tr>",
			fmtTs(ov.FirstTsUs), fmtTs(ov.LastTsUs)))
	}
	sb.WriteString("</table>")

	sb.WriteString("<h2>协议分布</h2>")
	sb.WriteString("<table><tr><th>协议</th><th>包数</th><th>字节</th></tr>")
	for _, p := range ov.ProtoDist {
		name := p.Name
		if name == "" {
			name = protoName(p.Proto)
		}
		sb.WriteString(fmt.Sprintf("<tr><td>%s</td><td>%d</td><td>%s</td></tr>",
			esc(name), p.Count, fmtBytes(p.Bytes)))
	}
	sb.WriteString("</table>")

	sb.WriteString("<h2>Top 会话</h2>")
	sb.WriteString("<table><tr><th>源</th><th>目的</th><th>协议</th><th>包数</th><th>字节</th></tr>")
	for _, f := range ov.TopFlows {
		sb.WriteString(fmt.Sprintf("<tr><td>%s:%d</td><td>%s:%d</td><td>%s</td><td>%d</td><td>%s</td></tr>",
			esc(f.SrcIP), f.SrcPort, esc(f.DstIP), f.DstPort,
			esc(protoName(f.Proto)), f.PktCount, fmtBytes(f.ByteCount)))
	}
	sb.WriteString("</table>")

	sb.WriteString("<h2>Top 源 / 目的</h2>")
	writeEndpoints := func(title string, rows []store.EndpointCount) {
		sb.WriteString("<p><b>" + title + "</b></p><table><tr><th>端点</th><th>包数</th><th>字节</th></tr>")
		for _, e := range rows {
			sb.WriteString(fmt.Sprintf("<tr><td>%s</td><td>%d</td><td>%s</td></tr>",
				esc(e.Endpoint), e.Count, fmtBytes(e.Bytes)))
		}
		sb.WriteString("</table>")
	}
	writeEndpoints("源", ov.TopSrcs)
	writeEndpoints("目的", ov.TopDsts)

	sb.WriteString("<h2>攻击告警</h2>")
	if len(alerts) == 0 {
		sb.WriteString("<p>未检测到攻击特征。</p>")
	} else {
		sb.WriteString("<table><tr><th>严重级</th><th>规则</th><th>类别</th><th>事件数</th><th>时间范围</th></tr>")
		for _, a := range alerts {
			sb.WriteString(fmt.Sprintf(`<tr><td><span class="badge sev-%s">%s</span></td><td>%s</td><td>%s</td><td>%d</td><td>%s ~ %s</td></tr>`,
				esc(a.Severity), esc(a.Severity), esc(a.RuleName), esc(a.Category),
				a.EventCount, fmtTs(a.FirstTsUs), fmtTs(a.LastTsUs)))
		}
		sb.WriteString("</table>")
		sb.WriteString("<p class=\"meta\">各告警的证据包与事件详情请通过 API 或页面查看。</p>")
	}

	sb.WriteString("</body></html>")
	io.WriteString(w, sb.String())
}
