package rule

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"testing"

	"github.com/kongbowoo/pcap-analyzer/backend/internal/store"
)

func setupRuleTest(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "rule.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	if err := st.CreateTask(ctx, store.Task{
		ID: "t-rule", Filename: "test.pcap", SizeBytes: 1000, UploadTime: 1700000000,
	}); err != nil {
		t.Fatalf("create task: %v", err)
	}
	return st
}

func ipB(s string) []byte {
	ip := net.ParseIP(s)
	if ip4 := ip.To4(); ip4 != nil {
		return []byte(ip4)
	}
	return []byte(ip)
}

func pktRow(seq int64, src, dst string, sport, dport uint16, proto uint8) store.PacketRow {
	return store.PacketRow{
		Seq: seq, TsOffsetUs: seq * 1000, // 1ms 间隔，全部落在窗口 0
		SrcIP: ipB(src), DstIP: ipB(dst),
		SrcPort: sport, DstPort: dport, Proto: proto,
		Length: 60, FlowID: seq, FileOffset: 100 + seq*64,
	}
}

func insertPackets(t *testing.T, st *store.Store, rows []store.PacketRow) {
	t.Helper()
	if err := st.InsertPacketsBatch(context.Background(), "t-rule", rows); err != nil {
		t.Fatalf("insert packets: %v", err)
	}
}

func evalRule(t *testing.T, r Rule, st *store.Store) []AlertResult {
	t.Helper()
	res, err := r.Evaluate(context.Background(), "t-rule", st, DefaultParams())
	if err != nil {
		t.Fatalf("evaluate %s: %v", r.Name(), err)
	}
	return res
}

var scanSrc, scanDst = "10.9.0.1", "10.0.0.10"

func portScanRows(nPorts, baseSeq int) []store.PacketRow {
	var rows []store.PacketRow
	for i := 0; i < nPorts; i++ {
		rows = append(rows, pktRow(int64(baseSeq+i), scanSrc, scanDst, 40000, uint16(1000+i), 6))
	}
	return rows
}

func TestPortScanThreshold(t *testing.T) {
	st := setupRuleTest(t)
	r := &portScanRule{}

	insertPackets(t, st, portScanRows(99, 0))
	if res := evalRule(t, r, st); len(res) != 0 {
		t.Fatalf("99 ports: got %d alerts, want 0", len(res))
	}

	insertPackets(t, st, portScanRows(200, 1000)) // 补足到 200 个不同端口
	res := evalRule(t, r, st)
	if len(res) != 1 {
		t.Fatalf("200 ports: got %d alerts, want 1", len(res))
	}
	if res[0].Severity != "high" { // 200 >= 2*100
		t.Errorf("severity = %s, want high", res[0].Severity)
	}
	if res[0].Entities["src"] != scanSrc {
		t.Errorf("entity src = %s, want %s", res[0].Entities["src"], scanSrc)
	}
}

func TestHostDiscoThreshold(t *testing.T) {
	st := setupRuleTest(t)
	r := &hostDiscoRule{}

	var rows []store.PacketRow
	for i := 0; i < 49; i++ {
		rows = append(rows, pktRow(int64(i), scanSrc, fmt.Sprintf("10.1.0.%d", i+1), 0, 0, 1)) // ICMP，49 个不同 dst
	}
	insertPackets(t, st, rows)
	if res := evalRule(t, r, st); len(res) != 0 {
		t.Fatalf("49 hosts: got %d alerts, want 0", len(res))
	}

	// 追加第 50 个不同 dst
	more := []store.PacketRow{pktRow(49, scanSrc, "10.1.0.50", 0, 0, 1)}
	insertPackets(t, st, more)
	res := evalRule(t, r, st)
	if len(res) != 1 {
		t.Fatalf("50 hosts: got %d alerts, want 1", len(res))
	}
	if res[0].Severity != "medium" {
		t.Errorf("severity = %s, want medium", res[0].Severity)
	}
}

func TestSYNFloodThresholdAndRatio(t *testing.T) {
	st := setupRuleTest(t)
	r := &synFloodRule{}
	floodSrc, floodDst := "10.9.1.1", "10.0.1.100"

	insertSYN := func(kind string, n int, baseSeq int64, sport uint16) {
		var rows []store.SYNEventRow
		for i := 0; i < n; i++ {
			rows = append(rows, store.SYNEventRow{
				Seq: baseSeq + int64(i), TsOffsetUs: (baseSeq + int64(i)) * 1000,
				SrcIP: ipB(floodSrc), DstIP: ipB(floodDst),
				SrcPort: sport, DstPort: 80, Kind: kind,
			})
		}
		if err := st.InsertSYNEvents(context.Background(), "t-rule", rows); err != nil {
			t.Fatalf("insert syn: %v", err)
		}
	}

	// 999 SYN + 无 synack：低于阈值
	insertSYN("syn", 999, 0, 51000)
	if res := evalRule(t, r, st); len(res) != 0 {
		t.Fatalf("999 syn: got %d alerts, want 0", len(res))
	}

	// 补 1 SYN 达到 1000，加 50 synack（ratio 5% < 50%）→ 命中
	insertSYN("syn", 1, 999, 51000)
	insertSYN("synack", 50, 2000, 80)
	res := evalRule(t, r, st)
	if len(res) != 1 {
		t.Fatalf("1000 syn: got %d alerts, want 1", len(res))
	}
	if res[0].Entities["target"] != floodDst+":80" {
		t.Errorf("target = %s, want %s:80", res[0].Entities["target"], floodDst)
	}

	// 握手比例正常（synack/syn >= 0.5）的端口不应告警：另一目标端口 8080
	// 注意 synack 的窗口须与 syn 重叠（窗口 10s，syn 在 100s~101.2s，synack 放在 105s）
	var rows []store.SYNEventRow
	for i := 0; i < 1200; i++ {
		rows = append(rows, store.SYNEventRow{
			Seq: 100000 + int64(i), TsOffsetUs: (100000 + int64(i)) * 1000,
			SrcIP: ipB("10.9.1.2"), DstIP: ipB(floodDst),
			SrcPort: 52000, DstPort: 8080, Kind: "syn",
		})
	}
	for i := 0; i < 700; i++ {
		rows = append(rows, store.SYNEventRow{
			Seq: 105000 + int64(i), TsOffsetUs: (105000 + int64(i)) * 1000,
			SrcIP: ipB(floodDst), DstIP: ipB("10.9.1.2"),
			SrcPort: 8080, DstPort: 52000, Kind: "synack",
		})
	}
	if err := st.InsertSYNEvents(context.Background(), "t-rule", rows); err != nil {
		t.Fatalf("insert syn: %v", err)
	}
	res = evalRule(t, r, st)
	if len(res) != 1 {
		t.Fatalf("normal handshake port should not alert: got %d alerts, want 1", len(res))
	}
}

func TestSQLiMatch(t *testing.T) {
	st := setupRuleTest(t)
	r := &sqliRule{}
	err := st.InsertHTTPEvents(context.Background(), "t-rule", []store.HTTPEventRow{
		{Seq: 1, FlowID: 1, Method: "GET", Path: "/item.php", Query: "id=1%20UNION%20SELECT%20password%20FROM%20users", TsOffsetUs: 1000},
		{Seq: 2, FlowID: 1, Method: "GET", Path: "/item.php", Query: "id=2", TsOffsetUs: 2000},
		{Seq: 3, FlowID: 1, Method: "GET", Path: "/page", Query: "p=about", TsOffsetUs: 3000},
	})
	if err != nil {
		t.Fatal(err)
	}
	res := evalRule(t, r, st)
	if len(res) != 1 {
		t.Fatalf("got %d alerts, want 1 (同源聚合)", len(res))
	}
	if len(res[0].Events) != 1 {
		t.Errorf("events = %d, want 1 (仅命中 1 条请求)", len(res[0].Events))
	}
	if res[0].Severity != "high" {
		t.Errorf("severity = %s, want high", res[0].Severity)
	}
}

func TestXSSMatch(t *testing.T) {
	st := setupRuleTest(t)
	r := &xssRule{}
	err := st.InsertHTTPEvents(context.Background(), "t-rule", []store.HTTPEventRow{
		{Seq: 1, FlowID: 1, Method: "GET", Path: "/search", Query: "q=<script>alert(1)</script>", TsOffsetUs: 1000},
		{Seq: 2, FlowID: 1, Method: "GET", Path: "/search", Query: "q=hello", TsOffsetUs: 2000},
	})
	if err != nil {
		t.Fatal(err)
	}
	res := evalRule(t, r, st)
	if len(res) != 1 || len(res[0].Events) != 1 {
		t.Fatalf("got %d alerts / %d events, want 1/1", len(res), len(res[0].Events))
	}
}

func TestBruteForceThreshold(t *testing.T) {
	st := setupRuleTest(t)
	r := &bruteForceRule{}

	mkRows := func(n int, method, path string, status int64) []store.HTTPEventRow {
		var rows []store.HTTPEventRow
		for i := 0; i < n; i++ {
			rows = append(rows, store.HTTPEventRow{
				Seq: int64(i + 1), FlowID: 1, Method: method, Path: path,
				StatusCode: status, TsOffsetUs: int64(i+1) * 1000,
			})
		}
		return rows
	}

	// 9 次失败认证：低于阈值
	if err := st.InsertHTTPEvents(context.Background(), "t-rule", mkRows(9, "POST", "/login", 401)); err != nil {
		t.Fatal(err)
	}
	if res := evalRule(t, r, st); len(res) != 0 {
		t.Fatalf("9 failures: got %d alerts, want 0", len(res))
	}
	// 补足 10 次
	if err := st.InsertHTTPEvents(context.Background(), "t-rule", mkRows(10, "POST", "/login", 401)); err != nil {
		t.Fatal(err)
	}
	res := evalRule(t, r, st)
	if len(res) != 1 {
		t.Fatalf("10 failures: got %d alerts, want 1", len(res))
	}
	if res[0].Entities["endpoint"] != "/login" {
		t.Errorf("endpoint = %s, want /login", res[0].Entities["endpoint"])
	}

	// 200 状态不计入失败：替换全部为 200 后无告警
	if err := st.InsertHTTPEvents(context.Background(), "t-rule", mkRows(10, "POST", "/login", 200)); err != nil {
		t.Fatal(err)
	}
	if res := evalRule(t, r, st); len(res) != 0 {
		t.Fatalf("200 status: got %d alerts, want 0", len(res))
	}
}

func TestDNSTunnelDetection(t *testing.T) {
	st := setupRuleTest(t)
	r := &dnsTunnelRule{}

	mkDNS := func(seq int64, name string) store.DNSEventRow {
		return store.DNSEventRow{Seq: seq, TsOffsetUs: seq * 1000, QueryName: name, QueryLen: int64(len(name))}
	}
	// 正常域名 + 超长高熵 label 隧道域名
	rows := []store.DNSEventRow{mkDNS(1, "www.example.com"), mkDNS(2, "api.service.org")}
	encoded := "a3f9k2m8x1q7w5e2r9t4y8u1i5o3p7a2s4d6g8h1.tunnel.example"
	rows = append(rows, mkDNS(3, encoded))
	if err := st.InsertDNSEvents(context.Background(), "t-rule", rows); err != nil {
		t.Fatal(err)
	}
	res := evalRule(t, r, st)
	if len(res) != 1 {
		t.Fatalf("got %d alerts, want 1", len(res))
	}
	if res[0].Entities["domain"] != encoded {
		t.Errorf("domain = %s, want %s", res[0].Entities["domain"], encoded)
	}
	if len(res[0].Evidence.Stats["reasons"].([]string)) < 2 {
		t.Errorf("reasons = %v, want at least 2 (long_label + high_entropy)", res[0].Evidence.Stats["reasons"])
	}

	// 高频维度：正常域名 110 次/分钟
	var freq []store.DNSEventRow
	for i := 0; i < 110; i++ {
		freq = append(freq, mkDNS(int64(100+i), "freq.example.com"))
	}
	if err := st.InsertDNSEvents(context.Background(), "t-rule", freq); err != nil {
		t.Fatal(err)
	}
	res = evalRule(t, r, st)
	if len(res) != 2 {
		t.Fatalf("got %d alerts, want 2 (tunnel + high frequency)", len(res))
	}
}

func TestARPSpoofDetection(t *testing.T) {
	st := setupRuleTest(t)
	r := &arpSpoofRule{}

	mkARP := func(seq int64, mac, ip string) store.ARPEventRow {
		return store.ARPEventRow{Seq: seq, Op: 1, SenderMAC: mac, SenderIP: ip, TsOffsetUs: seq * 1000}
	}
	// 同 MAC 2 个 IP：达到 MaxIPsPerMAC，不告警
	rows := []store.ARPEventRow{
		mkARP(1, "aa:bb:cc:00:00:01", "10.9.8.1"),
		mkARP(2, "aa:bb:cc:00:00:01", "10.9.8.2"),
	}
	if err := st.InsertARPEvents(context.Background(), "t-rule", rows); err != nil {
		t.Fatal(err)
	}
	if res := evalRule(t, r, st); len(res) != 0 {
		t.Fatalf("2 ips: got %d alerts, want 0", len(res))
	}
	// 第 3 个 IP → 告警
	rows = append(rows, mkARP(3, "aa:bb:cc:00:00:01", "10.9.8.3"))
	if err := st.InsertARPEvents(context.Background(), "t-rule", rows); err != nil {
		t.Fatal(err)
	}
	res := evalRule(t, r, st)
	if len(res) != 1 {
		t.Fatalf("3 ips: got %d alerts, want 1", len(res))
	}
	if res[0].Severity != "high" {
		t.Errorf("severity = %s, want high", res[0].Severity)
	}
	if len(res[0].Events) != 3 {
		t.Errorf("event count = %d, want 3", len(res[0].Events))
	}
}

func TestSensLeakDetection(t *testing.T) {
	st := setupRuleTest(t)
	r := &sensLeakRule{}

	rows := []store.HTTPEventRow{
		{Seq: 1, FlowID: 1, Method: "POST", Path: "/profile", TsOffsetUs: 1000, BodyPreview: []byte("password=hunter2secret")},
		{Seq: 2, FlowID: 1, Method: "POST", Path: "/profile", TsOffsetUs: 2000, BodyPreview: []byte("id_card=110101199003077758")},
		{Seq: 3, FlowID: 1, Method: "POST", Path: "/pay", TsOffsetUs: 3000, BodyPreview: []byte("card=4111111111111111")},
		{Seq: 4, FlowID: 1, Method: "POST", Path: "/safe", TsOffsetUs: 4000, BodyPreview: []byte("hello world")},
	}
	if err := st.InsertHTTPEvents(context.Background(), "t-rule", rows); err != nil {
		t.Fatal(err)
	}
	res := evalRule(t, r, st)
	if len(res) != 3 {
		t.Fatalf("got %d alerts, want 3 (password/id_card/bank_card)", len(res))
	}
	sevByType := map[string]string{}
	for _, a := range res {
		sevByType[a.Entities["type"]] = a.Severity
	}
	if sevByType["password"] != "medium" {
		t.Errorf("password severity = %s, want medium", sevByType["password"])
	}
	if sevByType["id_card"] != "high" || sevByType["bank_card"] != "high" {
		t.Errorf("id_card=%s bank_card=%s, want high/high", sevByType["id_card"], sevByType["bank_card"])
	}
}

func TestShannonEntropy(t *testing.T) {
	low := ShannonEntropy("aaaaaaaa")
	high := ShannonEntropy("a3f9k2m8x1q7")
	if low > 0.1 {
		t.Errorf("low entropy string = %f, want ~0", low)
	}
	if high < 3.0 {
		t.Errorf("high entropy string = %f, want > 3.0", high)
	}
	if ShannonEntropy("") != 0 {
		t.Error("empty string entropy should be 0")
	}
}

// TestDefaultParamsRegexValid 保证默认正则集全部可编译。
func TestDefaultParamsRegexValid(t *testing.T) {
	p := DefaultParams()
	for _, set := range [][]string{p.SQLi.Patterns, p.XSS.Patterns, p.SensLeak.Patterns} {
		if _, err := compilePatterns(set); err != nil {
			t.Fatalf("default patterns invalid: %v", err)
		}
	}
	if _, err := compilePatterns([]string{p.BruteForce.LoginPathRe}); err != nil {
		t.Fatalf("login path regex invalid: %v", err)
	}
}
