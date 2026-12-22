package task

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/kongbowoo/pcap-analyzer/backend/internal/rule"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/store"
)

// tsFrame 是带相对时间戳（微秒）的合成帧。
type tsFrame struct {
	tsUs int64
	data []byte
}

func buildAttackPcap(frames []tsFrame) []byte {
	var buf bytes.Buffer
	h := make([]byte, 24)
	binary.LittleEndian.PutUint32(h[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(h[4:6], 2)
	binary.LittleEndian.PutUint16(h[6:8], 4)
	binary.LittleEndian.PutUint32(h[16:20], 65535)
	binary.LittleEndian.PutUint32(h[20:24], 1)
	buf.Write(h)
	for _, f := range frames {
		rh := make([]byte, 16)
		binary.LittleEndian.PutUint32(rh[0:4], uint32(f.tsUs/1e6))
		binary.LittleEndian.PutUint32(rh[4:8], uint32(f.tsUs%1e6))
		binary.LittleEndian.PutUint32(rh[8:12], uint32(len(f.data)))
		binary.LittleEndian.PutUint32(rh[12:16], uint32(len(f.data)))
		buf.Write(rh)
		buf.Write(f.data)
	}
	return buf.Bytes()
}

func ipv4Bytes(octets ...byte) [4]byte {
	var out [4]byte
	copy(out[:], octets)
	return out
}

func tcpFrame(src, dst [4]byte, sport, dport uint16, flags byte) []byte {
	return buildEth(0x0800, buildIPv4(6, src, dst, buildTCP(sport, dport, flags)))
}

func icmpEchoFrame(src, dst [4]byte) []byte {
	return buildEth(0x0800, buildIPv4(1, src, dst, []byte{8, 0, 0, 0, 0, 1, 0, 1}))
}

func buildTCPPayload(srcPort, dstPort uint16, flags byte, payload []byte) []byte {
	b := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(b[0:2], srcPort)
	binary.BigEndian.PutUint16(b[2:4], dstPort)
	binary.BigEndian.PutUint32(b[4:8], 1000)
	binary.BigEndian.PutUint32(b[8:12], 2000)
	b[12] = 5 << 4
	b[13] = flags
	copy(b[20:], payload)
	return b
}

func httpReqFrame(src, dst [4]byte, sport, dport uint16, req string) []byte {
	return buildEth(0x0800, buildIPv4(6, src, dst, buildTCPPayload(sport, dport, 0x18, []byte(req))))
}

func httpRespFrame(src, dst [4]byte, sport, dport uint16, code int, body string) []byte {
	resp := fmt.Sprintf("HTTP/1.1 %d OK\r\nContent-Length: %d\r\n\r\n%s", code, len(body), body)
	return buildEth(0x0800, buildIPv4(6, src, dst, buildTCPPayload(sport, dport, 0x18, []byte(resp))))
}

func tcpWithPayload(src, dst [4]byte, sport, dport uint16, flags byte, payload []byte) []byte {
	return buildEth(0x0800, buildIPv4(6, src, dst, buildTCPPayload(sport, dport, flags, payload)))
}

func arpDeclFrame(senderMAC [6]byte, senderIP [4]byte) []byte {
	b := make([]byte, 28)
	binary.BigEndian.PutUint16(b[0:2], 1)
	binary.BigEndian.PutUint16(b[2:4], 0x0800)
	b[4] = 6
	b[5] = 4
	binary.BigEndian.PutUint16(b[6:8], 1)
	copy(b[8:14], senderMAC[:])
	copy(b[14:18], senderIP[:])
	copy(b[24:28], senderIP[:])
	return buildEth(0x0806, b)
}

func dnsQueryFrame(src, dst [4]byte, sport uint16, qname string) []byte {
	return buildEth(0x0800, buildIPv4(17, src, dst, buildUDP(sport, 53, dnsQueryBytes(qname))))
}

func dnsQueryBytes(qname string) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	for _, label := range strings.Split(qname, ".") {
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0)
	buf.Write([]byte{0x00, 0x01, 0x00, 0x01})
	return buf.Bytes()
}

// buildAttackPcapFrames 程序化构造覆盖 9 类攻击特征的流量。
// 每类攻击使用独立源实体，避免相互干扰。
func buildAttackPcapFrames() []tsFrame {
	var f []tsFrame
	ts := int64(0)
	next := func() int64 { ts += 1000; return ts } // 1ms 间隔，全部落在最小窗口内

	scanSrc := ipv4Bytes(10, 9, 9, 1)
	target := ipv4Bytes(10, 0, 0, 10)

	// 1. 端口扫描：150 个不同端口
	for p := 1000; p < 1150; p++ {
		f = append(f, tsFrame{next(), tcpFrame(scanSrc, target, 40000, uint16(p), 0x02)})
	}

	// 2. 主机发现：60 个不同目标 IP 的 ICMP echo
	discoSrc := ipv4Bytes(10, 9, 9, 2)
	for i := 1; i <= 60; i++ {
		dst := ipv4Bytes(10, 1, 0, byte(i))
		f = append(f, tsFrame{next(), icmpEchoFrame(discoSrc, dst)})
	}

	// 3. SYN 泛洪：1200 SYN + 100 SYN-ACK（比例 8.3% < 50%）
	floodSrc := ipv4Bytes(10, 9, 9, 3)
	floodTarget := ipv4Bytes(10, 0, 0, 100)
	for i := 0; i < 1200; i++ {
		f = append(f, tsFrame{next(), tcpFrame(floodSrc, floodTarget, 50000+uint16(i%100), 80, 0x02)})
	}
	for i := 0; i < 100; i++ {
		f = append(f, tsFrame{next(), tcpFrame(floodTarget, floodSrc, 80, 50000+uint16(i%100), 0x12)})
	}

	// 4. SQL 注入
	sqliSrc := ipv4Bytes(10, 9, 9, 4)
	f = append(f, tsFrame{next(), httpReqFrame(sqliSrc, target, 41000, 80,
		"GET /item.php?id=1%20UNION%20SELECT%20username,password%20FROM%20users HTTP/1.1\r\nHost: shop.local\r\n\r\n")})
	// 5. XSS
	f = append(f, tsFrame{next(), httpReqFrame(sqliSrc, target, 41001, 80,
		"GET /search?q=<script>alert(1)</script> HTTP/1.1\r\nHost: shop.local\r\n\r\n")})

	// 6. 暴力破解：12 次 POST /login + 401 响应
	bruteSrc := ipv4Bytes(10, 9, 9, 5)
	for i := 0; i < 12; i++ {
		sport := uint16(42000 + i)
		f = append(f, tsFrame{next(), httpReqFrame(bruteSrc, target, sport, 80,
			"POST /login HTTP/1.1\r\nHost: shop.local\r\nContent-Length: 25\r\n\r\nuser=admin&password=x"+fmt.Sprint(i))})
		f = append(f, tsFrame{next(), httpRespFrame(target, bruteSrc, 80, sport, 401, "unauthorized")})
	}

	// 7. DNS 隧道/DGA：超长高熵 label；另加一个高频正常域名
	dnsSrc := ipv4Bytes(10, 9, 9, 6)
	tunnelLabel := "a3f9k2m8x1q7w5e2r9t4y8u1i5o3p7a2s4d6g8h1"
	f = append(f, tsFrame{next(), dnsQueryFrame(dnsSrc, target, 53000, tunnelLabel+".tunnel.example")})
	for i := 0; i < 110; i++ {
		f = append(f, tsFrame{next(), dnsQueryFrame(dnsSrc, target, uint16(53001+i%50), "freq.example.com")})
	}

	// 8. ARP 欺骗：同一 MAC 声明 3 个不同 IP
	spoofMAC := [6]byte{0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x01}
	spoofIPs := [][]byte{{10, 9, 8, 1}, {10, 9, 8, 2}, {10, 9, 8, 3}}
	for _, ipb := range spoofIPs {
		var sip [4]byte
		copy(sip[:], ipb)
		f = append(f, tsFrame{next(), arpDeclFrame(spoofMAC, sip)})
	}

	// 9. 敏感信息泄露：POST body 携带密码、身份证、银行卡
	leakSrc := ipv4Bytes(10, 9, 9, 7)
	f = append(f, tsFrame{next(), httpReqFrame(leakSrc, target, 43000, 80,
		"POST /api/profile HTTP/1.1\r\nHost: shop.local\r\nContent-Length: 46\r\n\r\npassword=hunter2secret&id_card=110101199003077758")})
	f = append(f, tsFrame{next(), httpReqFrame(leakSrc, target, 43001, 80,
		"POST /api/pay HTTP/1.1\r\nHost: shop.local\r\nContent-Length: 22\r\n\r\ncard=4111111111111111")})

	return f
}

// runAnalysis 构造任务并同步执行完整解析 + 规则管线。
func runAnalysis(t *testing.T, st *store.Store, mgr *Manager, id, filename string, data []byte) store.Task {
	t.Helper()
	ctx := context.Background()
	if err := os.WriteFile(mgr.TaskPath(id), data, 0o644); err != nil {
		t.Fatalf("write upload: %v", err)
	}
	if err := st.CreateTask(ctx, store.Task{
		ID: id, Filename: filename, SizeBytes: int64(len(data)), UploadTime: 1700000000,
	}); err != nil {
		t.Fatalf("create task: %v", err)
	}
	mgr.run(id)
	got, err := st.GetTask(ctx, id)
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	return got
}

func TestNineAttackRulesEndToEnd(t *testing.T) {
	st, mgr, _ := setupTest(t)
	mgr.SetEngine(rule.NewEngine())

	data := buildAttackPcap(buildAttackPcapFrames())
	got := runAnalysis(t, st, mgr, "attack-001", "attacks.pcap", data)
	if got.Status != store.StatusCompleted {
		t.Fatalf("status = %s (err=%s)", got.Status, got.ErrorMessage)
	}

	alerts, err := st.ListAlerts(context.Background(), "attack-001", "", "")
	if err != nil {
		t.Fatalf("list alerts: %v", err)
	}
	seen := make(map[string]store.AlertRow)
	for _, a := range alerts {
		seen[a.RuleName] = a
	}
	want := []string{
		"Port Scan", "Host Discovery", "SYN Flood", "SQL Injection", "XSS",
		"Brute Force", "DNS Tunneling / DGA", "ARP Spoofing", "Sensitive Data Leak",
	}
	for _, name := range want {
		a, ok := seen[name]
		if !ok {
			t.Errorf("missing alert for rule %q (got: %v)", name, ruleNames(alerts))
			continue
		}
		if a.Severity == "" || a.Category == "" {
			t.Errorf("alert %q missing severity/category", name)
		}
		var ev struct {
			PacketSeqs []int64 `json:"packet_seqs"`
		}
		if err := json.Unmarshal([]byte(a.Evidence), &ev); err != nil {
			t.Errorf("alert %q evidence unmarshal: %v", name, err)
			continue
		}
		if len(ev.PacketSeqs) == 0 {
			t.Errorf("alert %q has empty evidence packet_seqs", name)
		}
		// P3: 证据包可回放
		for _, seq := range ev.PacketSeqs {
			if _, err := st.GetPacket(context.Background(), "attack-001", seq); err != nil {
				t.Errorf("P3: alert %q evidence seq %d not in packet index: %v", name, seq, err)
				break
			}
		}
	}
	if t.Failed() {
		return
	}

	// AC3: 暴力破解 12 次失败聚合为单条告警
	if bf := seen["Brute Force"]; bf.EventCount < 12 {
		t.Errorf("brute force event_count = %d, want >= 12", bf.EventCount)
	}
	// SYN 泛洪 severity = high
	if sf := seen["SYN Flood"]; sf.Severity != "high" {
		t.Errorf("syn flood severity = %s, want high", sf.Severity)
	}
}

func ruleNames(alerts []store.AlertRow) []string {
	out := make([]string, 0, len(alerts))
	for _, a := range alerts {
		out = append(out, a.RuleName)
	}
	return out
}

// TestP5DeterministicRerun 验证同一文件重复分析产生一致的告警集合（P5）。
func TestP5DeterministicRerun(t *testing.T) {
	st, mgr, _ := setupTest(t)
	mgr.SetEngine(rule.NewEngine())

	data := buildAttackPcap(buildAttackPcapFrames())
	runAnalysis(t, st, mgr, "det-run-1", "same.pcap", data)
	runAnalysis(t, st, mgr, "det-run-2", "same.pcap", data)

	ctx := context.Background()
	a1, err := st.ListAlerts(ctx, "det-run-1", "", "")
	if err != nil {
		t.Fatal(err)
	}
	a2, err := st.ListAlerts(ctx, "det-run-2", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(a1) != len(a2) {
		t.Fatalf("alert count differs: %d vs %d", len(a1), len(a2))
	}
	for i := range a1 {
		x, y := a1[i], a2[i]
		if x.RuleName != y.RuleName || x.Category != y.Category || x.Severity != y.Severity ||
			x.FirstTsUs != y.FirstTsUs || x.LastTsUs != y.LastTsUs ||
			x.EventCount != y.EventCount || x.Evidence != y.Evidence || x.Entities != y.Entities {
			t.Errorf("P5: alert[%d] differs:\n  run1: %+v\n  run2: %+v", i, x, y)
		}
	}
}
