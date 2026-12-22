package main

// perfcheck 生成约 500MB 的合成 pcap 并走完整解析 + 规则管线，
// 验证性能目标：解析与检测 ≤ 15 分钟、峰值内存 ≤ 1GB。
// 输出文件与数据库写入 /tmp/opencode/perfcheck-data/，由使用者自行清理。

import (
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/kongbowoo/pcap-analyzer/backend/internal/rule"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/store"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/task"
)

const targetSize = 500 << 20

func main() {
	dataDir := "/tmp/opencode/perfcheck-data"
	if err := os.MkdirAll(filepath.Join(dataDir, "uploads"), 0o755); err != nil {
		log.Fatal(err)
	}
	pcapPath := filepath.Join(dataDir, "uploads", "perf-check")

	if st, err := os.Stat(pcapPath); err == nil && st.Size() >= targetSize-1<<20 {
		log.Printf("reusing existing pcap: %s (%d bytes)", pcapPath, st.Size())
	} else {
		log.Printf("generating %d MB pcap at %s ...", targetSize>>20, pcapPath)
		start := time.Now()
		if err := genPCAP(pcapPath, targetSize); err != nil {
			log.Fatalf("generate: %v", err)
		}
		log.Printf("generated in %s", time.Since(start).Round(time.Millisecond))
	}
	st, err := os.Stat(pcapPath)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("pcap size: %d bytes (%.1f MB)", st.Size(), float64(st.Size())/(1<<20))

	dbPath := filepath.Join(dataDir, "analyzer.db")
	// 复用会因旧任务残留而冲突，改为每次生成独立库名
	dbPath = filepath.Join(dataDir, "analyzer-"+strconv.FormatInt(time.Now().Unix(), 10)+".db")
	adb, err := store.Open(dbPath)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	defer adb.Close()

	var jm, ps string
	_ = adb.DB().QueryRow("PRAGMA journal_mode").Scan(&jm)
	_ = adb.DB().QueryRow("PRAGMA page_size").Scan(&ps)
	log.Printf("sqlite journal_mode=%s page_size=%s", jm, ps)

	taskID := "perf-check"
	if err := adb.CreateTask(context.Background(), store.Task{
		ID: taskID, Filename: "perf-500mb.pcap", SizeBytes: st.Size(), UploadTime: time.Now().Unix(),
	}); err != nil {
		log.Fatalf("create task: %v", err)
	}

	mgr := task.NewManager(adb, dataDir, 2)
	mgr.SetEngine(rule.NewEngine())

	log.Printf("starting analysis pipeline ...")
	start := time.Now()
	mgr.RunSync(taskID)
	elapsed := time.Since(start)
	targetElapsed := 15 * time.Minute

	t, err := adb.GetTask(context.Background(), taskID)
	if err != nil {
		log.Fatalf("get task: %v", err)
	}
	alerts, err := adb.ListAlerts(context.Background(), taskID, "", "")
	if err != nil {
		log.Fatalf("list alerts: %v", err)
	}
	peakRSS := readPeakRSS()

	log.Printf("===== RESULT =====")
	log.Printf("status: %s (error: %q)", t.Status, t.ErrorMessage)
	log.Printf("packets: parsed=%d skipped=%d", t.PacketTotal, t.PacketSkipped)
	log.Printf("flows: (see overview) alerts: %d", len(alerts))
	for _, a := range alerts {
		log.Printf("  alert: %s severity=%s events=%d", a.RuleName, a.Severity, a.EventCount)
	}
	log.Printf("elapsed: %s, target <= %s", elapsed.Round(time.Millisecond), targetElapsed)
	log.Printf("peak RSS: %d MB, target <= 1024 MB", peakRSS/(1<<20))

	failures := []string{}
	if t.Status != "completed" {
		failures = append(failures, "task status: "+string(t.Status))
	}
	if elapsed > targetElapsed {
		failures = append(failures, fmt.Sprintf("elapsed %s exceeds %s", elapsed, targetElapsed))
	}
	if peakRSS > 1<<30 {
		failures = append(failures, fmt.Sprintf("peak RSS %d MB exceeds 1024 MB", peakRSS/(1<<20)))
	}
	if len(failures) > 0 {
		log.Fatalf("PERFORMANCE CHECK FAILED: %s", strings.Join(failures, "; "))
	}
	log.Printf("PERFORMANCE CHECK PASSED")
}

// genPCAP 流式生成混合流量的 pcap：TCP 数据流、UDP DNS、HTTP 请求等。
func genPCAP(path string, size int64) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	// pcap 全局头（LE, us）
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(hdr[4:6], 2)
	binary.LittleEndian.PutUint16(hdr[6:8], 4)
	binary.LittleEndian.PutUint32(hdr[16:20], 65535)
	binary.LittleEndian.PutUint32(hdr[20:24], 1)
	if _, err := f.Write(hdr); err != nil {
		return err
	}

	rnd := rand.New(rand.NewSource(42))
	var written int64
	var ts int64
	var seq int64
	buf := make([]byte, 0, 1<<20)

	for written < size {
		seq++
		ts += 100 // 100us 间隔
		var frame []byte
		switch rnd.Intn(10) {
		case 0, 1, 2, 3, 4, 5, 6:
			frame = tcpFlowFrame(seq, ts)
		case 7, 8:
			frame = httpFrame(seq)
		default:
			frame = dnsFrame(seq)
		}
		// 记录头
		var rh [16]byte
		binary.LittleEndian.PutUint32(rh[0:4], uint32(1700000000+ts/1e6))
		binary.LittleEndian.PutUint32(rh[4:8], uint32(ts%1e6))
		binary.LittleEndian.PutUint32(rh[8:12], uint32(len(frame)))
		binary.LittleEndian.PutUint32(rh[12:16], uint32(len(frame)))
		buf = append(buf, rh[:]...)
		buf = append(buf, frame...)
		written += int64(16 + len(frame))

		if len(buf) >= 1<<20 {
			if _, err := f.Write(buf); err != nil {
				return err
			}
			buf = buf[:0]
		}
	}
	if len(buf) > 0 {
		if _, err := f.Write(buf); err != nil {
			return err
		}
	}
	return f.Sync()
}

var flowSrc = [4]byte{192, 168, 1, 100}
var flowDst = [4]byte{172, 16, 0, 50}

func eth(proto uint16, payload []byte) []byte {
	fr := make([]byte, 14+len(payload))
	copy(fr[0:6], []byte{0x02, 0, 0, 0, 0, 1})
	copy(fr[6:12], []byte{0x02, 0, 0, 0, 0, 2})
	binary.BigEndian.PutUint16(fr[12:14], proto)
	copy(fr[14:], payload)
	return fr
}

func ipv4(payloadProto byte, src, dst [4]byte, l4 []byte) []byte {
	b := make([]byte, 20+len(l4))
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	b[8] = 64
	b[9] = payloadProto
	copy(b[12:16], src[:])
	copy(b[16:20], dst[:])
	copy(b[20:], l4)
	return b
}

func tcpSeg(sport, dport uint16, flags byte, payload []byte) []byte {
	b := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(b[0:2], sport)
	binary.BigEndian.PutUint16(b[2:4], dport)
	binary.BigEndian.PutUint32(b[4:8], 1000)
	binary.BigEndian.PutUint32(b[8:12], 2000)
	b[12] = 5 << 4
	b[13] = flags
	copy(b[20:], payload)
	return b
}

func tcpFlowFrame(seq int64, ts int64) []byte {
	sport := uint16(40000 + seq%2000)
	flags := byte(0x18) // PSH+ACK（既有 SYN 前置流量也有数据流）
	if seq%5000 == 0 {
		flags = 0x02
	}
	return eth(0x0800, ipv4(6, flowSrc, flowDst, tcpSeg(sport, 80, flags, nil)))
}

func httpFrame(seq int64) []byte {
	req := fmt.Sprintf("GET /page?id=%d HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: perf\r\n\r\n", seq%1000)
	return eth(0x0800, ipv4(6, flowSrc, flowDst, tcpSeg(41000, 8080, 0x18, []byte(req))))
}

func dnsFrame(seq int64) []byte {
	name := fmt.Sprintf("host%d.example.com", seq%500)
	var dns []byte
	dns = append(dns, 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0)
	for _, label := range strings.Split(name, ".") {
		dns = append(dns, byte(len(label)))
		dns = append(dns, label...)
	}
	dns = append(dns, 0, 0x00, 0x01, 0x00, 0x01)
	return eth(0x0800, ipv4(17, flowSrc, flowDst, udpSeg(51000, 53, dns)))
}

func udpSeg(sport, dport uint16, payload []byte) []byte {
	b := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(b[0:2], sport)
	binary.BigEndian.PutUint16(b[2:4], dport)
	binary.BigEndian.PutUint16(b[4:6], uint16(len(b)))
	copy(b[8:], payload)
	return b
}

func readPeakRSS() int {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "VmHWM:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, _ := strconv.Atoi(fields[1])
				return kb * 1024
			}
		}
	}
	return 0
}
