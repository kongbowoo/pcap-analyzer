package task

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/kongbowoo/pcap-analyzer/backend/internal/store"
)

func buildEth(ethertype uint16, payload []byte) []byte {
	fr := make([]byte, 14+len(payload))
	copy(fr[0:6], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	copy(fr[6:12], []byte{0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb})
	binary.BigEndian.PutUint16(fr[12:14], ethertype)
	copy(fr[14:], payload)
	return fr
}

func buildIPv4(proto byte, src, dst [4]byte, l4 []byte) []byte {
	b := make([]byte, 20+len(l4))
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	b[8] = 64
	b[9] = proto
	copy(b[12:16], src[:])
	copy(b[16:20], dst[:])
	copy(b[20:], l4)
	return b
}

func buildTCP(srcPort, dstPort uint16, flags byte) []byte {
	b := make([]byte, 20)
	binary.BigEndian.PutUint16(b[0:2], srcPort)
	binary.BigEndian.PutUint16(b[2:4], dstPort)
	binary.BigEndian.PutUint32(b[4:8], 1000)
	binary.BigEndian.PutUint32(b[8:12], 2000)
	b[12] = 5 << 4
	b[13] = flags
	return b
}

func buildUDP(srcPort, dstPort uint16, payload []byte) []byte {
	b := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(b[0:2], srcPort)
	binary.BigEndian.PutUint16(b[2:4], dstPort)
	binary.BigEndian.PutUint16(b[4:6], uint16(len(b)))
	copy(b[8:], payload)
	return b
}

func buildDNSQuery(name string, qtype uint16) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	for _, label := range bytes.Split([]byte(name), []byte(".")) {
		buf.WriteByte(byte(len(label)))
		buf.Write(label)
	}
	buf.WriteByte(0)
	qt := make([]byte, 2)
	binary.BigEndian.PutUint16(qt, qtype)
	buf.Write(qt)
	buf.Write([]byte{0x00, 0x01})
	return buf.Bytes()
}

func buildARPRequest() []byte {
	b := make([]byte, 28)
	binary.BigEndian.PutUint16(b[0:2], 1)
	binary.BigEndian.PutUint16(b[2:4], 0x0800)
	b[4] = 6
	b[5] = 4
	binary.BigEndian.PutUint16(b[6:8], 1)
	copy(b[8:14], []byte{0xaa, 0xbb, 0xcc, 0x00, 0x11, 0x22})
	copy(b[14:18], []byte{10, 0, 0, 9})
	copy(b[28-10:28-4], []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	copy(b[24:28], []byte{10, 0, 0, 1})
	return b
}

func buildPcapLE(frames [][]byte) []byte {
	var buf bytes.Buffer
	h := make([]byte, 24)
	// 磁盘字节 d4 c3 b2 a1 标识标准小端文件
	binary.LittleEndian.PutUint32(h[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(h[4:6], 2)
	binary.LittleEndian.PutUint16(h[6:8], 4)
	binary.LittleEndian.PutUint32(h[16:20], 65535)
	binary.LittleEndian.PutUint32(h[20:24], 1)
	buf.Write(h)
	for i, fr := range frames {
		rh := make([]byte, 16)
		binary.LittleEndian.PutUint32(rh[0:4], uint32(1700000000+i))
		binary.LittleEndian.PutUint32(rh[4:8], 1000)
		binary.LittleEndian.PutUint32(rh[8:12], uint32(len(fr)))
		binary.LittleEndian.PutUint32(rh[12:16], uint32(len(fr)))
		buf.Write(rh)
		buf.Write(fr)
	}
	return buf.Bytes()
}

func testFrames() [][]byte {
	var src, dst [4]byte
	copy(src[:], []byte{10, 0, 0, 1})
	copy(dst[:], []byte{10, 0, 0, 2})
	return [][]byte{
		buildEth(0x0800, buildIPv4(6, src, dst, buildTCP(12345, 80, 0x02))),
		buildEth(0x0800, buildIPv4(6, dst, src, buildTCP(80, 12345, 0x12))),
		buildEth(0x0800, buildIPv4(6, src, dst, buildTCP(12345, 80, 0x10))),
		buildEth(0x0800, buildIPv4(17, src, dst, buildUDP(40000, 53, buildDNSQuery("www.example.com", 1)))),
		buildEth(0x0806, buildARPRequest()),
	}
}

func setupTest(t *testing.T) (*store.Store, *Manager, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "uploads"), 0o755); err != nil {
		t.Fatalf("mkdir uploads: %v", err)
	}
	st, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	mgr := NewManager(st, dir, 3)
	return st, mgr, dir
}

func writeUpload(t *testing.T, mgr *Manager, id string, data []byte) {
	t.Helper()
	if err := os.WriteFile(mgr.TaskPath(id), data, 0o644); err != nil {
		t.Fatalf("write upload: %v", err)
	}
}

func TestRunPipelineEndToEnd(t *testing.T) {
	st, mgr, _ := setupTest(t)
	ctx := context.Background()

	frames := testFrames()
	pcapData := buildPcapLE(frames)
	id := "test-pipeline-001"
	writeUpload(t, mgr, id, pcapData)

	size, _ := os.Stat(mgr.TaskPath(id))
	if err := st.CreateTask(ctx, store.Task{
		ID: id, Filename: "sample.pcap", SizeBytes: size.Size(), UploadTime: 1700000000,
	}); err != nil {
		t.Fatalf("create task: %v", err)
	}

	mgr.run(id)

	got, err := st.GetTask(ctx, id)
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if got.Status != store.StatusCompleted {
		t.Fatalf("status = %s, want completed (err=%s)", got.Status, got.ErrorMessage)
	}

	// P1: parsed + skipped = 实际尝试总数
	if got.PacketTotal != int64(len(frames)) || got.PacketSkipped != 0 {
		t.Fatalf("P1: total=%d skipped=%d, want %d/0", got.PacketTotal, got.PacketSkipped, len(frames))
	}

	pkts, err := st.ListPackets(ctx, id, store.PacketFilter{Limit: 100})
	if err != nil {
		t.Fatalf("list packets: %v", err)
	}
	if len(pkts) != len(frames) {
		t.Fatalf("packets in db = %d, want %d", len(pkts), len(frames))
	}
	for i, p := range pkts {
		if p.Seq != int64(i) {
			t.Fatalf("packet[%d].seq = %d, want %d", i, p.Seq, i)
		}
		if p.FileOffset <= 0 {
			t.Fatalf("packet[%d].file_offset = %d, must be positive", i, p.FileOffset)
		}
	}

	// TCP 流 1 条 + UDP DNS 流 1 条；ARP 无端口会话
	flows, err := st.ListFlows(ctx, id, 100, 0)
	if err != nil {
		t.Fatalf("list flows: %v", err)
	}
	if len(flows) != 2 {
		t.Fatalf("flows = %d, want 2", len(flows))
	}
	for _, f := range flows {
		if f.PktCount == 0 || f.ByteCount == 0 {
			t.Fatalf("flow %d has zero counters: %+v", f.FlowID, f)
		}
	}

	// P2: 每个包的 flow 唯一归属，且指向存在的 flow
	flowIDs := make(map[int64]bool)
	for _, f := range flows {
		flowIDs[f.FlowID] = true
	}
	nonARP := 0
	wantPackets := make(map[int64]int64)
	wantBytes := make(map[int64]int64)
	for _, p := range pkts {
		if p.Proto == 255 {
			if p.FlowID != 0 {
				t.Fatalf("ARP packet seq %d should have flow_id 0, got %d", p.Seq, p.FlowID)
			}
			continue
		}
		nonARP++
		wantPackets[p.FlowID]++
		wantBytes[p.FlowID] += int64(p.Length)
		if !flowIDs[p.FlowID] {
			t.Fatalf("P2: packet seq %d references missing flow %d", p.Seq, p.FlowID)
		}
	}
	if nonARP != 4 {
		t.Fatalf("non-ARP packets = %d, want 4", nonARP)
	}

	for _, f := range flows {
		if f.PktCount != wantPackets[f.FlowID] || f.ByteCount != wantBytes[f.FlowID] {
			t.Fatalf("flow %d: packets/bytes=%d/%d, want %d/%d", f.FlowID, f.PktCount, f.ByteCount, wantPackets[f.FlowID], wantBytes[f.FlowID])
		}
	}

	// DNS 事件入库
	dnsRows, err := st.ListDNSEvents(ctx, id)
	if err != nil {
		t.Fatalf("list dns events: %v", err)
	}
	if len(dnsRows) != 1 {
		t.Fatalf("dns events = %d, want 1", len(dnsRows))
	}
	if dnsRows[0].QueryName != "www.example.com" {
		t.Fatalf("dns query = %q, want www.example.com", dnsRows[0].QueryName)
	}

	// P4: overview 与明细一致
	ov, err := st.GetOverview(ctx, id)
	if err != nil {
		t.Fatalf("get overview: %v", err)
	}
	if ov.PacketTotal != got.PacketTotal {
		t.Fatalf("P4: overview total %d != task total %d", ov.PacketTotal, got.PacketTotal)
	}
	if ov.FlowCount != int64(len(flows)) {
		t.Fatalf("P4: overview flow count %d != %d", ov.FlowCount, len(flows))
	}
	var protoBytes int64
	for _, pc := range ov.ProtoDist {
		protoBytes += pc.Bytes
	}
	if protoBytes != ov.ByteTotal {
		t.Fatalf("P4: proto bytes %d != byte total %d", protoBytes, ov.ByteTotal)
	}
}

func TestRunCorruptTailCountsSkipped(t *testing.T) {
	st, mgr, _ := setupTest(t)
	ctx := context.Background()

	frames := testFrames()[:2]
	pcapData := buildPcapLE(frames)
	// 追加一个截断的记录头（声明巨大 caplen 后直接结束）
	pcapData = append(pcapData, make([]byte, 16)...)

	id := "test-corrupt-001"
	writeUpload(t, mgr, id, pcapData)
	if err := st.CreateTask(ctx, store.Task{
		ID: id, Filename: "corrupt.pcap", SizeBytes: int64(len(pcapData)), UploadTime: 1700000000,
	}); err != nil {
		t.Fatalf("create task: %v", err)
	}

	mgr.run(id)

	got, err := st.GetTask(ctx, id)
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if got.Status != store.StatusCompleted {
		t.Fatalf("status = %s (err=%s), want completed", got.Status, got.ErrorMessage)
	}
	// P1: 2 包解析成功，尾部 1 条损坏记录记为 skipped
	if got.PacketTotal != 2 || got.PacketSkipped != 1 {
		t.Fatalf("P1: total=%d skipped=%d, want 2/1", got.PacketTotal, got.PacketSkipped)
	}
}

func TestRunInvalidFileFailsTask(t *testing.T) {
	st, mgr, _ := setupTest(t)
	ctx := context.Background()

	id := "test-invalid-001"
	writeUpload(t, mgr, id, []byte("this is not a pcap file at all........"))
	if err := st.CreateTask(ctx, store.Task{
		ID: id, Filename: "bad.bin", SizeBytes: 38, UploadTime: 1700000000,
	}); err != nil {
		t.Fatalf("create task: %v", err)
	}

	mgr.run(id)

	got, err := st.GetTask(ctx, id)
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if got.Status != store.StatusFailed {
		t.Fatalf("status = %s, want failed", got.Status)
	}
	if got.ErrorMessage == "" {
		t.Fatal("error_message must be set for failed task")
	}
}

func TestRunMissingFileFailsTask(t *testing.T) {
	st, mgr, _ := setupTest(t)
	ctx := context.Background()

	id := "test-missing-001"
	if err := st.CreateTask(ctx, store.Task{
		ID: id, Filename: "ghost.pcap", SizeBytes: 100, UploadTime: 1700000000,
	}); err != nil {
		t.Fatalf("create task: %v", err)
	}

	mgr.run(id)

	got, err := st.GetTask(ctx, id)
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if got.Status != store.StatusFailed {
		t.Fatalf("status = %s, want failed", got.Status)
	}
}
