package store

import (
	"context"
	"errors"
	"testing"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestTaskLifecycle(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	if err := s.CreateTask(ctx, Task{ID: "t1", Filename: "a.pcap", SizeBytes: 100, UploadTime: 1000}); err != nil {
		t.Fatalf("create task: %v", err)
	}
	got, err := s.GetTask(ctx, "t1")
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if got.Status != StatusQueued || got.Filename != "a.pcap" {
		t.Fatalf("unexpected task: %+v", got)
	}

	if err := s.UpdateTaskProgress(ctx, "t1", 0.5, "parsing"); err != nil {
		t.Fatalf("update progress: %v", err)
	}
	got, _ = s.GetTask(ctx, "t1")
	if got.Status != StatusRunning || got.Stage != "parsing" {
		t.Fatalf("unexpected running task: %+v", got)
	}

	if err := s.FinishTask(ctx, "t1", 42, 3, 500); err != nil {
		t.Fatalf("finish task: %v", err)
	}
	got, _ = s.GetTask(ctx, "t1")
	if got.Status != StatusCompleted || got.PacketTotal != 42 || got.PacketSkipped != 3 {
		t.Fatalf("unexpected completed task: %+v", got)
	}

	if err := s.CreateTask(ctx, Task{ID: "t2", Filename: "b.pcap", UploadTime: 2}); err != nil {
		t.Fatal(err)
	}
	if err := s.FailTask(ctx, "t2", "boom"); err != nil {
		t.Fatalf("fail task: %v", err)
	}
	got, _ = s.GetTask(ctx, "t2")
	if got.Status != StatusFailed || got.ErrorMessage != "boom" {
		t.Fatalf("unexpected failed task: %+v", got)
	}

	if err := s.FailTask(ctx, "missing-task", "boom"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound failing missing task, got %v", err)
	}

	if _, err := s.GetTask(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestDeleteTaskRemovesAllRows(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	if err := s.CreateTask(ctx, Task{ID: "t1", Filename: "a.pcap", UploadTime: 1}); err != nil {
		t.Fatal(err)
	}
	pkts := []PacketRow{{Seq: 1, TsOffsetUs: 10, SrcIP: []byte{192, 168, 0, 1}, DstIP: []byte{192, 168, 0, 2}, SrcPort: 1234, DstPort: 80, Proto: 6, Length: 100, FlowID: 1, FileOffset: 16}}
	if err := s.InsertPacketsBatch(ctx, "t1", pkts); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertFlowsBatch(ctx, "t1", []FlowRow{{FlowID: 1, SrcIP: "192.168.0.1", DstIP: "192.168.0.2", SrcPort: 1234, DstPort: 80, Proto: 6, PktCount: 1, ByteCount: 100, FirstTsUs: 10, LastTsUs: 10}}); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertAlerts(ctx, "t1", []AlertRow{{AlertID: 1, RuleName: "port_scan", Category: "recon", Severity: "high", Entities: `["1.2.3.4"]`, EventCount: 1, Evidence: `[{"seq":1}]`}}, map[int64][]AlertEventRow{1: {{AlertID: 1, Seq: 1, TsOffsetUs: 10, Detail: "x"}}}); err != nil {
		t.Fatal(err)
	}

	if err := s.InsertSYNEvents(ctx, "t1", []SYNEventRow{{Seq: 1, SrcIP: []byte{10, 0, 0, 1}, DstIP: []byte{10, 0, 0, 2}, Kind: "syn"}}); err != nil {
		t.Fatal(err)
	}

	if _, err := s.db.ExecContext(ctx, `CREATE TRIGGER block_task_delete BEFORE DELETE ON tasks
		BEGIN SELECT RAISE(ABORT, 'blocked for test'); END`); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteTask(ctx, "t1"); err == nil {
		t.Fatal("delete unexpectedly succeeded")
	}
	if n, err := s.CountPackets(ctx, "t1", PacketFilter{}); err != nil || n != 1 {
		t.Fatalf("packets after rollback = %d, err = %v", n, err)
	}
	if _, err := s.db.ExecContext(ctx, `DROP TRIGGER block_task_delete`); err != nil {
		t.Fatal(err)
	}

	if err := s.DeleteTask(ctx, "t1"); err != nil {
		t.Fatalf("delete task: %v", err)
	}
	if rows, err := s.ListSYNEvents(ctx, "t1", "syn"); err != nil || len(rows) != 0 {
		t.Fatalf("SYN events after deletion = %v, err = %v", rows, err)
	}

	if n, _ := s.CountPackets(ctx, "t1", PacketFilter{}); n != 0 {
		t.Fatalf("packets left: %d", n)
	}
	if _, err := s.GetFlow(ctx, "t1", 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for flow, got %v", err)
	}
	if _, err := s.GetAlert(ctx, "t1", 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for alert, got %v", err)
	}
}

func TestPacketBatchInsertAndQuery(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	if err := s.CreateTask(ctx, Task{ID: "t1", Filename: "a.pcap", UploadTime: 1}); err != nil {
		t.Fatal(err)
	}

	var rows []PacketRow
	for i := int64(0); i < 25000; i++ {
		rows = append(rows, PacketRow{
			Seq: i, TsOffsetUs: i * 100,
			SrcIP: []byte{10, 0, 0, byte(i % 256)}, DstIP: []byte{10, 0, 0, 2},
			SrcPort: 1000, DstPort: 80, Proto: 6, Length: 500, FlowID: i % 100, FileOffset: i * 54,
		})
	}
	if err := s.InsertPacketsBatch(ctx, "t1", rows); err != nil {
		t.Fatalf("insert 25k packets: %v", err)
	}

	n, err := s.CountPackets(ctx, "t1", PacketFilter{})
	if err != nil || n != 25000 {
		t.Fatalf("count = %d, err = %v", n, err)
	}

	got, err := s.ListPackets(ctx, "t1", PacketFilter{Limit: 10, Offset: 24990})
	if err != nil || len(got) != 10 || got[0].Seq != 24990 {
		t.Fatalf("pagination failed: n=%d err=%v first=%+v", len(got), err, firstOf(got))
	}

	protoRows, err := s.ListPackets(ctx, "t1", PacketFilter{Proto: 6, Limit: 5})
	if err != nil || len(protoRows) != 5 {
		t.Fatalf("proto filter failed: %v", err)
	}

	byIP, err := s.ListPackets(ctx, "t1", PacketFilter{IP: "10.0.0.2", Limit: 5})
	if err != nil || len(byIP) != 5 {
		t.Fatalf("ip filter failed: %v", err)
	}

	p, err := s.GetPacket(ctx, "t1", 12345)
	if err != nil || p.FileOffset != 12345*54 {
		t.Fatalf("get packet failed: %+v err=%v", p, err)
	}

	seqs, err := s.GetPacketsBySeqs(ctx, "t1", []int64{1, 5, 9})
	if err != nil || len(seqs) != 3 || seqs[0].Seq != 1 {
		t.Fatalf("get by seqs failed: %v", err)
	}
}

func firstOf(rows []PacketRow) PacketRow {
	if len(rows) == 0 {
		return PacketRow{}
	}
	return rows[0]
}

func TestOverviewAggregation(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	if err := s.CreateTask(ctx, Task{ID: "t1", Filename: "a.pcap", UploadTime: 1}); err != nil {
		t.Fatal(err)
	}

	pkts := []PacketRow{
		{Seq: 0, TsOffsetUs: 1000, SrcIP: []byte{10, 0, 0, 1}, DstIP: []byte{10, 0, 0, 2}, SrcPort: 1234, DstPort: 80, Proto: 6, Length: 100, FlowID: 0, FileOffset: 0},
		{Seq: 1, TsOffsetUs: 2000, SrcIP: []byte{10, 0, 0, 2}, DstIP: []byte{10, 0, 0, 1}, SrcPort: 80, DstPort: 1234, Proto: 6, Length: 300, FlowID: 0, FileOffset: 100},
		{Seq: 2, TsOffsetUs: 3000, SrcIP: []byte{10, 0, 0, 1}, DstIP: []byte{8, 8, 8, 8}, SrcPort: 5555, DstPort: 53, Proto: 17, Length: 60, FlowID: 1, FileOffset: 200},
	}
	if err := s.InsertPacketsBatch(ctx, "t1", pkts); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertFlowsBatch(ctx, "t1", []FlowRow{
		{FlowID: 0, SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 1234, DstPort: 80, Proto: 6, PktCount: 2, ByteCount: 400, FirstTsUs: 1000, LastTsUs: 2000},
		{FlowID: 1, SrcIP: "10.0.0.1", DstIP: "8.8.8.8", SrcPort: 5555, DstPort: 53, Proto: 17, PktCount: 1, ByteCount: 60, FirstTsUs: 3000, LastTsUs: 3000},
	}); err != nil {
		t.Fatal(err)
	}

	ov, err := s.GetOverview(ctx, "t1")
	if err != nil {
		t.Fatalf("overview: %v", err)
	}
	if ov.PacketTotal != 3 || ov.ByteTotal != 460 {
		t.Fatalf("totals wrong: %+v", ov)
	}
	if ov.FirstTsUs != 1000 || ov.LastTsUs != 3000 || ov.FlowCount != 2 {
		t.Fatalf("meta wrong: %+v", ov)
	}
	if len(ov.ProtoDist) != 2 || ov.ProtoDist[0].Name != "TCP" {
		t.Fatalf("proto dist wrong: %+v", ov.ProtoDist)
	}
	if len(ov.TimeBuckets) == 0 {
		t.Fatal("expected time buckets")
	}
	if len(ov.TopSrcs) != 2 || ov.TopSrcs[0].Endpoint != "10.0.0.1" || ov.TopSrcs[0].Count != 2 {
		t.Fatalf("top srcs wrong: %+v", ov.TopSrcs)
	}
	if len(ov.TopDsts) != 3 || ov.TopDsts[0].Count != 1 {
		t.Fatalf("top dsts wrong: %+v", ov.TopDsts)
	}
	dstSet := map[string]bool{}
	for _, d := range ov.TopDsts {
		dstSet[d.Endpoint] = true
	}
	for _, want := range []string{"10.0.0.2", "10.0.0.1", "8.8.8.8"} {
		if !dstSet[want] {
			t.Fatalf("missing dst %s in %+v", want, ov.TopDsts)
		}
	}
	if len(ov.TopFlows) != 2 || ov.TopFlows[0].ByteCount != 400 {
		t.Fatalf("top flows wrong: %+v", ov.TopFlows)
	}
}

func TestAlertsAndEvents(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	if err := s.CreateTask(ctx, Task{ID: "t1", Filename: "a.pcap", UploadTime: 1}); err != nil {
		t.Fatal(err)
	}
	alerts := []AlertRow{
		{AlertID: 0, RuleName: "port_scan", Category: "recon", Severity: "high", FirstTsUs: 100, LastTsUs: 200, Entities: `["1.1.1.1"]`, EventCount: 3, Evidence: `[{"seq":1},{"seq":2},{"seq":3}]`},
		{AlertID: 1, RuleName: "sqli", Category: "web", Severity: "high", FirstTsUs: 300, LastTsUs: 300, Entities: `["2.2.2.2"]`, EventCount: 1, Evidence: `[{"seq":9}]`},
	}
	events := map[int64][]AlertEventRow{
		0: {{AlertID: 0, Seq: 1, TsOffsetUs: 100, Detail: "p1"}, {AlertID: 0, Seq: 2, TsOffsetUs: 150, Detail: "p2"}, {AlertID: 0, Seq: 3, TsOffsetUs: 200, Detail: "p3"}},
		1: {{AlertID: 1, Seq: 9, TsOffsetUs: 300, Detail: "payload"}},
	}
	if err := s.InsertAlerts(ctx, "t1", alerts, events); err != nil {
		t.Fatalf("insert alerts: %v", err)
	}

	got, err := s.ListAlerts(ctx, "t1", "recon", "")
	if err != nil || len(got) != 1 || got[0].RuleName != "port_scan" {
		t.Fatalf("category filter failed: %v", err)
	}
	high, _ := s.ListAlerts(ctx, "t1", "", "high")
	if len(high) != 2 {
		t.Fatalf("severity filter failed: %d", len(high))
	}

	evs, err := s.ListAlertEvents(ctx, "t1", 0)
	if err != nil || len(evs) != 3 || evs[0].Seq != 1 {
		t.Fatalf("alert events failed: %v", err)
	}

	counts, err := s.CountAlertsByCategory(ctx, "t1")
	if err != nil || len(counts) != 2 {
		t.Fatalf("category counts failed: %v", err)
	}
}

func TestTaskExistsAndRunningCount(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	exists, _ := s.TaskExists(ctx, "none")
	if exists {
		t.Fatal("expected non-existent task")
	}
	if err := s.CreateTask(ctx, Task{ID: "t1", Filename: "a.pcap", UploadTime: 1}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateTask(ctx, Task{ID: "t2", Filename: "b.pcap", UploadTime: 2}); err != nil {
		t.Fatal(err)
	}
	exists, _ = s.TaskExists(ctx, "t1")
	if !exists {
		t.Fatal("expected existing task")
	}
	n, err := s.CountRunningTasks(ctx)
	if err != nil || n != 2 {
		t.Fatalf("running count = %d err = %v", n, err)
	}
	s.FinishTask(ctx, "t1", 1, 0, 10)
	n, _ = s.CountRunningTasks(ctx)
	if n != 1 {
		t.Fatalf("running count after finish = %d", n)
	}
}
