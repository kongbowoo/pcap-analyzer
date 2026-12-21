package store

import (
	"context"
	"testing"
)

func TestPacketFlowFilter(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	for _, task := range []string{"a", "b"} {
		if err := s.CreateTask(ctx, Task{ID: task, Filename: "test.pcap"}); err != nil { t.Fatal(err) }
		rows := []PacketRow{
			{Seq: 0, FlowID: 1, Proto: 6, SrcIP: []byte{10,0,0,1}, DstIP: []byte{10,0,0,2}},
			{Seq: 1, FlowID: 2, Proto: 17, SrcIP: []byte{10,0,0,2}, DstIP: []byte{10,0,0,3}},
			{Seq: 2, FlowID: 1, Proto: 6, SrcIP: []byte{10,0,0,2}, DstIP: []byte{10,0,0,1}},
		}
		if err := s.InsertPacketsBatch(ctx, task, rows); err != nil { t.Fatal(err) }
	}
	f := PacketFilter{FlowID: 1, Limit: 1, Offset: 1}
	n, err := s.CountPackets(ctx, "a", f)
	if err != nil || n != 2 { t.Fatalf("count = %d, err = %v", n, err) }
	rows, err := s.ListPackets(ctx, "a", f)
	if err != nil || len(rows) != 1 || rows[0].Seq != 2 { t.Fatalf("rows = %+v, err = %v", rows, err) }
	n, err = s.CountPackets(ctx, "a", PacketFilter{FlowID: 1, Proto: 17})
	if err != nil || n != 0 { t.Fatalf("combined filter: count = %d, err = %v", n, err) }
	n, err = s.CountPackets(ctx, "a", PacketFilter{IP: "invalid"})
	if err != nil || n != 0 { t.Fatalf("invalid IP: count = %d, err = %v", n, err) }
}
