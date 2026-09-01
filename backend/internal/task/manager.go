package task

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"sync"

	"github.com/kongbowoo/pcap-analyzer/backend/internal/flow"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/pcap"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/proto"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/stats"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/store"
)

// ipBytes 把 net.IP 归一化为非 nil 的字节切片，避免 NULL 违反存储约束。
func ipBytes(ip net.IP) []byte {
	if ip == nil {
		return []byte{}
	}
	return []byte(ip)
}

const (
	packetFlushSize  = 50000
	progressInterval = 50000
)

type AlertEngine interface {
	Run(ctx context.Context, taskID string, st *store.Store) error
}

type Manager struct {
	st      *store.Store
	dataDir string
	maxRun  int64
	mu      sync.Mutex
	engine  AlertEngine
}

func NewManager(st *store.Store, dataDir string, maxRunning int64) *Manager {
	return &Manager{st: st, dataDir: dataDir, maxRun: maxRunning}
}

func (m *Manager) SetEngine(e AlertEngine) {
	m.engine = e
}

func (m *Manager) TaskPath(taskID string) string {
	return m.dataDir + "/uploads/" + taskID
}

func (m *Manager) Launch(taskID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	running, err := m.st.CountRunningTasks(context.Background())
	if err == nil && running > m.maxRun {
		go func() {
			log.Printf("task %s rejected: too many running tasks", taskID)
			m.st.FailTask(context.Background(), taskID, "too many concurrent tasks")
		}()
		return
	}
	go m.run(taskID)
}

// RunSync 同步执行解析与规则管线，供测试与内部调用使用。
func (m *Manager) RunSync(taskID string) {
	m.run(taskID)
}

func (m *Manager) run(taskID string) {
	ctx := context.Background()
	task, err := m.st.GetTask(ctx, taskID)
	if err != nil {
		return
	}

	f, err := os.Open(m.TaskPath(taskID))
	if err != nil {
		m.st.FailTask(ctx, taskID, fmt.Sprintf("open file: %v", err))
		return
	}
	defer f.Close()

	reader, err := pcap.NewReader(f)
	if err != nil {
		m.st.FailTask(ctx, taskID, fmt.Sprintf("read header: %v", err))
		return
	}

	fileSize := task.SizeBytes
	agg := flow.NewAggregator()
	collector := flow.NewEventCollector(agg)
	counter := stats.NewCounter()

	var batch []store.PacketRow

	m.st.UpdateTaskProgress(ctx, taskID, 0.05, "parsing")

	fail := func(err error) {
		log.Printf("task %s failed: %v", taskID, err)
		m.st.FailTask(ctx, taskID, err.Error())
	}

	for {
		pkt, err := reader.Next()
		if err != nil {
			counter.AddSkipped()
			if flushErr := m.flushPackets(ctx, taskID, batch); flushErr != nil {
				fail(flushErr)
				return
			}
			batch = nil
			break
		}
		if pkt == nil {
			break
		}

		seq := counter.NextSeq()
		parsed := proto.Parse(pkt.Data)
		flowID, _ := agg.Assign(parsed, int32(len(pkt.Data)), pkt.TsOffsetUs)
		counter.AddPacket(parsed.L4Proto, int32(len(pkt.Data)))

		batch = append(batch, store.PacketRow{
			Seq: seq, TsOffsetUs: pkt.TsOffsetUs,
			SrcIP: ipBytes(parsed.SrcIP), DstIP: ipBytes(parsed.DstIP),
			SrcPort: parsed.SrcPort(), DstPort: parsed.DstPort(),
			Proto: parsed.L4Proto, Length: int32(len(pkt.Data)),
			FlowID: flowID, FileOffset: pkt.FileOffset,
		})
		collector.Process(seq, pkt.TsOffsetUs, int32(len(pkt.Data)), parsed)

		if len(batch) >= packetFlushSize {
			if err := m.flushPackets(ctx, taskID, batch); err != nil {
				fail(err)
				return
			}
			batch = nil
		}
		if counter.Seq%progressInterval == 0 && fileSize > 0 {
			progress := 0.05 + 0.65*float64(reader.Pos())/float64(fileSize)
			m.st.UpdateTaskProgress(ctx, taskID, progress, "parsing")
		}
	}

	if err := m.flushPackets(ctx, taskID, batch); err != nil {
		fail(err)
		return
	}

	m.st.UpdateTaskProgress(ctx, taskID, 0.72, "aggregating")

	httpRows, dnsRows, arpRows := collector.Rows()
	if err := m.st.InsertHTTPEvents(ctx, taskID, httpRows); err != nil {
		fail(err)
		return
	}
	if err := m.st.InsertDNSEvents(ctx, taskID, dnsRows); err != nil {
		fail(err)
		return
	}
	if err := m.st.InsertARPEvents(ctx, taskID, arpRows); err != nil {
		fail(err)
		return
	}
	if err := m.st.InsertSYNEvents(ctx, taskID, collector.SYNRows()); err != nil {
		fail(err)
		return
	}
	if err := m.st.InsertFlowsBatch(ctx, taskID, collector.Snapshot()); err != nil {
		fail(err)
		return
	}

	m.st.UpdateTaskProgress(ctx, taskID, 0.78, "indexing")

	// 数据全部落库后批量构建二级索引并收敛 WAL，
	// 避免逐行插入期间数百倍于数据量的索引写放大
	if err := m.st.BuildIndexes(); err != nil {
		fail(fmt.Errorf("build indexes: %w", err))
		return
	}
	if err := m.st.Checkpoint(); err != nil {
		fail(fmt.Errorf("wal checkpoint: %w", err))
		return
	}

	m.st.UpdateTaskProgress(ctx, taskID, 0.85, "rules")

	if m.engine != nil {
		if err := m.engine.Run(ctx, taskID, m.st); err != nil {
			fail(fmt.Errorf("rule engine: %v", err))
			return
		}
	}

	m.st.FinishTask(ctx, taskID, counter.Seq, counter.Skipped, counter.ElapsedMs())
}

func (m *Manager) flushPackets(ctx context.Context, taskID string, batch []store.PacketRow) error {
	if len(batch) == 0 {
		return nil
	}
	return m.st.InsertPacketsBatch(ctx, taskID, batch)
}
