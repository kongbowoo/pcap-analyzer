package pipeline

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"

	"github.com/kongbowoo/pcap-analyzer/backend/internal/flow"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/pcap"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/proto"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/stats"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/store"
)

const (
	packetFlushSize  = 50000
	progressInterval = 50000
)

// AlertEngine runs the configured detection rules after packet data is persisted.
type AlertEngine interface {
	Run(ctx context.Context, taskID string, st *store.Store) error
}

// Runner owns the analysis pipeline. Task lifecycle and scheduling remain in task.Manager.
type Runner struct {
	store   *store.Store
	dataDir string
	engine  AlertEngine
}

func NewRunner(st *store.Store, dataDir string, engine AlertEngine) *Runner {
	return &Runner{store: st, dataDir: dataDir, engine: engine}
}

func (r *Runner) SetEngine(engine AlertEngine) { r.engine = engine }

func (r *Runner) TaskPath(taskID string) string {
	return r.dataDir + "/uploads/" + taskID
}

func ipBytes(ip net.IP) []byte {
	if ip == nil {
		return []byte{}
	}
	return []byte(ip)
}

// Run executes frame decoding, aggregation, persistence, indexing and detection.
func (r *Runner) Run(ctx context.Context, taskID string) {
	task, err := r.store.GetTask(ctx, taskID)
	if err != nil {
		return
	}

	f, err := os.Open(r.TaskPath(taskID))
	if err != nil {
		r.fail(ctx, taskID, fmt.Errorf("open file: %w", err))
		return
	}
	defer f.Close()

	reader, err := pcap.NewReader(f)
	if err != nil {
		r.fail(ctx, taskID, fmt.Errorf("read header: %w", err))
		return
	}

	fileSize := task.SizeBytes
	agg := flow.NewAggregator()
	collector := flow.NewEventCollector(agg)
	counter := stats.NewCounter()
	var batch []store.PacketRow

	if err := r.store.UpdateTaskProgress(ctx, taskID, 0.05, "parsing"); err != nil {
		r.fail(ctx, taskID, err)
		return
	}

	for {
		if ctx.Err() != nil {
			return
		}
		pkt, err := reader.Next()
		if err != nil {
			counter.AddSkipped()
			if flushErr := r.flushPackets(ctx, taskID, batch); flushErr != nil {
				r.fail(ctx, taskID, flushErr)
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
		flowID := collector.Process(seq, pkt.TsOffsetUs, int32(len(pkt.Data)), parsed)
		counter.AddPacket(parsed.L4Proto, int32(len(pkt.Data)))
		batch = append(batch, store.PacketRow{
			Seq: seq, TsOffsetUs: pkt.TsOffsetUs,
			SrcIP: ipBytes(parsed.SrcIP), DstIP: ipBytes(parsed.DstIP),
			SrcPort: parsed.SrcPort(), DstPort: parsed.DstPort(),
			Proto: parsed.L4Proto, Length: int32(len(pkt.Data)),
			FlowID: flowID, FileOffset: pkt.FileOffset,
		})

		if len(batch) >= packetFlushSize {
			if err := r.flushPackets(ctx, taskID, batch); err != nil {
				r.fail(ctx, taskID, err)
				return
			}
			batch = nil
		}
		if counter.Seq%progressInterval == 0 && fileSize > 0 {
			progress := 0.05 + 0.65*float64(reader.Pos())/float64(fileSize)
			if err := r.store.UpdateTaskProgress(ctx, taskID, progress, "parsing"); err != nil {
				r.fail(ctx, taskID, err)
				return
			}
		}
	}

	if err := r.flushPackets(ctx, taskID, batch); err != nil {
		r.fail(ctx, taskID, err)
		return
	}

	if err := r.store.UpdateTaskProgress(ctx, taskID, 0.72, "aggregating"); err != nil {
		r.fail(ctx, taskID, err)
		return
	}
	httpRows, dnsRows, arpRows := collector.Rows()
	if err := r.store.InsertHTTPEvents(ctx, taskID, httpRows); err != nil {
		r.fail(ctx, taskID, err)
		return
	}
	if err := r.store.InsertDNSEvents(ctx, taskID, dnsRows); err != nil {
		r.fail(ctx, taskID, err)
		return
	}
	if err := r.store.InsertARPEvents(ctx, taskID, arpRows); err != nil {
		r.fail(ctx, taskID, err)
		return
	}
	if err := r.store.InsertSYNEvents(ctx, taskID, collector.SYNRows()); err != nil {
		r.fail(ctx, taskID, err)
		return
	}
	if err := r.store.InsertFlowsBatch(ctx, taskID, collector.Snapshot()); err != nil {
		r.fail(ctx, taskID, err)
		return
	}

	if err := r.store.UpdateTaskProgress(ctx, taskID, 0.78, "indexing"); err != nil {
		r.fail(ctx, taskID, err)
		return
	}
	if err := r.store.BuildIndexesContext(ctx); err != nil {
		r.fail(ctx, taskID, fmt.Errorf("build indexes: %w", err))
		return
	}
	if err := r.store.Checkpoint(); err != nil {
		r.fail(ctx, taskID, fmt.Errorf("wal checkpoint: %w", err))
		return
	}

	if err := r.store.UpdateTaskProgress(ctx, taskID, 0.85, "rules"); err != nil {
		r.fail(ctx, taskID, err)
		return
	}
	if r.engine != nil {
		if err := r.engine.Run(ctx, taskID, r.store); err != nil {
			r.fail(ctx, taskID, fmt.Errorf("rule engine: %w", err))
			return
		}
	}
	if err := r.store.FinishTask(ctx, taskID, counter.Seq, counter.Skipped, counter.ElapsedMs()); err != nil {
		r.fail(ctx, taskID, err)
	}
}

func (r *Runner) fail(ctx context.Context, taskID string, err error) {
	if ctx.Err() != nil {
		// Do not try to write through a canceled context. Startup reconciliation
		// makes the interrupted status explicit without discarding the capture.
		return
	}
	log.Printf("task %s failed: %v", taskID, err)
	if writeErr := r.store.FailTask(ctx, taskID, err.Error()); writeErr != nil {
		log.Printf("task %s failure status could not be saved: %v", taskID, writeErr)
	}
}

func (r *Runner) flushPackets(ctx context.Context, taskID string, batch []store.PacketRow) error {
	if len(batch) == 0 {
		return nil
	}
	return r.store.InsertPacketsBatch(ctx, taskID, batch)
}
