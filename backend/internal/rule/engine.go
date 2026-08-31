package rule

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/kongbowoo/pcap-analyzer/backend/internal/store"
)

// Rule 是攻击特征规则的统一接口。Evaluate 基于已落库的任务数据执行，
// 产生的 AlertResult 由 Engine 统一聚合、编号与持久化。
type Rule interface {
	Name() string
	Category() string
	Evaluate(ctx context.Context, taskID string, st *store.Store, p Params) ([]AlertResult, error)
}

// Evidence 是告警的证据结构，packet_seqs 中的每个 seq 均可通过
// /api/tasks/:id/packets/:seq 回放原始帧（正确性属性 P3）。
type Evidence struct {
	Description string         `json:"description"`
	PacketSeqs  []int64        `json:"packet_seqs"`
	Stats       map[string]any `json:"stats,omitempty"`
}

// AlertResult 是单条告警的运行期形态，实体维度由各规则按
// "同源实体 + 同规则聚合为单告警"（Requirement 4 AC3）决定。
type AlertResult struct {
	Severity string
	Entities map[string]string
	Events   []store.AlertEventRow
	Evidence Evidence
}

// Engine 组装规则集并执行，实现 task.AlertEngine 接口。
type Engine struct {
	params Params
}

func NewEngine() *Engine {
	return &Engine{params: DefaultParams()}
}

// WithParams 允许调用方覆盖默认参数（如未来的配置文件加载）。
func (e *Engine) WithParams(fn func(*Params)) *Engine {
	fn(&e.params)
	return e
}

func allRules() []Rule {
	return []Rule{
		&portScanRule{},
		&hostDiscoRule{},
		&synFloodRule{},
		&sqliRule{},
		&xssRule{},
		&bruteForceRule{},
		&dnsTunnelRule{},
		&arpSpoofRule{},
		&sensLeakRule{},
	}
}

// Run 执行全部规则并把告警写入 alerts / alert_events。
func (e *Engine) Run(ctx context.Context, taskID string, st *store.Store) error {
	var alerts []store.AlertRow
	events := make(map[int64][]store.AlertEventRow)
	nextID := int64(0)

	for _, r := range allRules() {
		results, err := r.Evaluate(ctx, taskID, st, e.params)
		if err != nil {
			return fmt.Errorf("rule %s: %w", r.Name(), err)
		}
		for _, res := range results {
			if len(res.Events) == 0 {
				continue
			}
			nextID++
			first, last := int64(-1), int64(-1)
			for i := range res.Events {
				res.Events[i].AlertID = nextID
				if first < 0 || res.Events[i].TsOffsetUs < first {
					first = res.Events[i].TsOffsetUs
				}
				if res.Events[i].TsOffsetUs > last {
					last = res.Events[i].TsOffsetUs
				}
			}
			evJSON, err := json.Marshal(res.Evidence)
			if err != nil {
				return fmt.Errorf("rule %s: marshal evidence: %v", r.Name(), err)
			}
			entJSON, err := json.Marshal(res.Entities)
			if err != nil {
				return fmt.Errorf("rule %s: marshal entities: %v", r.Name(), err)
			}
			alerts = append(alerts, store.AlertRow{
				AlertID: nextID, RuleName: r.Name(), Category: r.Category(),
				Severity: res.Severity, FirstTsUs: first, LastTsUs: last,
				Entities: string(entJSON), EventCount: int64(len(res.Events)),
				Evidence: string(evJSON),
			})
			events[nextID] = res.Events
		}
	}
	return st.InsertAlerts(ctx, taskID, alerts, events)
}

// mustJSON 将 detail 序列化为字符串；失败时退化为原始文本。
func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("%v", v)
	}
	return string(b)
}
