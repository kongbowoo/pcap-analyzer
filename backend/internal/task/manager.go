package task

import (
	"context"
	"errors"

	"github.com/kongbowoo/pcap-analyzer/backend/internal/pipeline"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/store"
)

// Manager owns task scheduling and lifecycle. Packet processing is delegated to pipeline.Runner.
type Manager struct {
	st     *store.Store
	maxRun int64
	runner *pipeline.Runner
}

func NewManager(st *store.Store, dataDir string, maxRunning int64) *Manager {
	return &Manager{
		st: st, maxRun: maxRunning,
		runner: pipeline.NewRunner(st, dataDir, nil),
	}
}

func (m *Manager) SetEngine(engine pipeline.AlertEngine) {
	m.runner.SetEngine(engine)
}

func (m *Manager) SetRunner(runner *pipeline.Runner) {
	if runner != nil {
		m.runner = runner
	}
}

func (m *Manager) TaskPath(taskID string) string {
	return m.runner.TaskPath(taskID)
}

var ErrTaskLimit = errors.New("too many concurrent tasks")

// Submit reserves a slot by recording the task before starting background analysis.
func (m *Manager) Submit(ctx context.Context, t store.Task) error {
	accepted, err := m.st.CreateTaskWithinLimit(ctx, t, m.maxRun)
	if err != nil {
		return err
	}
	if !accepted {
		return ErrTaskLimit
	}
	go m.run(t.ID)
	return nil
}

// RunSync executes a task synchronously for tests and internal callers.
func (m *Manager) RunSync(taskID string) {
	m.run(taskID)
}

func (m *Manager) run(taskID string) {
	m.runner.Run(context.Background(), taskID)
}
