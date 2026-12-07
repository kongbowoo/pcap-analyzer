package task

import (
	"context"
	"log"
	"sync"

	"github.com/kongbowoo/pcap-analyzer/backend/internal/pipeline"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/store"
)

// Manager owns task scheduling and lifecycle. Packet processing is delegated to pipeline.Runner.
type Manager struct {
	st      *store.Store
	dataDir string
	maxRun  int64
	mu      sync.Mutex
	runner  *pipeline.Runner
}

func NewManager(st *store.Store, dataDir string, maxRunning int64) *Manager {
	return &Manager{
		st: st, dataDir: dataDir, maxRun: maxRunning,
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

func (m *Manager) Launch(taskID string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	running, err := m.st.CountRunningTasks(context.Background())
	if err != nil {
		log.Printf("count running tasks before launch %s: %v", taskID, err)
		go m.st.FailTask(context.Background(), taskID, "unable to check running task limit")
		return
	}
	if running >= m.maxRun {
		go m.st.FailTask(context.Background(), taskID, "too many concurrent tasks")
		return
	}
	go m.run(taskID)
}

// RunSync executes a task synchronously for tests and internal callers.
func (m *Manager) RunSync(taskID string) {
	m.run(taskID)
}

func (m *Manager) run(taskID string) {
	m.runner.Run(context.Background(), taskID)
}
