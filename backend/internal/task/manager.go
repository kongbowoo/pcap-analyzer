package task

import (
	"context"
	"errors"
	"sync"

	"github.com/kongbowoo/pcap-analyzer/backend/internal/pipeline"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/store"
)

// Manager owns task scheduling and lifecycle. Packet processing is delegated to pipeline.Runner.
type Manager struct {
	st     *store.Store
	maxRun int64
	runner *pipeline.Runner

	ctx    context.Context
	cancel context.CancelFunc
	mu      sync.Mutex
	closing bool
	active  int
	drained chan struct{}
}

func NewManager(st *store.Store, dataDir string, maxRunning int64) *Manager {
	ctx, cancel := context.WithCancel(context.Background())
	return &Manager{
		st: st, maxRun: maxRunning,
		runner: pipeline.NewRunner(st, dataDir, nil),
		ctx: ctx, cancel: cancel, drained: make(chan struct{}),
	}
}

// Configure the runner before accepting tasks.
func (m *Manager) SetEngine(engine pipeline.AlertEngine) { m.runner.SetEngine(engine) }
func (m *Manager) SetRunner(runner *pipeline.Runner) {
	if runner != nil {
		m.runner = runner
	}
}
func (m *Manager) TaskPath(taskID string) string { return m.runner.TaskPath(taskID) }

var (
	ErrTaskLimit = errors.New("too many concurrent tasks")
	ErrShuttingDown = errors.New("task manager is shutting down")
)

// Accepting is a fast admission hint; Submit performs the authoritative check.
func (m *Manager) Accepting() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return !m.closing
}

func (m *Manager) begin() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closing {
		return false
	}
	m.active++
	return true
}

func (m *Manager) done() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.active--
	if m.closing && m.active == 0 {
		close(m.drained)
	}
}

// Submit tracks the in-flight admission before reserving a database slot. This
// prevents shutdown from racing between a committed task record and its worker.
func (m *Manager) Submit(ctx context.Context, t store.Task) error {
	if !m.begin() {
		return ErrShuttingDown
	}
	accepted, err := m.st.CreateTaskWithinLimit(ctx, t, m.maxRun)
	if err != nil {
		m.done()
		return err
	}
	if !accepted {
		m.done()
		return ErrTaskLimit
	}
	go func() {
		defer m.done()
		m.run(t.ID)
	}()
	return nil
}

// RunSync executes a task synchronously for tests and internal callers.
func (m *Manager) RunSync(taskID string) {
	if !m.begin() {
		return
	}
	defer m.done()
	m.run(taskID)
}

func (m *Manager) run(taskID string) {
	m.runner.Run(m.ctx, taskID)
}

// StopAccepting prevents subsequent submissions without interrupting active workers.
func (m *Manager) StopAccepting() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closing {
		return
	}
	m.closing = true
	if m.active == 0 {
		close(m.drained)
	}
}

// Drain waits for accepted admissions and workers. At the deadline, cancel the
// analysis context. Unfinished records are reconciled on the next single-instance startup.
func (m *Manager) Drain(ctx context.Context) error {
	m.StopAccepting()
	select {
	case <-m.drained:
		m.cancel()
		return nil
	default:
	}
	select {
	case <-m.drained:
		m.cancel()
		return nil
	case <-ctx.Done():
		m.cancel()
		return ctx.Err()
	}
}
