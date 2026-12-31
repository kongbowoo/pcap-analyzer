package task

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/kongbowoo/pcap-analyzer/backend/internal/store"
)

type lifecycleEngine struct {
	entered chan struct{}
	release chan struct{}
}

func (e *lifecycleEngine) Run(ctx context.Context, _ string, _ *store.Store) error {
	close(e.entered)
	select {
	case <-e.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func startBlockingTask(t *testing.T) (*store.Store, *Manager, *lifecycleEngine, []byte) {
	t.Helper()
	st, mgr, _ := setupTest(t)
	engine := &lifecycleEngine{entered: make(chan struct{}), release: make(chan struct{})}
	mgr.SetEngine(engine)
	t.Cleanup(func() {
		mgr.cancel()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := mgr.Drain(ctx); err != nil {
			t.Errorf("cleanup drain: %v", err)
		}
	})
	data := buildPcapLE(testFrames())
	writeUpload(t, mgr, "active", data)
	if err := mgr.Submit(context.Background(), store.Task{
		ID: "active", Filename: "capture.pcap", SizeBytes: int64(len(data)),
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-engine.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("analysis did not reach rule stage")
	}
	return st, mgr, engine, data
}

func TestDrainCompletesAcceptedTask(t *testing.T) {
	st, mgr, engine, _ := startBlockingTask(t)
	mgr.StopAccepting()
	if mgr.Accepting() {
		t.Fatal("manager still accepting")
	}
	if err := mgr.Submit(context.Background(), store.Task{ID: "rejected"}); !errors.Is(err, ErrShuttingDown) {
		t.Fatalf("new task accepted after shutdown: %v", err)
	}
	close(engine.release)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := mgr.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetTask(ctx, "active")
	if err != nil || got.Status != store.StatusCompleted {
		t.Fatalf("accepted task not completed: %+v, %v", got, err)
	}
	if _, err := st.GetTask(ctx, "rejected"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("rejected task persisted: %v", err)
	}
}

func TestDrainDeadlineCancelsAndReconciles(t *testing.T) {
	st, mgr, _, data := startBlockingTask(t)
	deadline, cancelDeadline := context.WithCancel(context.Background())
	cancelDeadline()
	if err := mgr.Drain(deadline); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := mgr.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if count, err := st.RecoverInterruptedTasks(ctx); err != nil || count != 1 {
		t.Fatalf("reconciled %d: %v", count, err)
	}
	got, err := st.GetTask(ctx, "active")
	if err != nil || got.Status != store.StatusFailed || got.Stage != "interrupted" {
		t.Fatalf("interrupted task: %+v, %v", got, err)
	}
	if count, err := st.CountRunningTasks(ctx); err != nil || count != 0 {
		t.Fatalf("active slots %d: %v", count, err)
	}
	file, err := os.ReadFile(mgr.TaskPath("active"))
	if err != nil || !bytes.Equal(file, data) {
		t.Fatalf("capture changed: %v", err)
	}
}
