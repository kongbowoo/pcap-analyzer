package app

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/kongbowoo/pcap-analyzer/backend/internal/config"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/store"
)

func TestStartupReconcilesOnlyInterruptedTasks(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "uploads"), 0700); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "analyzer.db"))
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("original capture bytes")
	for _, id := range []string{"queued", "running", "completed", "failed"} {
		if err := st.CreateTask(ctx, store.Task{ID: id, OwnerID: "owner", Filename: id+".pcap", SizeBytes: int64(len(raw))}); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "uploads", id), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.UpdateTaskProgress(ctx, "running", .85, "rules"); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishTask(ctx, "completed", 7, 1, 123); err != nil {
		t.Fatal(err)
	}
	if err := st.FailTask(ctx, "failed", "original failure"); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	a, err := New(config.Config{DataDir: dir, MaxRunningTasks: 1, ServerAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := a.Close(); err != nil {
			t.Error(err)
		}
	}()
	for _, id := range []string{"queued", "running", "completed", "failed"} {
		got, err := a.store.GetTask(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		switch id {
		case "queued", "running":
			if got.Status != store.StatusFailed || got.Stage != "interrupted" || got.ErrorMessage == "" {
				t.Fatalf("not reconciled: %+v", got)
			}
		case "completed":
			if got.Status != store.StatusCompleted || got.PacketTotal != 7 || got.PacketSkipped != 1 || got.ParseDurationMs != 123 {
				t.Fatalf("completed result changed: %+v", got)
			}
		case "failed":
			if got.Status != store.StatusFailed || got.ErrorMessage != "original failure" {
				t.Fatalf("existing failure changed: %+v", got)
			}
		}
		if owned, err := a.store.OwnsTask(ctx, id, "owner"); err != nil || !owned {
			t.Fatalf("task ownership changed for %s: %v", id, err)
		}
		file, err := os.ReadFile(filepath.Join(dir, "uploads", id))
		if err != nil || !bytes.Equal(file, raw) {
			t.Fatalf("capture changed for %s: %v", id, err)
		}
	}
	if count, err := a.store.CountRunningTasks(ctx); err != nil || count != 0 {
		t.Fatalf("stale slots: %d, %v", count, err)
	}
	if count, err := a.store.RecoverInterruptedTasks(ctx); err != nil || count != 0 {
		t.Fatalf("not idempotent: %d, %v", count, err)
	}
}
