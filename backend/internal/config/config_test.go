package config

import "testing"

func TestLoadDefaults(t *testing.T) {
	t.Setenv("SERVER_ADDR", "")
	t.Setenv("DATA_DIR", "")
	t.Setenv("MAX_RUNNING_TASKS", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.ServerAddr != ":8080" || cfg.DataDir != "data" || cfg.MaxRunningTasks != 3 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
}

func TestLoadRejectsInvalidConcurrency(t *testing.T) {
	t.Setenv("MAX_RUNNING_TASKS", "0")
	if _, err := Load(); err == nil {
		t.Fatal("Load() expected an error for zero MAX_RUNNING_TASKS")
	}
}
