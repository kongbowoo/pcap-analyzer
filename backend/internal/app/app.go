package app

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/kongbowoo/pcap-analyzer/backend/internal/api"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/auth"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/config"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/pipeline"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/rule"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/store"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/task"
)

// App owns process dependencies and their lifecycle.
type App struct {
	handler  http.Handler
	store    *store.Store
	accounts *auth.Store
	manager  *task.Manager
}

// New starts one application instance for its data directory. Production systemd
// guarantees that the old process exits before the replacement starts.
func New(cfg config.Config) (*App, error) {
	uploadDir := filepath.Join(cfg.DataDir, "uploads")
	if err := os.MkdirAll(uploadDir, 0o755); err != nil {
		return nil, fmt.Errorf("create upload directory: %w", err)
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, "analyzer.db"))
	if err != nil {
		return nil, fmt.Errorf("initialize storage: %w", err)
	}
	accounts, err := auth.Open(filepath.Join(cfg.DataDir, "accounts.db"))
	if err != nil {
		st.Close()
		return nil, fmt.Errorf("initialize accounts: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	n, err := st.RecoverInterruptedTasks(ctx)
	if err != nil {
		accounts.Close()
		st.Close()
		return nil, fmt.Errorf("reconcile interrupted tasks: %w", err)
	}
	if n > 0 {
		log.Printf("reconciled %d interrupted analysis tasks; captures retained", n)
	}
	runner := pipeline.NewRunner(st, cfg.DataDir, rule.NewEngine())
	manager := task.NewManager(st, cfg.DataDir, cfg.MaxRunningTasks)
	manager.SetRunner(runner)
	server := api.New(st, manager)
	mux := http.NewServeMux()
	api.RegisterRoutes(mux, server, accounts)
	return &App{handler: mux, store: st, accounts: accounts, manager: manager}, nil
}

func (a *App) Handler() http.Handler { return a.handler }
func (a *App) StopAccepting()       { a.manager.StopAccepting() }
func (a *App) Drain(ctx context.Context) error { return a.manager.Drain(ctx) }

func (a *App) Close() error {
	// A timed-out worker must observe cancellation before its database is closed.
	// If it cannot stop promptly, leave the handles to OS process teardown instead.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := a.manager.Drain(ctx); err != nil {
		return fmt.Errorf("analysis tasks did not stop: %w", err)
	}
	return errors.Join(a.accounts.Close(), a.store.Close())
}
