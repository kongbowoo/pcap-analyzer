package app

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"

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
	handler http.Handler
	store   *store.Store
 accounts *auth.Store
}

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
 if err != nil { st.Close(); return nil, fmt.Errorf("initialize accounts: %w", err) }

 runner := pipeline.NewRunner(st, cfg.DataDir, rule.NewEngine())
	manager := task.NewManager(st, cfg.DataDir, cfg.MaxRunningTasks)
	manager.SetRunner(runner)

	server := api.New(st, manager)
	mux := http.NewServeMux()
	api.RegisterRoutes(mux, server, accounts)
	return &App{handler: mux, store: st, accounts: accounts}, nil
}

func (a *App) Handler() http.Handler { return a.handler }

func (a *App) Close() error {
	if a.store == nil {
		return nil
	}
	if a.accounts != nil { _ = a.accounts.Close() }; return a.store.Close()
}
