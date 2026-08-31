package main

import (
	"log"
	"net/http"
	"os"
	"strconv"

	"github.com/kongbowoo/pcap-analyzer/backend/internal/api"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/rule"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/store"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/task"
)

func envInt(key string, def int64) int64 {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return def
}

func main() {
	addr := os.Getenv("SERVER_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	dataDir := os.Getenv("DATA_DIR")
	if dataDir == "" {
		dataDir = "data"
	}
	if err := os.MkdirAll(dataDir+"/uploads", 0o755); err != nil {
		log.Fatalf("init data dir: %v", err)
	}

	dbPath := dataDir + "/analyzer.db"
	st, err := store.Open(dbPath)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	defer st.Close()

	maxRunning := envInt("MAX_RUNNING_TASKS", 3)
	mgr := task.NewManager(st, dataDir, maxRunning)
	mgr.SetEngine(rule.NewEngine())

	srv := api.New(st, mgr, maxRunning)
	mux := http.NewServeMux()
	api.RegisterRoutes(mux, srv)

	log.Printf("listening on %s (data dir: %s, max running: %d)", addr, dataDir, maxRunning)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatal(err)
	}
}
