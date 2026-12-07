package main

import (
	"log"
	"net/http"

	"github.com/kongbowoo/pcap-analyzer/backend/internal/app"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/config"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("load configuration: %v", err)
	}

	application, err := app.New(cfg)
	if err != nil {
		log.Fatalf("initialize application: %v", err)
	}
	defer application.Close()

	log.Printf("listening on %s (data dir: %s, max running: %d)",
		cfg.ServerAddr, cfg.DataDir, cfg.MaxRunningTasks)
	if err := http.ListenAndServe(cfg.ServerAddr, application.Handler()); err != nil {
		log.Fatal(err)
	}
}
