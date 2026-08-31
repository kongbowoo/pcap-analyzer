package main

import (
	"log"
	"net/http"
	"os"

	"github.com/kongbowoo/pcap-analyzer/backend/internal/api"
)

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

	mux := http.NewServeMux()
	api.RegisterRoutes(mux)

	log.Printf("listening on %s", addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatal(err)
	}
}
