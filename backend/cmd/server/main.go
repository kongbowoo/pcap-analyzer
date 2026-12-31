package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/kongbowoo/pcap-analyzer/backend/internal/app"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/config"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/webui"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}
	application, err := app.New(cfg)
	if err != nil {
		return fmt.Errorf("initialize application: %w", err)
	}
	defer func() {
		if err := application.Close(); err != nil {
			log.Printf("application close: %v", err)
		}
	}()

	server := &http.Server{
		Addr: cfg.ServerAddr, Handler: application.Handler(),
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second,
		ReadTimeout: 10 * time.Minute, WriteTimeout: 12 * time.Minute,
		MaxHeaderBytes: 32 << 10,
	}

	watchCtx, stopWatch := context.WithCancel(context.Background())
	defer stopWatch()
	if os.Getenv("PCAP_NATIVE_HTTPS") == "1" {
		certs, err := webui.NewCertificateStore(os.Getenv("TLS_CERT_FILE"), os.Getenv("TLS_KEY_FILE"))
		if err != nil {
			return fmt.Errorf("initialize TLS: %w", err)
		}
		server.Handler = webui.Limit(webui.Handler(application.Handler()))
		server.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			GetCertificate: certs.GetCertificate,
		}
		go func() {
			ticker := time.NewTicker(time.Minute)
			defer ticker.Stop()
			for {
				select {
				case <-watchCtx.Done():
					return
				case <-ticker.C:
					if err := certs.Reload(); err != nil {
						log.Printf("TLS reload rejected: %v", err)
					}
				}
			}
		}()
		log.Printf("native HTTPS listening on %s", cfg.ServerAddr)
	} else {
		log.Printf("HTTP listening on %s", cfg.ServerAddr)
	}

	serveErr := make(chan error, 1)
	go func() {
		if os.Getenv("PCAP_NATIVE_HTTPS") == "1" {
			serveErr <- server.ListenAndServeTLS("", "")
			return
		}
		serveErr <- server.ListenAndServe()
	}()

	signalCtx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	select {
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve: %w", err)
		}
		return nil
	case <-signalCtx.Done():
		log.Printf("shutdown signal received; draining HTTP requests and analysis tasks")
		application.StopAccepting()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			log.Printf("graceful shutdown timed out: %v", err)
			_ = server.Close()
		}
		if err := application.Drain(shutdownCtx); err != nil {
			log.Printf("analysis drain timed out; unfinished tasks will be reconciled on restart: %v", err)
		}
		err := <-serveErr
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("server stopped: %w", err)
		}
		log.Printf("server shutdown complete")
		return nil
	}
}
