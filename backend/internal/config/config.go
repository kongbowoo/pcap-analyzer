package config

import (
	"fmt"
	"os"
	"strconv"
)

// Config contains validated process-level configuration.
type Config struct {
	ServerAddr       string
	DataDir          string
	MaxRunningTasks  int64
}

func Load() (Config, error) {
	cfg := Config{
		ServerAddr:      envString("SERVER_ADDR", ":8080"),
		DataDir:         envString("DATA_DIR", "data"),
		MaxRunningTasks: 3,
	}
	if raw := os.Getenv("MAX_RUNNING_TASKS"); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < 1 {
			return Config{}, fmt.Errorf("MAX_RUNNING_TASKS must be a positive integer")
		}
		cfg.MaxRunningTasks = n
	}
	if cfg.ServerAddr == "" {
		return Config{}, fmt.Errorf("SERVER_ADDR must not be empty")
	}
	if cfg.DataDir == "" {
		return Config{}, fmt.Errorf("DATA_DIR must not be empty")
	}
	return cfg, nil
}

func envString(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
