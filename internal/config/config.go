package config

import (
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds runtime settings for rivocpd.
// Secrets (API token / DB credentials) are loaded from environment variables or a 0600 JSON config file.
type Config struct {
	ServerID        int           `json:"server_id"`
	NodeName        string        `json:"node_name"`
	PanelAPIURL     string        `json:"panel_api_url"`
	PanelAPIToken   string        `json:"panel_api_token,omitempty"`
	PollInterval    time.Duration `json:"-"`
	PollIntervalSec int           `json:"poll_interval_seconds"`
	MonitorInterval time.Duration `json:"-"`
	MonitorSec      int           `json:"monitor_interval_seconds"`
	DryRun          bool          `json:"dry_run"`
}

func Default() Config {
	host, _ := os.Hostname()
	if host == "" {
		host = "localhost"
	}
	return Config{
		ServerID:        1,
		NodeName:        host,
		PanelAPIURL:     "https://127.0.0.1:8090/api/v1",
		PollIntervalSec: 3,
		PollInterval:    3 * time.Second,
		MonitorSec:      30,
		MonitorInterval: 30 * time.Second,
		DryRun:          false,
	}
}

func Load(path string) (Config, error) {
	cfg := Default()

	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return cfg, err
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return cfg, err
		}
	}

	if v := strings.TrimSpace(os.Getenv("RIVOCPD_SERVER_ID")); v != "" {
		if id, err := strconv.Atoi(v); err == nil && id > 0 {
			cfg.ServerID = id
		}
	}
	if v := strings.TrimSpace(os.Getenv("RIVOCPD_NODE_NAME")); v != "" {
		cfg.NodeName = v
	}
	if v := strings.TrimSpace(os.Getenv("RIVOCPD_PANEL_API_URL")); v != "" {
		cfg.PanelAPIURL = strings.TrimRight(v, "/")
	}
	if v := strings.TrimSpace(os.Getenv("RIVOCPD_PANEL_API_TOKEN")); v != "" {
		cfg.PanelAPIToken = v
	}
	if v := strings.TrimSpace(os.Getenv("RIVOCPD_POLL_INTERVAL")); v != "" {
		if sec, err := strconv.Atoi(v); err == nil && sec >= 1 && sec <= 300 {
			cfg.PollIntervalSec = sec
		}
	}
	if v := strings.TrimSpace(os.Getenv("RIVOCPD_DRY_RUN")); v == "1" || strings.EqualFold(v, "true") {
		cfg.DryRun = true
	}

	if cfg.PollIntervalSec < 1 {
		cfg.PollIntervalSec = 3
	}
	if cfg.MonitorSec < 5 {
		cfg.MonitorSec = 30
	}
	cfg.PollInterval = time.Duration(cfg.PollIntervalSec) * time.Second
	cfg.MonitorInterval = time.Duration(cfg.MonitorSec) * time.Second

	if cfg.PanelAPIURL != "" && !strings.HasPrefix(cfg.PanelAPIURL, "https://") && !strings.HasPrefix(cfg.PanelAPIURL, "http://127.0.0.1") && !strings.HasPrefix(cfg.PanelAPIURL, "http://localhost") {
		return cfg, errors.New("panel_api_url must use https:// (plaintext http is only permitted for localhost/127.0.0.1)")
	}

	return cfg, nil
}
