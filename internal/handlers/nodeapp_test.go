package handlers

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
)

func TestNodeAppHandlerProvisionsSystemdAndWebSocketVhost(t *testing.T) {
	runner := execsafe.NewRunner(true)
	root := t.TempDir()
	h := NewNodeAppHandler(runner, false)
	h.AppsBaseDir = filepath.Join(root, "node-apps")
	h.SystemdDir = filepath.Join(root, "systemd")
	h.NginxSitesAvailable = filepath.Join(root, "nginx", "sites-available")
	h.NginxSitesEnabled = filepath.Join(root, "nginx", "sites-enabled")

	appRoot := filepath.Join(h.AppsBaseDir, "next-shop")
	reloads := NewReloadQueue()
	msg, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_node_apps",
		Action:  "i",
		New: map[string]any{
			"app_name":      "next-shop",
			"domain":        "shop.drloki.fun",
			"node_version":  "22",
			"app_root":      appRoot,
			"listen_port":   3005,
			"start_command": "npm run start",
			"ssl_enabled":   "y",
			"active":        "y",
		},
	}, reloads)
	if err != nil {
		t.Fatalf("NodeAppHandler failed: %v", err)
	}
	if !strings.Contains(msg, "127.0.0.1:3005") {
		t.Fatalf("unexpected message: %s", msg)
	}

	unitRaw, err := os.ReadFile(filepath.Join(h.SystemdDir, "rivocp-node-next-shop.service"))
	if err != nil || !strings.Contains(string(unitRaw), "PORT=3005") || !strings.Contains(string(unitRaw), "fnm exec --using=22") {
		t.Fatalf("unexpected systemd unit: err=%v content=%q", err, string(unitRaw))
	}

	vhostRaw, err := os.ReadFile(filepath.Join(h.NginxSitesEnabled, "100-node-shop.drloki.fun.vhost"))
	if err != nil || !strings.Contains(string(vhostRaw), "proxy_pass http://127.0.0.1:3005;") || !strings.Contains(string(vhostRaw), "Upgrade $http_upgrade;") {
		t.Fatalf("unexpected NGINX WebSocket vhost: err=%v content=%q", err, string(vhostRaw))
	}

	if !hasRecordedCmd(runner.Recorded, "systemctl", "rivocp-node-next-shop.service") {
		t.Fatalf("expected systemctl enable --now recorded")
	}
}
