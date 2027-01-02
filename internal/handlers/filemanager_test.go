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

func TestFileManagerHandlerProvisionsAndRemovesNginxVhost(t *testing.T) {
	tmp := t.TempDir()
	h := NewFileManagerHandler(execsafe.NewRunner(true), false)
	h.nginxAvailDir = filepath.Join(tmp, "sites-available")
	h.nginxEnableDir = filepath.Join(tmp, "sites-enabled")
	h.caddyEnableDir = filepath.Join(tmp, "no-caddy")
	h.sslDir = filepath.Join(tmp, "ssl")

	reloads := NewReloadQueue()
	job := datalog.Job{
		DBTable: "rivo_filemanager_instances",
		Action:  "i",
		New: map[string]any{
			"public_url":    "https://webftp.example.com",
			"install_path":  "/var/www/rivocp-filemanager",
			"max_upload_mb": 256,
			"force_ssl":     "n",
			"active":        "y",
		},
	}

	msg, err := h.Handle(context.Background(), job, reloads)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(msg, "webftp.example.com") {
		t.Fatalf("unexpected message: %s", msg)
	}

	vhostPath := filepath.Join(h.nginxAvailDir, "090-rivocp-filemanager-webftp.example.com.vhost")
	raw, err := os.ReadFile(vhostPath)
	if err != nil {
		t.Fatalf("expected vhost file: %v", err)
	}
	if !strings.Contains(string(raw), "server_name webftp.example.com;") || !strings.Contains(string(raw), "root /var/www/rivocp-filemanager/dist;") {
		t.Fatalf("unexpected vhost content: %s", string(raw))
	}

	// Delete action removes vhost cleanly
	delJob := datalog.Job{
		DBTable: "rivo_filemanager_instances",
		Action:  "d",
		Old:    job.New,
	}
	if _, err := h.Handle(context.Background(), delJob, reloads); err != nil {
		t.Fatalf("delete error: %v", err)
	}
	if _, err := os.Stat(vhostPath); !os.IsNotExist(err) {
		t.Fatalf("expected vhost to be removed")
	}
}
