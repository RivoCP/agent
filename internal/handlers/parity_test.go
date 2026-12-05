package handlers

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
	"github.com/RivoCP/agent/internal/templates"
)

func TestWebFolderProtectionAndHtpasswd(t *testing.T) {
	runner := execsafe.NewRunner(true)
	root := t.TempDir()
	h := NewWebFolderHandler(runner, false)
	h.WebRootPrefix = filepath.Join(root, "www")
	docRoot := filepath.Join(h.WebRootPrefix, "clients", "client1", "web1")

	reloads := NewReloadQueue()
	if _, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "web_folder",
		Action:  "i",
		New:     map[string]any{"document_root": docRoot, "path": "/admin", "active": "y"},
	}, reloads); err != nil {
		t.Fatalf("web_folder failed: %v", err)
	}
	if _, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "web_folder_user",
		Action:  "i",
		New:     map[string]any{"document_root": docRoot, "path": "/admin", "username": "alice", "password": "$apr1$hashvalue", "active": "y"},
	}, reloads); err != nil {
		t.Fatalf("web_folder_user failed: %v", err)
	}

	htpasswd, err := os.ReadFile(filepath.Join(docRoot, "web", "admin", ".htpasswd"))
	if err != nil || !strings.Contains(string(htpasswd), "alice:$apr1$hashvalue") {
		t.Fatalf("unexpected .htpasswd: err=%v content=%q", err, string(htpasswd))
	}
}

func TestBackupHandlerWebDBAndRestore(t *testing.T) {
	runner := execsafe.NewRunner(true)
	root := t.TempDir()
	h := NewBackupHandler(runner, false)
	h.BackupBaseDir = filepath.Join(root, "backup")
	h.WebRootPrefix = filepath.Join(root, "www")
	docRoot := filepath.Join(h.WebRootPrefix, "clients", "client1", "web3")

	if _, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "web_backup",
		Action:  "i",
		New:     map[string]any{"parent_domain_id": 3, "backup_type": "web", "document_root": docRoot},
	}, NewReloadQueue()); err != nil {
		t.Fatalf("web backup failed: %v", err)
	}
	if _, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "web_backup",
		Action:  "i",
		New:     map[string]any{"parent_domain_id": 3, "backup_type": "mysql", "database_name": "c1_shop"},
	}, NewReloadQueue()); err != nil {
		t.Fatalf("mysql backup failed: %v", err)
	}
	if !hasRecordedCmd(runner.Recorded, "tar", "-czf") || !hasRecordedCmd(runner.Recorded, "mariadb-dump", "c1_shop") {
		t.Fatalf("expected tar & mariadb-dump recorded: %+v", runner.Recorded)
	}
}

func TestExtraHandlerGetmailNetworkPostgresAndConfCustom(t *testing.T) {
	runner := execsafe.NewRunner(true)
	root := t.TempDir()
	extra := NewExtraHandler(runner, false)
	extra.GetmailDir = filepath.Join(root, "getmail")
	extra.NetplanFile = filepath.Join(root, "netplan", "99-rivocp.yaml")
	extra.SquidConf = filepath.Join(root, "squid", "rivocp.conf")

	if _, err := extra.Handle(context.Background(), datalog.Job{
		DBTable: "mail_get",
		Action:  "i",
		New:     map[string]any{"mailget_id": 5, "source_server": "imap.example.org", "source_username": "u1", "source_password": "pw", "destination": "info@drloki.fun"},
	}, NewReloadQueue()); err != nil {
		t.Fatalf("getmail failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(extra.GetmailDir, "rivocp_5.conf")); err != nil {
		t.Fatalf("expected getmail conf written: %v", err)
	}

	if _, err := extra.Handle(context.Background(), datalog.Job{
		DBTable: "server_ip",
		Action:  "i",
		New:     map[string]any{"ip_address": "51.77.78.51", "interface": "ens3"},
	}, NewReloadQueue()); err != nil {
		t.Fatalf("server_ip failed: %v", err)
	}
	if _, err := extra.Handle(context.Background(), datalog.Job{
		DBTable: "postgresql_database",
		Action:  "i",
		New:     map[string]any{"database_name": "c1_pgapp"},
	}, NewReloadQueue()); err != nil {
		t.Fatalf("postgres failed: %v", err)
	}
	if !hasRecordedCmd(runner.Recorded, "psql", "CREATE DATABASE") {
		t.Fatalf("expected psql CREATE DATABASE recorded")
	}

	// Verify conf-custom override in WebHandler
	wh, wroot := newTestWebHandler(t, runner)
	customDir := filepath.Join(wroot, "conf-custom")
	_ = os.MkdirAll(customDir, 0o755)
	_ = os.WriteFile(filepath.Join(customDir, "nginx_vhost.conf.master"), []byte("# CUSTOM OVERRIDE\nserver {\nserver_name {tmpl_var name='domain'};\n}\n"), 0o644)
	wh.Templates = templates.NewEngine(filepath.Join(wroot, "conf"), customDir)

	if _, err := wh.Handle(context.Background(), datalog.Job{
		DBTable: "web_domain",
		Action:  "i",
		New: map[string]any{
			"domain":          "override.drloki.fun",
			"web_server_mode": "nginx",
			"document_root":   filepath.Join(wroot, "www", "clients", "client1", "web77"),
			"system_user":     "web77",
			"system_group":    "client1",
		},
	}, NewReloadQueue()); err != nil {
		t.Fatalf("WebHandler conf-custom failed: %v", err)
	}
	vhost, _ := os.ReadFile(filepath.Join(wh.NginxSitesEnabled, "100-override.drloki.fun.vhost"))
	if !strings.Contains(string(vhost), "# CUSTOM OVERRIDE") || !strings.Contains(string(vhost), "server_name override.drloki.fun;") {
		t.Fatalf("expected conf-custom template used:\n%s", string(vhost))
	}
}

