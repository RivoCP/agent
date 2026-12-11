package handlers

import (
	"context"
	"strings"
	"testing"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
)

func TestServerOpsSuiteDryRun(t *testing.T) {
	h := NewEnterpriseOpsHandler(execsafe.NewRunner(true), true)
	reloads := NewReloadQueue()
	ctx := context.Background()

	// 1. PHP ext install & php.ini update
	if msg, err := h.Handle(ctx, datalog.Job{
		DBTable: "rivo_php_ops",
		Action:  "i",
		New:     map[string]any{"operation": "php_ext_install", "php_version": "8.5", "extension": "imagick"},
	}, reloads); err != nil || !strings.Contains(msg, "php8.5-imagick") {
		t.Fatalf("php_ext_install failed: msg=%q err=%v", msg, err)
	}
	if _, err := h.Handle(ctx, datalog.Job{
		DBTable: "rivo_php_ops",
		Action:  "u",
		New:     map[string]any{"operation": "php_ini_update", "php_version": "8.5", "memory_limit": "512M", "upload_max_filesize": "128M"},
	}, reloads); err != nil {
		t.Fatalf("php_ini_update failed: %v", err)
	}

	// 2. UFW & SSH hardening
	if msg, err := h.Handle(ctx, datalog.Job{
		DBTable: "rivo_system_ops",
		Action:  "u",
		New:     map[string]any{"operation": "ufw_add_rule", "port": "443", "proto": "udp", "rule_action": "allow"},
	}, reloads); err != nil || !strings.Contains(msg, "443/udp") {
		t.Fatalf("ufw_add_rule failed: msg=%q err=%v", msg, err)
	}
	if _, err := h.Handle(ctx, datalog.Job{
		DBTable: "rivo_system_ops",
		Action:  "u",
		New:     map[string]any{"operation": "ssh_harden", "ssh_port": 2222, "password_auth": "no", "permit_root_login": "prohibit-password"},
	}, reloads); err != nil {
		t.Fatalf("ssh_harden failed: %v", err)
	}

	// 3. Background Worker
	if msg, err := h.Handle(ctx, datalog.Job{
		DBTable: "rivo_background_workers",
		Action:  "i",
		New:     map[string]any{"slug": "laravel-queue", "system_user": "web1", "working_dir": "/var/www/clients/client1/web1/web", "command": "php artisan queue:work"},
	}, reloads); err != nil || !strings.Contains(msg, "rivocp-worker-laravel-queue.service") {
		t.Fatalf("worker failed: msg=%q err=%v", msg, err)
	}

	// 4. Python App
	if msg, err := h.Handle(ctx, datalog.Job{
		DBTable: "rivo_python_apps",
		Action:  "i",
		New:     map[string]any{"slug": "fastapi-demo", "domain": "api.example.org", "app_root": "/var/www/python-apps", "server_type": "uvicorn", "entrypoint": "main:app", "internal_port": 8201, "proxy_mode": "caddy"},
	}, reloads); err != nil || !strings.Contains(msg, "uvicorn") {
		t.Fatalf("python_app failed: msg=%q err=%v", msg, err)
	}
}
