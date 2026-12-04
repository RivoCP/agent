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

func TestSystemHandlerFirewallFullAndValidation(t *testing.T) {
	runner := execsafe.NewRunner(true)
	h := NewSystemHandler(runner, false)

	msg, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "firewall",
		Action:  "u",
		New: map[string]any{
			"active":   "y",
			"tcp_port": "22,80,443,40110:40210",
			"udp_port": "53,443",
		},
	}, NewReloadQueue())
	if err != nil {
		t.Fatalf("firewall sync failed: %v", err)
	}
	if !strings.Contains(msg, "6 rules") {
		t.Fatalf("unexpected message: %s", msg)
	}
	if !hasRecordedCmd(runner.Recorded, "ufw", "40110:40210/tcp") ||
		!hasRecordedCmd(runner.Recorded, "ufw", "53/udp") ||
		!hasRecordedCmd(runner.Recorded, "ufw", "reload") {
		t.Fatalf("missing expected ufw commands: %+v", runner.Recorded)
	}

	// Injection attempt must fail
	if _, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "firewall",
		Action:  "u",
		New:     map[string]any{"active": "y", "tcp_port": "80;rm -rf /"},
	}, NewReloadQueue()); err == nil {
		t.Fatalf("expected invalid firewall port to be rejected")
	}
}

func TestSystemHandlerCronProvisionAndDelete(t *testing.T) {
	runner := execsafe.NewRunner(true)
	h := NewSystemHandler(runner, false)
	h.CronDir = t.TempDir()

	// URL cron
	if _, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "cron",
		Action:  "i",
		New: map[string]any{
			"id":        7,
			"active":    "y",
			"type":      "url",
			"run_min":   "*/5",
			"run_hour":  "*",
			"run_mday":  "*",
			"run_month": "*",
			"run_wday":  "*",
			"username":  "web7",
			"command":   "https://drloki.fun/cron.php",
		},
	}, NewReloadQueue()); err != nil {
		t.Fatalf("cron provision failed: %v", err)
	}

	cronPath := filepath.Join(h.CronDir, "rivocp_7")
	raw, err := os.ReadFile(cronPath)
	if err != nil {
		t.Fatalf("expected cron file written: %v", err)
	}
	if !strings.Contains(string(raw), "*/5 * * * * web7 /usr/bin/curl -sS --max-time 30 \"https://drloki.fun/cron.php\"") {
		t.Fatalf("unexpected cron file:\n%s", string(raw))
	}

	// Delete cron
	if _, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "cron",
		Action:  "d",
		Old:     map[string]any{"id": 7},
	}, NewReloadQueue()); err != nil {
		t.Fatalf("cron delete failed: %v", err)
	}
	if _, err := os.Stat(cronPath); !os.IsNotExist(err) {
		t.Fatalf("expected cron file removed on delete")
	}
}

func TestSystemHandlerShellUserSSHKeysAndJailkit(t *testing.T) {
	runner := execsafe.NewRunner(true)
	h := NewSystemHandler(runner, false)
	root := t.TempDir()
	h.WebRootPrefix = filepath.Join(root, "www")
	homeDir := filepath.Join(h.WebRootPrefix, "clients", "client1", "web5")

	if _, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "shell_user",
		Action:  "i",
		New: map[string]any{
			"username": "web5ssh",
			"pgroup":   "client1",
			"dir":      homeDir,
			"active":   "y",
			"chroot":   "jailkit",
			"ssh_rsa":  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey user@host\ninvalid-garbage-line",
		},
	}, NewReloadQueue()); err != nil {
		t.Fatalf("shell_user provision failed: %v", err)
	}

	authKeys, err := os.ReadFile(filepath.Join(homeDir, ".ssh", "authorized_keys"))
	if err != nil {
		t.Fatalf("expected authorized_keys written: %v", err)
	}
	if !strings.Contains(string(authKeys), "ssh-ed25519") || strings.Contains(string(authKeys), "invalid-garbage-line") {
		t.Fatalf("unexpected authorized_keys:\n%s", string(authKeys))
	}
	if !hasRecordedCmd(runner.Recorded, "jk_jailuser", "web5ssh") {
		t.Fatalf("expected jk_jailuser recorded")
	}

	// Traversal blocked
	if _, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "shell_user",
		Action:  "i",
		New:     map[string]any{"username": "web5ssh", "dir": "/root", "active": "y"},
	}, NewReloadQueue()); err == nil {
		t.Fatalf("expected path traversal dir to be blocked")
	}
}

func TestSystemHandlerDatabaseAndUserProvision(t *testing.T) {
	runner := execsafe.NewRunner(true)
	h := NewSystemHandler(runner, false)

	// Provision database user with MariaDB hash
	if _, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "web_database_user",
		Action:  "i",
		New: map[string]any{
			"database_user":     "c1_appuser",
			"database_password": "*6BB4837EB74329105EE4568DDA7DC67ED2CA2AD9",
			"remote_access":     "y",
			"remote_ips":        "10.0.0.5, invalid-ip",
		},
	}, NewReloadQueue()); err != nil {
		t.Fatalf("web_database_user failed: %v", err)
	}
	if !hasRecordedCmd(runner.Recorded, "mariadb", "IDENTIFIED VIA mysql_native_password USING '*6BB4837EB74329105EE4568DDA7DC67ED2CA2AD9'") {
		t.Fatalf("expected mariadb hash user creation, got %+v", runner.Recorded)
	}
	if !hasRecordedCmd(runner.Recorded, "mariadb", "'c1_appuser'@'10.0.0.5'") {
		t.Fatalf("expected valid remote IP host granted")
	}

	// Provision database
	if _, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "web_database",
		Action:  "i",
		New: map[string]any{
			"database_name":    "c1_wordpress",
			"database_user":    "c1_appuser",
			"database_charset": "utf8mb4",
		},
	}, NewReloadQueue()); err != nil {
		t.Fatalf("web_database failed: %v", err)
	}
	if !hasRecordedCmd(runner.Recorded, "mariadb", "CREATE DATABASE IF NOT EXISTS `c1_wordpress` CHARACTER SET utf8mb4;") {
		t.Fatalf("expected CREATE DATABASE statement")
	}

	// SQL injection attempt blocked
	if _, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "web_database",
		Action:  "i",
		New:     map[string]any{"database_name": "c1_wp; DROP DATABASE mysql"},
	}, NewReloadQueue()); err == nil {
		t.Fatalf("expected SQL injection database_name to be rejected")
	}
}
