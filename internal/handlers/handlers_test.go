package handlers

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
)

func TestWebHandlerWritesPrettyFormattedVhost(t *testing.T) {
	tmpDir := t.TempDir()
	runner := execsafe.NewRunner(true)
	h := NewWebHandler(runner, false)
	h.NginxSitesDir = tmpDir

	reloads := NewReloadQueue()
	msg, err := h.Handle(context.Background(), datalog.Job{
		DatalogID: 1,
		DBTable:   "web_domain",
		Action:    "i",
		New:       map[string]any{"domain": "drloki.fun", "document_root": "/var/www/clients/client1/web1"},
	}, reloads)
	if err != nil {
		t.Fatalf("WebHandler failed: %v", err)
	}
	if !strings.Contains(msg, "drloki.fun") {
		t.Fatalf("unexpected message: %s", msg)
	}

	raw, err := os.ReadFile(filepath.Join(tmpDir, "100-drloki.fun.vhost"))
	if err != nil {
		t.Fatalf("expected vhost file written: %v", err)
	}
	if !strings.Contains(string(raw), "listen 443 quic;") || !strings.Contains(string(raw), "proxy_pass http://127.0.0.1:8088;") {
		t.Fatalf("unexpected vhost content:\n%s", string(raw))
	}
	if len(reloads.List()) != 1 || reloads.List()[0] != "nginx" {
		t.Fatalf("expected nginx reload scheduled, got %v", reloads.List())
	}
}

func TestRegistryDispatchesFirewallAndMail(t *testing.T) {
	runner := execsafe.NewRunner(true)
	reg := NewDefaultRegistry(runner, slog.Default(), true)
	reloads := NewReloadQueue()

	if _, err := reg.Dispatch(context.Background(), datalog.Job{
		DBTable: "firewall", Action: "u", New: map[string]any{"tcp_port": "80,443,8090"},
	}, reloads); err != nil {
		t.Fatalf("firewall dispatch failed: %v", err)
	}

	if _, err := reg.Dispatch(context.Background(), datalog.Job{
		DBTable: "mail_user", Action: "i", New: map[string]any{"maildir": "/var/vmail/drloki.fun/info"},
	}, reloads); err != nil {
		t.Fatalf("mail dispatch failed: %v", err)
	}

	got := reloads.List()
	if len(got) != 2 || got[0] != "dovecot" || got[1] != "postfix" {
		t.Fatalf("expected [dovecot postfix] reloads, got %v", got)
	}
}
