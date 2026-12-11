package handlers

import (
	"context"
	"strings"
	"testing"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
)

func TestWebCachePurgeAndTraversalGuard(t *testing.T) {
	h := NewDatabaseOpsHandler(execsafe.NewRunner(true), true)
	reloads := NewReloadQueue()

	msg, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_server_operations",
		Action:  "i",
		New:     map[string]any{"operation": "web_cache_purge", "domain": "example.org"},
	}, reloads)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(msg, "example.org") {
		t.Fatalf("unexpected message: %s", msg)
	}

	if _, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_server_operations",
		Action:  "i",
		New:     map[string]any{"operation": "web_cache_purge", "domain": "../../etc"},
	}, reloads); err == nil {
		t.Fatal("expected traversal error for ../../etc")
	}
}

func TestWebmailSwitchAndAddonValidation(t *testing.T) {
	h := NewDatabaseOpsHandler(execsafe.NewRunner(true), true)
	reloads := NewReloadQueue()

	for _, client := range []string{"snappymail", "roundcube", "sogo"} {
		msg, err := h.Handle(context.Background(), datalog.Job{
			DBTable: "rivo_server_operations",
			Action:  "i",
			New:     map[string]any{"operation": "webmail_switch", "client": client},
		}, reloads)
		if err != nil {
			t.Fatalf("webmail_switch %s failed: %v", client, err)
		}
		if !strings.Contains(msg, client) {
			t.Fatalf("expected %s in %s", client, msg)
		}
	}

	if _, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_server_operations",
		Action:  "i",
		New:     map[string]any{"operation": "webmail_switch", "client": "invalid"},
	}, reloads); err == nil {
		t.Fatal("expected error for invalid webmail client")
	}

	if _, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_server_operations",
		Action:  "i",
		New:     map[string]any{"operation": "webmail_addon", "client": "roundcube", "slug": "managesieve", "package": "core:managesieve", "action": "install"},
	}, reloads); err != nil {
		t.Fatalf("roundcube addon install failed: %v", err)
	}

	if _, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_server_operations",
		Action:  "i",
		New:     map[string]any{"operation": "webmail_addon", "client": "roundcube", "slug": "../evil", "action": "install"},
	}, reloads); err == nil {
		t.Fatal("expected error for invalid addon slug")
	}
}

func TestMailSuiteHandler(t *testing.T) {
	h := NewWebMailSuiteHandler(execsafe.NewRunner(true), true)
	reloads := NewReloadQueue()

	if _, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_mail_app_passwords",
		Action:  "i",
		New:     map[string]any{"email": "admin@example.org"},
	}, reloads); err != nil {
		t.Fatalf("app password failed: %v", err)
	}

	if _, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_mail_temp_aliases",
		Action:  "i",
		New:     map[string]any{"alias_email": "temp-abc@example.org"},
	}, reloads); err != nil {
		t.Fatalf("temp alias failed: %v", err)
	}

	if _, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_mail_sync_jobs",
		Action:  "i",
		New:     map[string]any{"target_email": "info@example.org", "source_host": "imap.example.net"},
	}, reloads); err != nil {
		t.Fatalf("imap sync failed: %v", err)
	}
}
