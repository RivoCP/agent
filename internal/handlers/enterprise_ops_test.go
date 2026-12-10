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

func TestEnterpriseOpsHandlerDryRunAndValidation(t *testing.T) {
	runner := execsafe.NewRunner(true)
	h := NewEnterpriseOpsHandler(runner, true)
	reloads := NewReloadQueue()

	// 1. Mail Archive dry-run schedules postfix reload
	out, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_mail_archive_policies",
		New: map[string]any{
			"domain":         "example.org",
			"target_address": "archiv@example.org",
			"direction":      "both",
			"active":         "y",
		},
	}, reloads)
	if err != nil {
		t.Fatalf("mail archive failed: %v", err)
	}
	if !strings.Contains(out, "example.org") {
		t.Fatalf("unexpected output: %s", out)
	}

	// 2. Postfix queue delete rejects command injection
	_, err = h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_mail_queue_action",
		New: map[string]any{
			"operation": "postfix_queue_delete",
			"queue_id":  "ABC123; rm -rf /",
		},
	}, reloads)
	if err == nil {
		t.Fatalf("expected injection queue_id to be rejected")
	}

	// 3. Docker exec rejects invalid stack name
	_, err = h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_docker_exec",
		New: map[string]any{
			"stack_name": "../etc",
			"service":    "app",
			"command":    "id",
		},
	}, reloads)
	if err == nil {
		t.Fatalf("expected path traversal stack_name to be rejected")
	}

	// 4. Git deploy validates owner/repo format
	out, err = h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_github_deployments",
		New: map[string]any{
			"repo_full_name": "RivoCP/demo-app",
			"branch":         "main",
			"target_type":    "website",
		},
	}, reloads)
	if err != nil {
		t.Fatalf("git deploy failed: %v", err)
	}
	if !strings.Contains(out, "RivoCP/demo-app@main") {
		t.Fatalf("unexpected git deploy output: %s", out)
	}

	// 5. Official nginx.org repo switch validates channel & schedules nginx reload
	out, err = h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_nginx_repo",
		New:     map[string]any{"channel": "mainline"},
	}, reloads)
	if err != nil {
		t.Fatalf("nginx repo switch failed: %v", err)
	}
	if !strings.Contains(out, "mainline") {
		t.Fatalf("unexpected nginx repo output: %s", out)
	}
	if _, err = h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_nginx_repo",
		New:     map[string]any{"channel": "invalid;rm -rf /"},
	}, reloads); err == nil {
		t.Fatalf("expected invalid nginx repo channel to be rejected")
	}
}

func TestUpsertPostfixMapEntry(t *testing.T) {
	dir := t.TempDir()
	mapFile := filepath.Join(dir, "sender_bcc")

	if err := upsertPostfixMapEntry(mapFile, "@example.org", "archiv@example.org", true); err != nil {
		t.Fatalf("enable failed: %v", err)
	}
	raw, _ := os.ReadFile(mapFile)
	if !strings.Contains(string(raw), "@example.org archiv@example.org") {
		t.Fatalf("expected entry, got: %s", string(raw))
	}

	// Disabling removes the entry cleanly
	if err := upsertPostfixMapEntry(mapFile, "@example.org", "archiv@example.org", false); err != nil {
		t.Fatalf("disable failed: %v", err)
	}
	raw, _ = os.ReadFile(mapFile)
	if strings.Contains(string(raw), "@example.org") {
		t.Fatalf("expected entry removed, got: %s", string(raw))
	}
}
