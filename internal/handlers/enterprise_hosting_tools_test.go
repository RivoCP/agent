package handlers

import (
	"context"
	"strings"
	"testing"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
)

func TestEnterpriseHostingToolsDryRun(t *testing.T) {
	h := NewEnterpriseOpsHandler(execsafe.NewRunner(true), true)
	reloads := NewReloadQueue()
	ctx := context.Background()

	// 1. Staging clone & promote
	if msg, err := h.Handle(ctx, datalog.Job{
		DBTable: "rivo_staging_clones",
		Action:  "i",
		New: map[string]any{
			"operation":       "clone",
			"source_docroot":  "/var/www/clients/client1/web1",
			"staging_domain":  "staging.example.org",
			"staging_docroot": "/var/www/clients/client1/web1-staging",
			"noindex_enabled": "y",
		},
	}, reloads); err != nil || !strings.Contains(msg, "noindex=true") {
		t.Fatalf("staging clone failed: msg=%q err=%v", msg, err)
	}

	// 2. Backup schedule
	if msg, err := h.Handle(ctx, datalog.Job{
		DBTable: "rivo_backup_schedules",
		DBIdx:   "id:7",
		Action:  "i",
		New:     map[string]any{"id": 7, "frequency": "weekly", "run_hour": 3, "retention_days": 30},
	}, reloads); err != nil || !strings.Contains(msg, "0 3 * * 0") {
		t.Fatalf("backup schedule failed: msg=%q err=%v", msg, err)
	}

	// 3. Selective restore
	if msg, err := h.Handle(ctx, datalog.Job{
		DBTable: "rivo_backup_restore",
		Action:  "i",
		New:     map[string]any{"archive_path": "/var/backup/web1-2026.tar.gz", "restore_scope": "databases"},
	}, reloads); err != nil || !strings.Contains(msg, "databases") {
		t.Fatalf("selective restore failed: msg=%q err=%v", msg, err)
	}
}
