package handlers

import (
	"context"
	"strings"
	"testing"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
)

func TestDatabaseOpsHandlerOperationsAndInstances(t *testing.T) {
	runner := execsafe.NewRunner(true)
	h := NewDatabaseOpsHandler(runner, true)
	reloads := NewReloadQueue()
	ctx := context.Background()

	// 1. Install Redis engine
	msg, err := h.Handle(ctx, datalog.Job{
		DBTable: "rivo_server_operations",
		Action:  "i",
		New: map[string]any{
			"operation_type": "db_engine_install",
			"status":         "pending",
			"payload_json":   `{"engine":"redis"}`,
		},
	}, reloads)
	if err != nil || !strings.Contains(msg, "redis") {
		t.Fatalf("expected redis install ok, got msg=%q err=%v", msg, err)
	}

	// 2. Reject disallowed MariaDB branch
	_, err = h.Handle(ctx, datalog.Job{
		DBTable: "rivo_server_operations",
		Action:  "i",
		New: map[string]any{
			"operation_type": "mariadb_switch_version",
			"status":         "pending",
			"payload_json":   `{"version":"99.9; rm -rf /"}`,
		},
	}, reloads)
	if err == nil {
		t.Fatalf("expected disallowed MariaDB branch to fail")
	}

	// 3. Provision MariaDB instance & block SQL injection in name
	msg, err = h.Handle(ctx, datalog.Job{
		DBTable: "rivo_database_instances",
		Action:  "i",
		New: map[string]any{
			"engine":   "mariadb",
			"name":     "db_le_wi_xyz",
			"username": "u_le_wi_xyz",
		},
	}, reloads)
	if err != nil || !strings.Contains(msg, "db_le_wi_xyz") {
		t.Fatalf("expected mariadb provision ok, got msg=%q err=%v", msg, err)
	}

	_, err = h.Handle(ctx, datalog.Job{
		DBTable: "rivo_database_instances",
		Action:  "i",
		New: map[string]any{
			"engine": "mariadb",
			"name":   "bad`; DROP TABLE users;--",
		},
	}, reloads)
	if err == nil {
		t.Fatalf("expected invalid DB name to be rejected")
	}

	// 4. Deploy Adminer DB web UI
	msg, err = h.Handle(ctx, datalog.Job{
		DBTable: "rivo_server_operations",
		Action:  "i",
		New: map[string]any{
			"operation_type": "db_admin_app_install",
			"status":         "pending",
			"payload_json":   `{"app":"adminer"}`,
		},
	}, reloads)
	if err != nil || !strings.Contains(msg, "adminer") {
		t.Fatalf("expected adminer deploy ok, got msg=%q err=%v", msg, err)
	}
}
