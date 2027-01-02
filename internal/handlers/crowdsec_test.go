package handlers

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
)

func TestCrowdSecHandlerMultiServerSync(t *testing.T) {
	h := NewCrowdSecHandler(execsafe.NewRunner(true), true)
	h.AllowlistPath = filepath.Join(t.TempDir(), "rivocp-allowlist.yaml")
	reloads := NewReloadQueue()
	ctx := context.Background()

	// 1. Add manual decision (Permanent 3650d)
	msg, err := h.Handle(ctx, datalog.Job{
		DBTable: "rivo_crowdsec_decisions",
		Action:  "i",
		New: map[string]any{
			"scope":         "Ip",
			"value":         "198.51.100.42",
			"decision_type": "ban",
			"duration":      "3650d",
			"reason":        "manual/rivocp",
			"active":        "y",
		},
	}, reloads)
	if err != nil || !strings.Contains(msg, "198.51.100.42") || !strings.Contains(msg, "3650d") {
		t.Fatalf("unexpected decision add result: msg=%q err=%v", msg, err)
	}

	// 2. Delete decision
	msg, err = h.Handle(ctx, datalog.Job{
		DBTable: "rivo_crowdsec_decisions",
		Action:  "d",
		Old: map[string]any{
			"value": "198.51.100.42",
		},
	}, reloads)
	if err != nil || !strings.Contains(msg, "delete") {
		t.Fatalf("unexpected decision delete result: msg=%q err=%v", msg, err)
	}

	// 3. Allowlist sync
	msg, err = h.Handle(ctx, datalog.Job{
		DBTable: "rivo_crowdsec_allowlists",
		Action:  "i",
		New: map[string]any{
			"cidr":   "192.0.2.10/32",
			"active": "y",
		},
	}, reloads)
	if err != nil || !strings.Contains(msg, "192.0.2.10/32") {
		t.Fatalf("unexpected allowlist result: msg=%q err=%v", msg, err)
	}

	// 4. Hub collections sync
	msg, err = h.Handle(ctx, datalog.Job{
		DBTable: "rivo_crowdsec_nodes",
		Action:  "u",
		New: map[string]any{
			"collections": "crowdsecurity/linux,crowdsecurity/nginx,crowdsecurity/sshd",
		},
	}, reloads)
	if err != nil || !strings.Contains(msg, "crowdsecurity/nginx") {
		t.Fatalf("unexpected collections result: msg=%q err=%v", msg, err)
	}
}
