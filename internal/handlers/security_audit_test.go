package handlers

import (
	"context"
	"strings"
	"testing"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
)

func TestSecurityAuditHandler_TrivySingleTargetPerInvocation(t *testing.T) {
	runner := execsafe.NewRunner(true)
	h := NewSecurityAuditHandler(runner, true)

	msg, err := h.Handle(context.Background(), datalog.Job{
		Action: "i",
		New: map[string]any{
			"scanner": "trivy",
		},
	}, NewReloadQueue())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(msg, "trivy=0C/0H/0M") {
		t.Fatalf("unexpected message: %s", msg)
	}

	// Verify every trivy invocation passes strictly ONE positional target path
	if len(runner.Recorded) != 2 {
		t.Fatalf("expected 2 separate trivy calls (one per directory), got %d: %v", len(runner.Recorded), runner.Recorded)
	}
	for _, rec := range runner.Recorded {
		if rec.Binary != "trivy" {
			t.Fatalf("expected trivy binary, got %s", rec.Binary)
		}
		joined := strings.Join(rec.Args, " ")
		if strings.Contains(joined, "/etc /var/www") {
			t.Fatalf("trivy must never receive multiple targets in one invocation: %s", joined)
		}
	}
}

func TestSecurityAuditHandler_TestSSLUsesUniqueJsonTempFile(t *testing.T) {
	runner := execsafe.NewRunner(true)
	h := NewSecurityAuditHandler(runner, true)

	_, err := h.Handle(context.Background(), datalog.Job{
		Action: "i",
		New: map[string]any{
			"scanner": "testssl",
			"target":  "web.le-wi.xyz",
		},
	}, NewReloadQueue())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(runner.Recorded) != 1 || runner.Recorded[0].Binary != "testssl.sh" {
		t.Fatalf("expected 1 testssl.sh invocation, got %v", runner.Recorded)
	}
	for i, arg := range runner.Recorded[0].Args {
		if arg == "--jsonfile" && i+1 < len(runner.Recorded[0].Args) {
			if runner.Recorded[0].Args[i+1] == "-" {
				t.Fatal("testssl.sh must not pass literal '-' to --jsonfile")
			}
		}
	}
}

func TestSecurityAuditHandler_RejectsUnsafeTestSSLTarget(t *testing.T) {
	runner := execsafe.NewRunner(true)
	h := NewSecurityAuditHandler(runner, true)

	_, err := h.Handle(context.Background(), datalog.Job{
		Action: "i",
		New: map[string]any{
			"scanner": "testssl",
			"target":  "example.com; rm -rf /",
		},
	}, NewReloadQueue())
	if err == nil {
		t.Fatal("expected error for unsafe testssl target domain, got nil")
	}
}
