package handlers

import (
	"context"
	"strings"
	"testing"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
)

func TestCrowdSecWebUiOperationsDryRunAndValidation(t *testing.T) {
	h := NewDatabaseOpsHandler(execsafe.NewRunner(true), true)
	reloads := NewReloadQueue()

	t.Run("install valid fork image", func(t *testing.T) {
		msg, err := h.Handle(context.Background(), datalog.Job{
			DBTable: "rivo_server_operations",
			Action:  "i",
			New: map[string]any{
				"operation_type": "crowdsec_webui_install",
				"status":         "pending",
				"payload_json":   `{"image":"ghcr.io/goover/crowdsec-web-ui:latest","port":8096,"base_path":"/crowdsec-ui","lapi_url":"http://host.docker.internal:8085"}`,
			},
		}, reloads)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(msg, "ghcr.io/goover/crowdsec-web-ui:latest") || !strings.Contains(msg, "127.0.0.1:8096") {
			t.Fatalf("unexpected message: %s", msg)
		}
	})

	t.Run("reject untrusted docker image", func(t *testing.T) {
		_, err := h.Handle(context.Background(), datalog.Job{
			DBTable: "rivo_server_operations",
			Action:  "i",
			New: map[string]any{
				"operation_type": "crowdsec_webui_install",
				"status":         "pending",
				"payload_json":   `{"image":"evil.example/crowdsec-web-ui:latest","port":8096}`,
			},
		}, reloads)
		if err == nil || !strings.Contains(err.Error(), "disallowed docker image") {
			t.Fatalf("expected disallowed docker image error, got %v", err)
		}
	})

	t.Run("reject invalid port", func(t *testing.T) {
		_, err := h.Handle(context.Background(), datalog.Job{
			DBTable: "rivo_server_operations",
			Action:  "i",
			New: map[string]any{
				"operation_type": "crowdsec_webui_install",
				"status":         "pending",
				"payload_json":   `{"image":"ghcr.io/goover/crowdsec-web-ui:latest","port":80}`,
			},
		}, reloads)
		if err == nil || !strings.Contains(err.Error(), "invalid loopback port") {
			t.Fatalf("expected invalid loopback port error, got %v", err)
		}
	})

	t.Run("uninstall dry-run", func(t *testing.T) {
		msg, err := h.Handle(context.Background(), datalog.Job{
			DBTable: "rivo_server_operations",
			Action:  "i",
			New: map[string]any{
				"operation_type": "crowdsec_webui_uninstall",
				"status":         "pending",
				"payload_json":   `{}`,
			},
		}, reloads)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(msg, "rivocp-crowdsec-web-ui") {
			t.Fatalf("unexpected message: %s", msg)
		}
	})

	t.Run("enroll valid hub and token", func(t *testing.T) {
		msg, err := h.Handle(context.Background(), datalog.Job{
			DBTable: "rivo_server_operations",
			Action:  "i",
			New: map[string]any{
				"operation_type": "crowdsec_webui_enroll",
				"status":         "pending",
				"payload_json":   `{"hub_url":"https://crowdsec.example.com","enrollment_token":"cswui_enroll_abc123456"}`,
			},
		}, reloads)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(msg, "https://crowdsec.example.com") {
			t.Fatalf("unexpected message: %s", msg)
		}
	})

	t.Run("enroll rejects shell injection token", func(t *testing.T) {
		_, err := h.Handle(context.Background(), datalog.Job{
			DBTable: "rivo_server_operations",
			Action:  "i",
			New: map[string]any{
				"operation_type": "crowdsec_webui_enroll",
				"status":         "pending",
				"payload_json":   `{"hub_url":"https://crowdsec.example.com","enrollment_token":"abc; rm -rf /"}`,
			},
		}, reloads)
		if err == nil || !strings.Contains(err.Error(), "invalid enrollment_token") {
			t.Fatalf("expected invalid enrollment_token error, got %v", err)
		}
	})
}
