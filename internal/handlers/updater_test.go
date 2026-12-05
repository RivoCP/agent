package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
)

func TestUpdaterHandlerApplyVerifyAndRollbackHotfix(t *testing.T) {
	patchedContent := []byte("<?php // patched v0.1.1\n")
	sum := sha256.Sum256(patchedContent)
	validHash := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(patchedContent)
	}))
	defer srv.Close()

	root := t.TempDir()
	panelDir := filepath.Join(root, "panel")
	targetFile := filepath.Join(panelDir, "app", "Services", "Example.php")
	_ = os.MkdirAll(filepath.Dir(targetFile), 0o755)
	_ = os.WriteFile(targetFile, []byte("<?php // original v0.1.0\n"), 0o644)

	runner := execsafe.NewRunner(true)
	h := NewUpdaterHandler(runner, false)
	h.PanelDir = panelDir
	h.BackupDir = filepath.Join(root, "backups")
	h.AllowedURLPrefix = srv.URL + "/"

	payload, _ := json.Marshal(patchManifest{
		ID: "HF-0.1.1-TEST",
		Files: []patchFileSpec{
			{TargetPath: "app/Services/Example.php", URL: srv.URL + "/Example.php", SHA256: validHash},
		},
		PostActions: []string{"filament:optimize"},
	})

	// 1. Apply hotfix
	if _, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_update_jobs",
		Action:  "i",
		New:     map[string]any{"job_type": "hotfix_apply", "patch_id": "HF-0.1.1-TEST", "payload_json": string(payload)},
	}, NewReloadQueue()); err != nil {
		t.Fatalf("hotfix_apply failed: %v", err)
	}

	got, _ := os.ReadFile(targetFile)
	if string(got) != string(patchedContent) {
		t.Fatalf("expected patched content, got %q", string(got))
	}

	// 2. Rollback restores original file
	if _, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_update_jobs",
		Action:  "i",
		New:     map[string]any{"job_type": "hotfix_rollback", "patch_id": "HF-0.1.1-TEST"},
	}, NewReloadQueue()); err != nil {
		t.Fatalf("hotfix_rollback failed: %v", err)
	}

	restored, _ := os.ReadFile(targetFile)
	if string(restored) != "<?php // original v0.1.0\n" {
		t.Fatalf("expected original content restored, got %q", string(restored))
	}

	// 3. Tampered SHA-256 must fail
	badPayload, _ := json.Marshal(patchManifest{
		ID:    "HF-BAD-SHA",
		Files: []patchFileSpec{{TargetPath: "app/Services/Example.php", URL: srv.URL + "/Example.php", SHA256: "0000000000000000000000000000000000000000000000000000000000000000"}},
	})
	if _, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_update_jobs",
		Action:  "i",
		New:     map[string]any{"job_type": "hotfix_apply", "patch_id": "HF-BAD-SHA", "payload_json": string(badPayload)},
	}, NewReloadQueue()); err == nil {
		t.Fatalf("expected SHA-256 mismatch to be rejected")
	}
}
