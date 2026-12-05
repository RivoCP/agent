package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
)

var safePatchIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{3,64}$`)

type patchFileSpec struct {
	TargetPath string `json:"target_path"`
	URL        string `json:"url"`
	SHA256     string `json:"sha256"`
}

type patchManifest struct {
	ID          string          `json:"id"`
	Files       []patchFileSpec `json:"files"`
	PostActions []string        `json:"post_actions"`
}

// UpdaterHandler processes rivo_update_jobs for full updates, SHA-256-verified micro-patches,
// and atomic hotfix rollbacks.
type UpdaterHandler struct {
	runner           *execsafe.Runner
	dryRun           bool
	PanelDir         string
	BackupDir        string
	AllowedURLPrefix string
	HTTPClient       *http.Client
}

func NewUpdaterHandler(runner *execsafe.Runner, dryRun bool) *UpdaterHandler {
	return &UpdaterHandler{
		runner:           runner,
		dryRun:           dryRun,
		PanelDir:         "/usr/local/ispconfig/panel",
		BackupDir:        "/var/backup/rivocp-patches",
		AllowedURLPrefix: "https://raw.githubusercontent.com/RivoCP/",
		HTTPClient:       &http.Client{Timeout: 20 * time.Second},
	}
}

func (h *UpdaterHandler) Tables() []string {
	return []string{"rivo_update_jobs"}
}

func (h *UpdaterHandler) Handle(ctx context.Context, job datalog.Job, _ *ReloadQueue) (string, error) {
	if job.Action == "d" {
		return "update job deleted (no-op)", nil
	}

	jobType := strings.ToLower(strings.TrimSpace(strField(job.New, "job_type", "full_update")))
	switch jobType {
	case "hotfix_apply":
		return h.applyHotfix(ctx, job)
	case "hotfix_rollback":
		return h.rollbackHotfix(ctx, job)
	case "full_update":
		channel := strings.ToLower(strings.TrimSpace(strField(job.New, "channel", "dev")))
		if channel != "stable" && channel != "dev" {
			channel = "dev"
		}
		if _, err := h.runner.Run(ctx, "rivocp-update", "--channel="+channel); err != nil {
			return "", fmt.Errorf("updater: full_update (%s) failed: %w", channel, err)
		}
		return fmt.Sprintf("executed full RivoCP update (channel=%s)", channel), nil
	default:
		return "", fmt.Errorf("updater: unknown job_type %q", jobType)
	}
}

func (h *UpdaterHandler) applyHotfix(ctx context.Context, job datalog.Job) (string, error) {
	rawPayload := strField(job.New, "payload_json", "")
	var manifest patchManifest
	if err := json.Unmarshal([]byte(rawPayload), &manifest); err != nil {
		return "", fmt.Errorf("updater: invalid patch payload_json: %w", err)
	}
	if !safePatchIDRe.MatchString(manifest.ID) {
		return "", fmt.Errorf("updater: invalid patch id %q", manifest.ID)
	}

	cleanPanel := filepath.Clean(h.PanelDir)
	patchBackupDir := filepath.Join(h.BackupDir, manifest.ID)

	applied := 0
	for _, f := range manifest.Files {
		if !strings.HasPrefix(f.URL, h.AllowedURLPrefix) {
			return "", fmt.Errorf("updater: untrusted patch URL %q", f.URL)
		}
		rel := filepath.Clean(strings.ReplaceAll(f.TargetPath, "\\", "/"))
		if rel == "" || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
			return "", fmt.Errorf("updater: unsafe target_path %q", f.TargetPath)
		}
		destPath := filepath.Join(cleanPanel, rel)
		if !strings.HasPrefix(destPath, cleanPanel+string(filepath.Separator)) {
			return "", fmt.Errorf("updater: destination %q escapes panel dir", destPath)
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.URL, nil)
		if err != nil {
			return "", err
		}
		resp, err := h.HTTPClient.Do(req)
		if err != nil {
			return "", fmt.Errorf("updater: download %s failed: %w", f.URL, err)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 5<<20))
		resp.Body.Close()
		if readErr != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return "", fmt.Errorf("updater: download %s returned status %d", f.URL, resp.StatusCode)
		}

		sum := sha256.Sum256(body)
		gotHash := hex.EncodeToString(sum[:])
		if !strings.EqualFold(gotHash, strings.TrimSpace(f.SHA256)) {
			return "", fmt.Errorf("updater: SHA-256 mismatch for %s (got %s, want %s)", f.TargetPath, gotHash, f.SHA256)
		}

		if !h.dryRun {
			// Backup original file for 1-click rollback
			if orig, err := os.ReadFile(destPath); err == nil {
				bakPath := filepath.Join(patchBackupDir, rel)
				if err := os.MkdirAll(filepath.Dir(bakPath), 0o750); err != nil {
					return "", err
				}
				if err := atomicWriteFile(bakPath, orig, 0o640); err != nil {
					return "", err
				}
			}
			if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
				return "", err
			}
			if err := atomicWriteFile(destPath, body, 0o644); err != nil {
				return "", err
			}
		}
		applied++
	}

	for _, act := range manifest.PostActions {
		if act == "filament:optimize" {
			_, _ = h.runner.Run(ctx, "php", filepath.Join(cleanPanel, "artisan"), "filament:optimize", "--no-interaction")
		}
	}

	return fmt.Sprintf("applied hotfix %s (%d file(s) patched)", manifest.ID, applied), nil
}

func (h *UpdaterHandler) rollbackHotfix(ctx context.Context, job datalog.Job) (string, error) {
	patchID := strings.TrimSpace(strField(job.New, "patch_id", ""))
	if !safePatchIDRe.MatchString(patchID) {
		return "", fmt.Errorf("updater: invalid rollback patch_id %q", patchID)
	}

	cleanPanel := filepath.Clean(h.PanelDir)
	patchBackupDir := filepath.Join(h.BackupDir, patchID)
	restored := 0

	if !h.dryRun {
		err := filepath.Walk(patchBackupDir, func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return nil
			}
			rel, relErr := filepath.Rel(patchBackupDir, path)
			if relErr != nil || strings.HasPrefix(rel, "..") {
				return nil
			}
			data, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			destPath := filepath.Join(cleanPanel, rel)
			if err := atomicWriteFile(destPath, data, 0o644); err != nil {
				return err
			}
			restored++
			return nil
		})
		if err != nil {
			return "", fmt.Errorf("updater: rollback %s failed: %w", patchID, err)
		}
	}

	_, _ = h.runner.Run(ctx, "php", filepath.Join(cleanPanel, "artisan"), "filament:optimize", "--no-interaction")
	return fmt.Sprintf("rolled back hotfix %s (%d file(s) restored)", patchID, restored), nil
}
