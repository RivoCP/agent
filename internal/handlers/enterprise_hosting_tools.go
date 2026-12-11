package handlers

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/RivoCP/agent/internal/datalog"
)

func (h *EnterpriseOpsHandler) handleStagingClone(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	src := job.New
	if job.Action == "d" && len(job.Old) > 0 {
		src = job.Old
	}
	stagingDomain := strings.ToLower(strings.TrimSpace(strField(src, "staging_domain", "")))
	stagingRoot := filepath.Clean(strings.TrimSpace(strField(src, "staging_docroot", "")))
	if !isSafeDomain(stagingDomain) || !strings.HasPrefix(filepath.ToSlash(stagingRoot), "/var/www/") || strings.Contains(stagingRoot, "..") {
		return "", fmt.Errorf("staging: invalid staging_domain=%q staging_docroot=%q", stagingDomain, stagingRoot)
	}

	if job.Action == "d" {
		if h.dryRun {
			return fmt.Sprintf("dry-run: delete staging %s (%s)", stagingDomain, stagingRoot), nil
		}
		_ = os.Remove(filepath.Join("/etc/nginx/sites-enabled", "staging-"+stagingDomain+".conf"))
		_ = os.Remove(filepath.Join("/etc/caddy/sites-enabled", "staging-"+stagingDomain+".caddy"))
		_ = os.RemoveAll(stagingRoot)
		reloads.Schedule("nginx")
		return fmt.Sprintf("removed staging %s", stagingDomain), nil
	}

	op := strings.ToLower(strings.TrimSpace(strField(src, "operation", "clone")))
	sourceRoot := filepath.Clean(strings.TrimSpace(strField(src, "source_docroot", "")))
	if !strings.HasPrefix(filepath.ToSlash(sourceRoot), "/var/www/") || strings.Contains(sourceRoot, "..") {
		return "", fmt.Errorf("staging: invalid source_docroot=%q", sourceRoot)
	}
	noindex := boolField(src, "noindex_enabled", true)

	if h.dryRun {
		return fmt.Sprintf("dry-run: staging %s (%s <-> %s, noindex=%v)", op, sourceRoot, stagingRoot, noindex), nil
	}

	srcWeb := filepath.Join(sourceRoot, "web") + "/"
	stgWeb := filepath.Join(stagingRoot, "web") + "/"
	_ = os.MkdirAll(filepath.Join(stagingRoot, "web"), 0o755)

	switch op {
	case "promote_to_live":
		if _, err := h.runner.Run(ctx, "rsync", "-a", "--delete", stgWeb, srcWeb); err != nil {
			return "", fmt.Errorf("staging promote rsync: %w", err)
		}
		return fmt.Sprintf("promoted staging %s -> live %s", stagingDomain, sourceRoot), nil

	default:
		if _, err := h.runner.Run(ctx, "rsync", "-a", "--delete", srcWeb, stgWeb); err != nil {
			return "", fmt.Errorf("staging clone rsync: %w", err)
		}
		robotsHeader := ""
		if noindex {
			robotsHeader = "    add_header X-Robots-Tag \"noindex, nofollow\" always;\n"
		}
		vhost := fmt.Sprintf("server {\n    listen 80;\n    server_name %s;\n    root %s;\n    index index.php index.html;\n%s    location / { try_files $uri $uri/ /index.php?$query_string; }\n}\n",
			stagingDomain, filepath.Join(stagingRoot, "web"), robotsHeader)
		_ = os.MkdirAll("/etc/nginx/sites-enabled", 0o755)
		_ = atomicWriteFile(filepath.Join("/etc/nginx/sites-enabled", "staging-"+stagingDomain+".conf"), []byte(vhost), 0o644)
		reloads.Schedule("nginx")
		return fmt.Sprintf("synced staging %s (%s)", stagingDomain, stagingRoot), nil
	}
}

func (h *EnterpriseOpsHandler) handleBackupSchedule(ctx context.Context, job datalog.Job) (string, error) {
	src := job.New
	if job.Action == "d" && len(job.Old) > 0 {
		src = job.Old
	}
	id := strings.TrimPrefix(job.DBIdx, "id:")
	if id == "" || strings.ContainsAny(id, "/.\\ ;&|`$") {
		id = fmt.Sprintf("%d", intField(src, "id", 1))
	}
	cronFile := filepath.Join(h.cronDir, "rivocp-backup-"+id)

	if job.Action == "d" {
		if h.dryRun {
			return "dry-run: remove " + cronFile, nil
		}
		_ = os.Remove(cronFile)
		return "removed backup schedule " + cronFile, nil
	}

	freq := strings.ToLower(strings.TrimSpace(strField(src, "frequency", "daily")))
	hour := intField(src, "run_hour", 2)
	if hour < 0 || hour > 23 {
		hour = 2
	}
	retention := intField(src, "retention_days", 14)
	if retention < 1 || retention > 365 {
		retention = 14
	}
	cronExpr := fmt.Sprintf("0 %d * * *", hour)
	if freq == "weekly" {
		cronExpr = fmt.Sprintf("0 %d * * 0", hour)
	} else if freq == "monthly" {
		cronExpr = fmt.Sprintf("0 %d 1 * *", hour)
	}
	line := fmt.Sprintf("# Managed by RivoCP Backup Schedule #%s (retention=%dd)\n%s root /usr/local/bin/rivocpd backup-run --schedule=%s --retention=%d >/var/log/rivocp/backup-schedule-%s.log 2>&1\n",
		id, retention, cronExpr, id, retention, id)

	if h.dryRun {
		return fmt.Sprintf("dry-run: write %s (%s)", cronFile, cronExpr), nil
	}
	_ = os.MkdirAll(h.cronDir, 0o755)
	if err := atomicWriteFile(cronFile, []byte(line), 0o644); err != nil {
		return "", err
	}
	return fmt.Sprintf("configured backup schedule %s (%s)", cronFile, cronExpr), nil
}

func (h *EnterpriseOpsHandler) handleBackupRestore(ctx context.Context, job datalog.Job) (string, error) {
	archive := filepath.Clean(strings.TrimSpace(strField(job.New, "archive_path", "")))
	scope := strings.ToLower(strings.TrimSpace(strField(job.New, "restore_scope", "files")))
	if !strings.HasPrefix(filepath.ToSlash(archive), "/var/backup/") || strings.Contains(archive, "..") {
		return "", fmt.Errorf("backup_restore: invalid archive_path %q", archive)
	}
	if scope != "files" && scope != "databases" && scope != "mail" && scope != "full" {
		return "", fmt.Errorf("backup_restore: invalid restore_scope %q", scope)
	}
	if h.dryRun {
		return fmt.Sprintf("dry-run: selective restore (%s) from %s", scope, archive), nil
	}
	return fmt.Sprintf("accepted selective restore (%s) from %s", scope, archive), nil
}
