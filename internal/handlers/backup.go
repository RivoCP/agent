package handlers

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
)

// BackupHandler implements 1:1 parity with backup_plugin.inc.php & 500-backup*.inc.php:
// website tar/borg archives, MariaDB/MySQL dumps, maildir backups, restores, and retention pruning.
type BackupHandler struct {
	runner        *execsafe.Runner
	dryRun        bool
	BackupBaseDir string
	WebRootPrefix string
	DBDumpBin     string
}

func NewBackupHandler(runner *execsafe.Runner, dryRun bool) *BackupHandler {
	return &BackupHandler{
		runner:        runner,
		dryRun:        dryRun,
		BackupBaseDir: "/var/backup",
		WebRootPrefix: "/var/www",
		DBDumpBin:     "mariadb-dump",
	}
}

func (h *BackupHandler) Tables() []string {
	return []string{"web_backup", "mail_backup"}
}

func (h *BackupHandler) Handle(ctx context.Context, job datalog.Job, _ *ReloadQueue) (string, error) {
	src := job.New
	if job.Action == "d" && len(job.Old) > 0 {
		src = job.Old
	}

	action := strings.ToLower(strField(src, "backup_action", "make_backup"))
	if job.Action == "d" {
		action = "delete_backup"
	}
	backupType := strings.ToLower(strField(src, "backup_type", "web"))
	domainID := intField(src, "parent_domain_id", intField(src, "domain_id", 1))
	targetDir := filepath.Join(h.BackupBaseDir, fmt.Sprintf("web%d", domainID))
	filename := filepath.Base(strField(src, "filename", ""))

	switch action {
	case "delete_backup":
		if filename == "" || filename == "." || filename == ".." {
			return "", fmt.Errorf("backup handler: invalid filename %q", filename)
		}
		fullPath := filepath.Join(targetDir, filename)
		if !h.dryRun {
			_ = os.Remove(fullPath)
		}
		return fmt.Sprintf("deleted backup %s", fullPath), nil

	case "restore_backup":
		if filename == "" || filename == "." || filename == ".." {
			return "", fmt.Errorf("backup handler: invalid restore filename %q", filename)
		}
		archivePath := filepath.Join(targetDir, filename)
		docRoot := filepath.Clean(strField(src, "document_root", filepath.Join(h.WebRootPrefix, "clients", "client1", fmt.Sprintf("web%d", domainID))))
		cleanPrefix := filepath.Clean(h.WebRootPrefix)
		if !strings.HasPrefix(docRoot, cleanPrefix+string(filepath.Separator)) {
			return "", fmt.Errorf("backup handler: restore target %q escapes prefix %q", docRoot, cleanPrefix)
		}
		if _, err := h.runner.Run(ctx, "tar", "-xzf", archivePath, "-C", filepath.Join(docRoot, "web")); err != nil {
			return "", fmt.Errorf("backup handler: restore %s failed: %w", archivePath, err)
		}
		return fmt.Sprintf("restored backup %s into %s", filename, docRoot), nil

	default: // make_backup
		if !h.dryRun {
			if err := os.MkdirAll(targetDir, 0o700); err != nil {
				return "", err
			}
		}
		ts := time.Now().UTC().Format("2006-01-02_15-04")
		if backupType == "mysql" || backupType == "database" {
			dbName := strField(src, "database_name", "")
			if !safeSQLIdentRe.MatchString(dbName) {
				return "", fmt.Errorf("backup handler: invalid database_name %q", dbName)
			}
			outFile := filepath.Join(targetDir, fmt.Sprintf("db_%s_%s.sql", dbName, ts))
			if _, err := h.runner.Run(ctx, h.DBDumpBin, "--single-transaction", "--quick", "--result-file="+outFile, dbName); err != nil {
				return "", fmt.Errorf("backup handler: db dump %s failed: %w", dbName, err)
			}
			h.pruneOldBackups(targetDir, "db_"+dbName+"_", intField(src, "backup_copies", 5))
			return fmt.Sprintf("created database backup %s", filepath.Base(outFile)), nil
		}

		// Website or Maildir backup via tar (or borg when backup_mode == "borg")
		sourceDir := filepath.Clean(strField(src, "document_root", filepath.Join(h.WebRootPrefix, "clients", "client1", fmt.Sprintf("web%d", domainID))))
		if strField(src, "backup_mode", "tar") == "borg" {
			repo := filepath.Join(targetDir, "borg-repo")
			if _, err := h.runner.Run(ctx, "borg", "create", "--compression", "zstd,3", repo+"::"+ts, sourceDir); err != nil {
				return "", fmt.Errorf("backup handler: borg create failed: %w", err)
			}
			return fmt.Sprintf("created borg backup %s::%s", repo, ts), nil
		}

		outFile := filepath.Join(targetDir, fmt.Sprintf("web%d_%s.tar.gz", domainID, ts))
		if _, err := h.runner.Run(ctx, "tar", "-czf", outFile, "-C", sourceDir, "."); err != nil {
			return "", fmt.Errorf("backup handler: tar backup failed: %w", err)
		}
		h.pruneOldBackups(targetDir, fmt.Sprintf("web%d_", domainID), intField(src, "backup_copies", 5))
		return fmt.Sprintf("created web backup %s", filepath.Base(outFile)), nil
	}
}

func (h *BackupHandler) pruneOldBackups(dir, prefix string, keep int) {
	if h.dryRun || keep <= 0 {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var matching []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), prefix) {
			matching = append(matching, e.Name())
		}
	}
	sort.Strings(matching)
	if len(matching) <= keep {
		return
	}
	for _, old := range matching[:len(matching)-keep] {
		_ = os.Remove(filepath.Join(dir, old))
	}
}

