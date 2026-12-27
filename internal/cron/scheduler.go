package cron

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/RivoCP/agent/internal/execsafe"
)

// Task represents a scheduled maintenance job (1:1 replacement for server/lib/classes/cron.d/*).
type Task struct {
	Name     string
	Interval time.Duration
	Run      func(ctx context.Context) error
	lastRun  time.Time
}

// Scheduler executes periodic RivoCP maintenance jobs inside rivocpd without PHP cron.php.
type Scheduler struct {
	runner *execsafe.Runner
	logger *slog.Logger
	tasks  []*Task
}

func NewDefaultScheduler(runner *execsafe.Runner, logger *slog.Logger) *Scheduler {
	s := &Scheduler{runner: runner, logger: logger}
	s.tasks = []*Task{
		{
			Name:     "150-php_version_autodiscovery",
			Interval: 6 * time.Hour,
			Run: func(ctx context.Context) error {
				versions := DiscoverPHPVersions("/etc/php")
				logger.Info("discovered local PHP versions", "versions", versions)
				return nil
			},
		},
		{
			Name:     "500-clean_mailboxes",
			Interval: 24 * time.Hour,
			Run: func(ctx context.Context) error {
				_, err := runner.Run(ctx, "doveadm", "expunge", "-A", "mailbox", "Trash", "savedbefore", "30d")
				return err
			},
		},
		{
			Name:     "600-jailkit_maintenance",
			Interval: 24 * time.Hour,
			Run: func(ctx context.Context) error {
				if _, err := os.Stat("/usr/sbin/jk_update"); err != nil {
					return nil
				}
				if raw, err := os.ReadFile("/etc/jailkit/jk_update.ini"); err != nil || !strings.Contains(string(raw), "[/") {
					return nil
				}
				_, err := runner.Run(ctx, "jk_update", "-a")
				return err
			},
		},
		{
			Name:     "900-letsencrypt_renew",
			Interval: 12 * time.Hour,
			Run: func(ctx context.Context) error {
				// Skip external acme.sh renewal when Caddy Auto-HTTPS is active or acme.sh is not installed.
				if _, err := os.Stat("/etc/caddy/Caddyfile"); err == nil {
					if _, err := runner.Run(ctx, "systemctl", "is-active", "caddy"); err == nil {
						return nil
					}
				}
				if _, err := os.Stat("/root/.acme.sh/acme.sh"); err != nil {
					return nil
				}
				_, err := runner.Run(ctx, "acme.sh", "--cron", "--home", "/root/.acme.sh")
				return err
			},
		},
	}
	return s
}

// Tick runs all tasks whose Interval has elapsed since lastRun.
func (s *Scheduler) Tick(ctx context.Context, now time.Time) int {
	executed := 0
	for _, t := range s.tasks {
		if !t.lastRun.IsZero() && now.Sub(t.lastRun) < t.Interval {
			continue
		}
		if err := t.Run(ctx); err != nil {
			s.logger.Warn("maintenance task failed", "task", t.Name, "error", err)
		} else {
			s.logger.Info("maintenance task completed", "task", t.Name)
		}
		t.lastRun = now
		executed++
	}
	return executed
}

// DiscoverPHPVersions scans /etc/php/*/fpm/pool.d for installed PHP-FPM versions.
func DiscoverPHPVersions(baseDir string) []string {
	entries, err := os.ReadDir(baseDir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := strings.TrimSpace(e.Name())
		if _, err := os.Stat(filepath.Join(baseDir, name, "fpm", "pool.d")); err == nil {
			out = append(out, name)
		}
	}
	return out
}

