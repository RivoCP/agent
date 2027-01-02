package handlers

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"strings"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
)

// Handler processes sys_datalog jobs for one or more RivoCP database tables.
type Handler interface {
	Tables() []string
	Handle(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error)
}

// ReloadQueue deduplicates service reloads across a batch of datalog jobs.
type ReloadQueue struct {
	services map[string]bool
}

func NewReloadQueue() *ReloadQueue {
	return &ReloadQueue{services: make(map[string]bool)}
}

func (q *ReloadQueue) Schedule(service string) {
	q.services[service] = true
}

func (q *ReloadQueue) List() []string {
	out := make([]string, 0, len(q.services))
	for svc := range q.services {
		out = append(out, svc)
	}
	sort.Strings(out)
	return out
}

func (q *ReloadQueue) Flush(ctx context.Context, runner *execsafe.Runner, logger *slog.Logger) error {
	var firstErr error
	for _, svc := range q.List() {
		var err error
		switch svc {
		case "nginx":
			if _, e := runner.Run(ctx, "nginx", "-t"); e != nil {
				err = fmt.Errorf("nginx config test failed: %w", e)
			} else if _, e := runner.Run(ctx, "systemctl", "reload", "nginx"); e != nil {
				err = e
			}
		case "apache2":
			if _, e := runner.Run(ctx, "apache2ctl", "configtest"); e != nil {
				err = fmt.Errorf("apache2 config test failed: %w", e)
			} else if _, e := runner.Run(ctx, "systemctl", "reload", "apache2"); e != nil {
				err = e
			}
		case "caddy":
			if _, e := runner.Run(ctx, "caddy", "validate", "--config", "/etc/caddy/Caddyfile"); e != nil {
				err = fmt.Errorf("caddy config validation failed: %w", e)
			} else if _, e := runner.Run(ctx, "systemctl", "reload", "caddy"); e != nil {
				err = e
			}
		case "bind9":
			// Skip rndc reload gracefully when local BIND9 is not running (e.g. Cloudflare DNS mode)
			if _, e := runner.Run(ctx, "rndc", "reload"); e != nil {
				logger.Warn("skipped bind9 reload (service inactive or Cloudflare DNS mode)", "error", e)
				continue
			}
		default:
			if strings.HasPrefix(svc, "php") && strings.HasSuffix(svc, "-fpm") {
				ver := strings.TrimSuffix(strings.TrimPrefix(svc, "php"), "-fpm")
				bin := "php-fpm" + ver
				if _, e := runner.Run(ctx, bin, "-t"); e != nil {
					err = fmt.Errorf("%s config test failed: %w", bin, e)
				}
			}
			if err == nil {
				if _, e := runner.Run(ctx, "systemctl", "reload", svc); e != nil {
					err = e
				}
			}
		}

		if err != nil {
			logger.Error("service reload failed", "service", svc, "error", err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		logger.Info("reloaded service", "service", svc)
	}
	return firstErr
}

// Registry maps sys_datalog table names to modular Go handlers.
type Registry struct {
	byTable map[string]Handler
	runner  *execsafe.Runner
	logger  *slog.Logger
}

func NewDefaultRegistry(runner *execsafe.Runner, logger *slog.Logger, dryRun bool) *Registry {
	reg := &Registry{
		byTable: make(map[string]Handler),
		runner:  runner,
		logger:  logger,
	}
	reg.Register(NewWebHandler(runner, dryRun))
	reg.Register(NewWebFolderHandler(runner, dryRun))
	reg.Register(NewBackupHandler(runner, dryRun))
	reg.Register(NewDNSHandler(runner, dryRun))
	reg.Register(NewMailHandler(runner, dryRun))
	reg.Register(NewSystemHandler(runner, dryRun))
	reg.Register(NewExtraHandler(runner, dryRun))
	reg.Register(NewSecurityAuditHandler(runner, dryRun))
	reg.Register(NewUpdaterHandler(runner, dryRun))
	reg.Register(NewFileManagerHandler(runner, dryRun))
	reg.Register(NewNodeAppHandler(runner, dryRun))
	reg.Register(NewDockerHandler(runner, dryRun))
	reg.Register(NewDatabaseOpsHandler(runner, dryRun))
	reg.Register(NewEnterpriseOpsHandler(runner, dryRun))
	reg.Register(NewWebMailSuiteHandler(runner, dryRun))
	reg.Register(NewCrowdSecHandler(runner, dryRun))
	return reg
}

func (r *Registry) Register(h Handler) {
	for _, tbl := range h.Tables() {
		r.byTable[tbl] = h
	}
}

func (r *Registry) Dispatch(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	h, ok := r.byTable[job.DBTable]
	if !ok {
		return fmt.Sprintf("no Go handler registered for table %s (skipped)", job.DBTable), nil
	}
	return h.Handle(ctx, job, reloads)
}

func strField(m map[string]any, key, fallback string) string {
	if m == nil {
		return fallback
	}
	if v, ok := m[key]; ok && v != nil {
		switch tv := v.(type) {
		case string:
			if tv != "" {
				return tv
			}
		case int:
			return strconv.Itoa(tv)
		case int64:
			return strconv.FormatInt(tv, 10)
		case float64:
			return strconv.FormatInt(int64(tv), 10)
		}
	}
	return fallback
}

func boolField(m map[string]any, key string, fallback bool) bool {
	if m == nil {
		return fallback
	}
	v, ok := m[key]
	if !ok || v == nil {
		return fallback
	}
	switch tv := v.(type) {
	case bool:
		return tv
	case string:
		switch strings.ToLower(strings.TrimSpace(tv)) {
		case "y", "yes", "1", "true", "on":
			return true
		case "n", "no", "0", "false", "off":
			return false
		}
	case int:
		return tv != 0
	case float64:
		return tv != 0
	}
	return fallback
}

func intField(m map[string]any, key string, fallback int) int {
	if m == nil {
		return fallback
	}
	v, ok := m[key]
	if !ok || v == nil {
		return fallback
	}
	switch tv := v.(type) {
	case int:
		return tv
	case int64:
		return int(tv)
	case float64:
		return int(tv)
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(tv)); err == nil {
			return n
		}
	}
	return fallback
}
