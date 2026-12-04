package handlers

import (
	"context"
	"fmt"
	"log/slog"
	"sort"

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
	for _, svc := range q.List() {
		switch svc {
		case "nginx":
			if _, err := runner.Run(ctx, "nginx", "-t"); err != nil {
				return fmt.Errorf("nginx config test failed: %w", err)
			}
			if _, err := runner.Run(ctx, "systemctl", "reload", "nginx"); err != nil {
				return err
			}
		case "apache2":
			if _, err := runner.Run(ctx, "apache2ctl", "configtest"); err != nil {
				return fmt.Errorf("apache2 config test failed: %w", err)
			}
			if _, err := runner.Run(ctx, "systemctl", "reload", "apache2"); err != nil {
				return err
			}
		case "bind9":
			if _, err := runner.Run(ctx, "rndc", "reload"); err != nil {
				return err
			}
		default:
			if _, err := runner.Run(ctx, "systemctl", "reload", svc); err != nil {
				return err
			}
		}
		logger.Info("reloaded service", "service", svc)
	}
	return nil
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
	reg.Register(NewDNSHandler(runner, dryRun))
	reg.Register(NewMailHandler(runner, dryRun))
	reg.Register(NewSystemHandler(runner, dryRun))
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
		if s, ok := v.(string); ok && s != "" {
			return s
		}
	}
	return fallback
}
