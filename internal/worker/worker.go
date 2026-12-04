package worker

import (
	"context"
	"log/slog"
	"time"

	"github.com/RivoCP/agent/internal/config"
	"github.com/RivoCP/agent/internal/execsafe"
	"github.com/RivoCP/agent/internal/monitor"
)

type Worker struct {
	cfg    config.Config
	runner *execsafe.Runner
	logger *slog.Logger
}

func New(cfg config.Config, logger *slog.Logger) *Worker {
	return &Worker{
		cfg:    cfg,
		runner: execsafe.NewRunner(cfg.DryRun),
		logger: logger,
	}
}

// RunOnce executes a single monitoring + provisioning tick.
func (w *Worker) RunOnce(ctx context.Context) error {
	snap := monitor.Collect()
	w.logger.Info("rivocpd heartbeat",
		"server_id", w.cfg.ServerID,
		"node", w.cfg.NodeName,
		"os", snap.OS,
		"load1", snap.Load1,
		"mem_total_kb", snap.MemTotalKB,
		"dry_run", w.cfg.DryRun,
	)
	return nil
}

// Run starts the realtime polling & monitoring loop until ctx is canceled.
func (w *Worker) Run(ctx context.Context) error {
	w.logger.Info("starting rivocpd realtime agent",
		"server_id", w.cfg.ServerID,
		"node", w.cfg.NodeName,
		"poll_interval", w.cfg.PollInterval.String(),
		"monitor_interval", w.cfg.MonitorInterval.String(),
	)

	if err := w.RunOnce(ctx); err != nil {
		w.logger.Error("initial tick failed", "error", err)
	}

	pollTicker := time.NewTicker(w.cfg.PollInterval)
	defer pollTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			w.logger.Info("rivocpd shutting down cleanly")
			return nil
		case <-pollTicker.C:
			if err := w.RunOnce(ctx); err != nil {
				w.logger.Error("worker tick failed", "error", err)
			}
		}
	}
}
