package worker

import (
	"context"
	"log/slog"
	"time"

	"github.com/RivoCP/agent/internal/config"
	"github.com/RivoCP/agent/internal/cron"
	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
	"github.com/RivoCP/agent/internal/handlers"
	"github.com/RivoCP/agent/internal/monitor"
)

type Worker struct {
	cfg           config.Config
	runner        *execsafe.Runner
	client        *datalog.Client
	registry      *handlers.Registry
	scheduler     *cron.Scheduler
	healer        *monitor.AutoHealer
	logger        *slog.Logger
	lastDatalogID int
}

func New(cfg config.Config, logger *slog.Logger) *Worker {
	runner := execsafe.NewRunner(cfg.DryRun)
	return &Worker{
		cfg:       cfg,
		runner:    runner,
		client:    datalog.NewClient(cfg.PanelAPIURL, cfg.PanelAPIToken),
		registry:  handlers.NewDefaultRegistry(runner, logger, cfg.DryRun),
		scheduler: cron.NewDefaultScheduler(runner, logger),
		healer:    monitor.NewDefaultAutoHealer(runner, logger),
		logger:    logger,
	}
}

// RunOnce executes a single monitoring + sys_datalog provisioning tick.
func (w *Worker) RunOnce(ctx context.Context) error {
	snap := monitor.Collect(ctx, w.runner)
	w.logger.Info("rivocpd heartbeat",
		"server_id", w.cfg.ServerID,
		"node", w.cfg.NodeName,
		"os", snap.OSName,
		"load1", snap.Load1,
		"mem_total_kb", snap.MemTotalKB,
		"dry_run", w.cfg.DryRun,
	)

	// 0. Run due native Go maintenance cron tasks & service auto-heal (replaces PHP cron.php & Monit)
	if w.scheduler != nil {
		w.scheduler.Tick(ctx, time.Now())
	}
	if w.healer != nil && !w.cfg.DryRun {
		w.healer.CheckAndHeal(ctx, time.Now())
	}

	// Skip remote Panel API calls if no token is configured (local standalone smoke mode)
	if w.cfg.PanelAPIToken == "" {
		return nil
	}

	// 1. Push live /proc + systemd telemetry to Panel /api/v1/agent/monitor
	if err := w.client.PushMonitor(ctx, datalog.MonitorPayload{
		ServerID:          w.cfg.ServerID,
		Load1:             snap.Load1,
		Load5:             snap.Load5,
		Load15:            snap.Load15,
		UpDays:            snap.UpDays,
		UpHours:           snap.UpHours,
		UpMinutes:         snap.UpMinutes,
		OSName:            snap.OSName,
		OSVersion:         snap.OSVersion,
		MemTotalBytes:     snap.MemTotalKB * 1024,
		MemAvailableBytes: snap.MemAvailKB * 1024,
		MemCachedBytes:    snap.MemCachedKB * 1024,
		Services:          snap.Services,
	}); err != nil {
		w.logger.Warn("failed to push monitor telemetry", "error", err)
	}

	// 2. Poll pending sys_datalog jobs from Panel /api/v1/agent/jobs
	resp, err := w.client.FetchJobs(ctx, w.cfg.ServerID, w.lastDatalogID)
	if err != nil {
		return err
	}
	if len(resp.Jobs) == 0 {
		return nil
	}

	reloads := handlers.NewReloadQueue()
	for _, job := range resp.Jobs {
		msg, err := w.registry.Dispatch(ctx, job, reloads)
		status := "ok"
		if err != nil {
			status = "error"
			msg = err.Error()
			w.logger.Error("datalog job failed", "datalog_id", job.DatalogID, "table", job.DBTable, "error", err)
		} else {
			w.logger.Info("datalog job processed", "datalog_id", job.DatalogID, "table", job.DBTable, "msg", msg)
		}
		if ackErr := w.client.AckJob(ctx, w.cfg.ServerID, job.DatalogID, status, msg); ackErr != nil {
			w.logger.Error("failed to acknowledge job", "datalog_id", job.DatalogID, "error", ackErr)
		}
		if job.DatalogID > w.lastDatalogID {
			w.lastDatalogID = job.DatalogID
		}
	}

	// 3. Flush deduplicated service reloads (nginx -t, apache2ctl configtest, rndc reload, etc.)
	return reloads.Flush(ctx, w.runner, w.logger)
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
