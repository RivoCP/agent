package worker

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/RivoCP/agent/internal/config"
	"github.com/RivoCP/agent/internal/cron"
	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
	"github.com/RivoCP/agent/internal/handlers"
	"github.com/RivoCP/agent/internal/monitor"
)

const defaultAsyncWorkers = 3

// asyncTables lists long-running datalog tables that execute in parallel
// inside the bounded background goroutine pool so they never block fast
// website/mail/DNS configuration changes.
var asyncTables = map[string]bool{
	"rivo_security_audits":   true,
	"rivo_update_jobs":       true,
	"rivo_server_operations": true,
	"web_backup":             true,
	"mail_backup":            true,
	"rivo_docker_stacks":     true,
}

type Worker struct {
	cfg           config.Config
	runner        *execsafe.Runner
	client        *datalog.Client
	registry      *handlers.Registry
	scheduler     *cron.Scheduler
	healer        *monitor.AutoHealer
	logger        *slog.Logger
	mu            sync.Mutex
	lastDatalogID int
	inFlight      map[int]bool
	asyncSem      chan struct{}
	asyncWG       sync.WaitGroup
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
		inFlight:  make(map[int]bool),
		asyncSem:  make(chan struct{}, defaultAsyncWorkers),
	}
}

// IsAsyncTable reports whether a datalog table is dispatched to the parallel background pool.
func IsAsyncTable(table string) bool {
	return asyncTables[table]
}

// WaitAsync blocks until all in-flight background goroutines finish.
func (w *Worker) WaitAsync() {
	w.asyncWG.Wait()
}

// RunOnce executes a single monitoring + 2-lane sys_datalog provisioning tick.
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
	w.mu.Lock()
	afterID := w.lastDatalogID
	w.mu.Unlock()

	resp, err := w.client.FetchJobs(ctx, w.cfg.ServerID, afterID)
	if err != nil {
		return err
	}
	if len(resp.Jobs) == 0 {
		return nil
	}

	return w.processBatch(ctx, resp.Jobs)
}

func (w *Worker) processBatch(ctx context.Context, jobs []datalog.Job) error {
	reloads := handlers.NewReloadQueue()

	for _, job := range jobs {
		if IsAsyncTable(job.DBTable) {
			w.dispatchAsync(ctx, job)
			continue
		}

		// Fast Lane: strict sequential ordering for config-dependent tables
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
		w.advanceDatalogID(job.DatalogID)
	}

	// 3. Flush deduplicated service reloads for the fast-lane batch
	return reloads.Flush(ctx, w.runner, w.logger)
}

func (w *Worker) dispatchAsync(ctx context.Context, job datalog.Job) {
	w.mu.Lock()
	if w.inFlight[job.DatalogID] {
		w.mu.Unlock()
		return
	}
	w.inFlight[job.DatalogID] = true
	if job.DatalogID > w.lastDatalogID {
		w.lastDatalogID = job.DatalogID
	}
	w.mu.Unlock()

	w.asyncWG.Add(1)
	go func(j datalog.Job) {
		defer w.asyncWG.Done()
		defer func() {
			w.mu.Lock()
			delete(w.inFlight, j.DatalogID)
			w.mu.Unlock()
		}()

		select {
		case w.asyncSem <- struct{}{}:
			defer func() { <-w.asyncSem }()
		case <-ctx.Done():
			return
		}

		w.logger.Info("starting async background job", "datalog_id", j.DatalogID, "table", j.DBTable)
		asyncReloads := handlers.NewReloadQueue()
		msg, err := w.registry.Dispatch(ctx, j, asyncReloads)
		status := "ok"
		if err != nil {
			status = "error"
			msg = err.Error()
			w.logger.Error("async job failed", "datalog_id", j.DatalogID, "table", j.DBTable, "error", err)
		} else {
			if flushErr := asyncReloads.Flush(ctx, w.runner, w.logger); flushErr != nil {
				w.logger.Warn("async job reload warning", "datalog_id", j.DatalogID, "error", flushErr)
			}
			w.logger.Info("async job completed", "datalog_id", j.DatalogID, "table", j.DBTable, "msg", msg)
		}
		if ackErr := w.client.AckJob(ctx, w.cfg.ServerID, j.DatalogID, status, msg); ackErr != nil {
			w.logger.Error("failed to acknowledge async job", "datalog_id", j.DatalogID, "error", ackErr)
		}
	}(job)
}

func (w *Worker) advanceDatalogID(id int) {
	w.mu.Lock()
	if id > w.lastDatalogID {
		w.lastDatalogID = id
	}
	w.mu.Unlock()
}

// Run starts the realtime polling & monitoring loop until ctx is canceled.
func (w *Worker) Run(ctx context.Context) error {
	w.logger.Info("starting rivocpd realtime agent (2-lane parallel worker pool)",
		"server_id", w.cfg.ServerID,
		"node", w.cfg.NodeName,
		"poll_interval", w.cfg.PollInterval.String(),
		"monitor_interval", w.cfg.MonitorInterval.String(),
		"async_workers", cap(w.asyncSem),
	)

	if err := w.RunOnce(ctx); err != nil {
		w.logger.Error("initial tick failed", "error", err)
	}

	pollTicker := time.NewTicker(w.cfg.PollInterval)
	defer pollTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			w.logger.Info("rivocpd shutting down cleanly, waiting for async jobs")
			w.WaitAsync()
			return nil
		case <-pollTicker.C:
			if err := w.RunOnce(ctx); err != nil {
				w.logger.Error("worker tick failed", "error", err)
			}
		}
	}
}
