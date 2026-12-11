package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/RivoCP/agent/internal/config"
	"github.com/RivoCP/agent/internal/terminal"
	"github.com/RivoCP/agent/internal/worker"
)

var (
	version = "0.0.3"
	commit  = "local"
)

func main() {
	cfgPath := flag.String("config", "", "Path to JSON config file (optional, env vars override)")
	once := flag.Bool("once", false, "Run one monitoring/provisioning cycle and exit")
	showVersion := flag.Bool("version", false, "Print rivocpd version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("rivocpd %s (%s)\n", version, commit)
		return
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		logger.Error("failed to load configuration", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	w := worker.New(cfg, logger)
	if *once {
		if err := w.RunOnce(ctx); err != nil {
			logger.Error("single cycle failed", "error", err)
			os.Exit(1)
		}
		return
	}

	go terminal.Start(ctx, "127.0.0.1:8095", "/etc/rivocpd/terminal.secret", logger)

	if err := w.Run(ctx); err != nil {
		logger.Error("rivocpd exited with error", "error", err)
		os.Exit(1)
	}
}
