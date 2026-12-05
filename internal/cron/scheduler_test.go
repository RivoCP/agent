package cron

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/RivoCP/agent/internal/execsafe"
)

func TestSchedulerTickAndPHPDiscovery(t *testing.T) {
	runner := execsafe.NewRunner(true)
	s := NewDefaultScheduler(runner, slog.Default())

	now := time.Now()
	if n := s.Tick(context.Background(), now); n != 4 {
		t.Fatalf("expected 4 initial tasks executed, got %d", n)
	}
	if n := s.Tick(context.Background(), now.Add(time.Minute)); n != 0 {
		t.Fatalf("expected 0 tasks on immediate second tick, got %d", n)
	}

	phpBase := t.TempDir()
	_ = os.MkdirAll(filepath.Join(phpBase, "8.4", "fpm", "pool.d"), 0o755)
	_ = os.MkdirAll(filepath.Join(phpBase, "8.5", "fpm", "pool.d"), 0o755)
	vers := DiscoverPHPVersions(phpBase)
	if len(vers) != 2 {
		t.Fatalf("expected 2 PHP versions discovered, got %v", vers)
	}
}

