package monitor

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/RivoCP/agent/internal/execsafe"
)

func TestAutoHealerSkipsDisabledUnitsInDryRun(t *testing.T) {
	runner := execsafe.NewRunner(true)
	healer := NewDefaultAutoHealer(runner, slog.Default())
	healed := healer.CheckAndHeal(context.Background(), time.Now())
	if len(healed) != 0 {
		t.Fatalf("expected 0 restarts when dryRun returns empty stdout, got %v", healed)
	}
}
