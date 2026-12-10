package monitor

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/RivoCP/agent/internal/execsafe"
)

// AutoHealer replaces legacy Monit by automatically restarting crashed systemd services
// with a per-service cooldown to prevent restart storms.
type AutoHealer struct {
	runner   *execsafe.Runner
	logger   *slog.Logger
	units    []string
	cooldown time.Duration
	lastHeal map[string]time.Time
}

func NewDefaultAutoHealer(runner *execsafe.Runner, logger *slog.Logger) *AutoHealer {
	return &AutoHealer{
		runner:   runner,
		logger:   logger,
		units:    []string{"nginx", "apache2", "caddy", "mariadb", "postfix", "dovecot", "rspamd", "bind9", "pure-ftpd-mysql", "crowdsec"},
		cooldown: 2 * time.Minute,
		lastHeal: make(map[string]time.Time),
	}
}

// CheckAndHeal inspects enabled units and restarts any unit that has crashed.
// Returns the list of units that were restarted in this pass.
func (a *AutoHealer) CheckAndHeal(ctx context.Context, now time.Time) []string {
	var healed []string
	for _, unit := range a.units {
		if last, ok := a.lastHeal[unit]; ok && now.Sub(last) < a.cooldown {
			continue
		}
		// Only heal services that are explicitly enabled on this node
		enabledRes, err := a.runner.Run(ctx, "systemctl", "is-enabled", unit)
		if err != nil || !strings.Contains(strings.TrimSpace(enabledRes.Stdout), "enabled") {
			continue
		}
		activeRes, err := a.runner.Run(ctx, "systemctl", "is-active", unit)
		if err == nil && strings.TrimSpace(activeRes.Stdout) == "active" {
			continue
		}

		a.logger.Warn("service down — attempting native auto-heal restart", "unit", unit)
		if _, err := a.runner.Run(ctx, "systemctl", "restart", unit); err != nil {
			a.logger.Error("auto-heal restart failed", "unit", unit, "error", err)
		} else {
			a.logger.Info("auto-heal restarted service", "unit", unit)
			healed = append(healed, unit)
		}
		a.lastHeal[unit] = now
	}
	return healed
}
