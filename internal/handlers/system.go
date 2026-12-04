package handlers

import (
	"context"
	"fmt"
	"strings"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
)

type SystemHandler struct {
	runner *execsafe.Runner
	dryRun bool
}

func NewSystemHandler(runner *execsafe.Runner, dryRun bool) *SystemHandler {
	return &SystemHandler{
		runner: runner,
		dryRun: dryRun,
	}
}

func (h *SystemHandler) Tables() []string {
	return []string{"firewall", "cron", "ftp_user", "shell_user", "web_database", "web_database_user"}
}

func (h *SystemHandler) Handle(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	if job.DBTable == "firewall" {
		tcpPorts := strField(job.New, "tcp_port", "")
		if tcpPorts != "" {
			for _, port := range strings.Split(tcpPorts, ",") {
				p := strings.TrimSpace(port)
				if p == "" {
					continue
				}
				if _, err := h.runner.Run(ctx, "ufw", "allow", p+"/tcp"); err != nil {
					return "", err
				}
			}
		}
		return "synchronized UFW firewall rules", nil
	}

	return fmt.Sprintf("processed system table %s (%s)", job.DBTable, job.Action), nil
}
