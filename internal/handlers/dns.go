package handlers

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
)

type DNSHandler struct {
	runner   *execsafe.Runner
	dryRun   bool
	ZonesDir string
}

func NewDNSHandler(runner *execsafe.Runner, dryRun bool) *DNSHandler {
	return &DNSHandler{
		runner:   runner,
		dryRun:   dryRun,
		ZonesDir: "/etc/bind",
	}
}

func (h *DNSHandler) Tables() []string {
	return []string{"dns_soa", "dns_rr"}
}

func (h *DNSHandler) Handle(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	origin := strings.TrimSuffix(strField(job.New, "origin", strField(job.Old, "origin", "")), ".")
	if origin == "" || strings.ContainsAny(origin, "/\\ \t\n\r") {
		reloads.Schedule("bind9")
		return "scheduled BIND9 zone reload for " + job.DBTable, nil
	}

	zoneFile := filepath.Join(h.ZonesDir, "pri."+origin)
	if job.Action == "d" && job.DBTable == "dns_soa" {
		if !h.dryRun {
			_ = os.Remove(zoneFile)
		}
		reloads.Schedule("bind9")
		return fmt.Sprintf("removed DNS zone %s", origin), nil
	}

	ns := strField(job.New, "ns", "ns1."+origin+".")
	mbox := strField(job.New, "mbox", "hostmaster."+origin+".")
	content := fmt.Sprintf("$TTL 3600\n@ IN SOA %s %s (\n    2026120401 ; serial\n    7200       ; refresh\n    540        ; retry\n    604800     ; expire\n    3600 )     ; minimum\n@ IN NS %s\n", ns, mbox, ns)

	if !h.dryRun {
		if err := os.MkdirAll(h.ZonesDir, 0o755); err != nil {
			return "", err
		}
		tmp := zoneFile + ".tmp"
		if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
			return "", err
		}
		if _, err := h.runner.Run(ctx, "named-checkzone", origin, tmp); err != nil {
			_ = os.Remove(tmp)
			return "", fmt.Errorf("named-checkzone failed for %s: %w", origin, err)
		}
		if err := os.Rename(tmp, zoneFile); err != nil {
			return "", err
		}
	}

	reloads.Schedule("bind9")
	return fmt.Sprintf("validated and wrote DNS zone %s", origin), nil
}
