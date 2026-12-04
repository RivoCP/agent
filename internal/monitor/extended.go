package monitor

import (
	"context"
	"os"
	"runtime"
	"strings"

	"github.com/RivoCP/agent/internal/execsafe"
)

// ExtendedSnapshot aggregates all 100-monitor_*.inc.php telemetry probes in native Go.
type ExtendedSnapshot struct {
	Base          Snapshot `json:"base"`
	KernelVersion string   `json:"kernel_version"`
	CPUModel      string   `json:"cpu_model"`
	CPUCores      int      `json:"cpu_cores"`
	DiskUsage     string   `json:"disk_usage"`
	MailQueue     string   `json:"mail_queue"`
	Fail2ban      string   `json:"fail2ban"`
	RaidState     string   `json:"raid_state"`
	SystemUpdates string   `json:"system_updates"`
	SyslogTail    string   `json:"syslog_tail"`
	MailLogTail   string   `json:"mail_log_tail"`
}

// CollectExtended gathers full node telemetry matching all 100-monitor_*.inc.php modules.
func CollectExtended(ctx context.Context, runner *execsafe.Runner) ExtendedSnapshot {
	ext := ExtendedSnapshot{
		Base:     Collect(ctx, runner),
		CPUCores: runtime.NumCPU(),
	}

	if runtime.GOOS != "linux" {
		ext.KernelVersion = runtime.GOOS + "/" + runtime.GOARCH
		return ext
	}

	if raw, err := os.ReadFile("/proc/version"); err == nil {
		ext.KernelVersion = strings.TrimSpace(string(raw))
	}
	if raw, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "model name") {
				if _, v, ok := strings.Cut(line, ":"); ok {
					ext.CPUModel = strings.TrimSpace(v)
					break
				}
			}
		}
	}
	if raw, err := os.ReadFile("/proc/mdstat"); err == nil {
		ext.RaidState = strings.TrimSpace(string(raw))
	}

	if runner != nil {
		if res, err := runner.Run(ctx, "df", "-P", "-h"); err == nil {
			ext.DiskUsage = strings.TrimSpace(res.Stdout)
		}
		if res, err := runner.Run(ctx, "postqueue", "-p"); err == nil {
			ext.MailQueue = strings.TrimSpace(res.Stdout)
		}
		if res, err := runner.Run(ctx, "fail2ban-client", "status"); err == nil {
			ext.Fail2ban = strings.TrimSpace(res.Stdout)
		}
		if res, err := runner.Run(ctx, "apt-get", "-s", "upgrade"); err == nil {
			ext.SystemUpdates = strings.TrimSpace(res.Stdout)
		}
	}

	ext.SyslogTail = tailFile("/var/log/syslog", 40)
	ext.MailLogTail = tailFile("/var/log/mail.log", 40)
	return ext
}

func tailFile(path string, maxLines int) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return strings.Join(lines, "\n")
}
