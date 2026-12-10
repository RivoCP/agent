package monitor

import (
	"context"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/RivoCP/agent/internal/execsafe"
)

type Snapshot struct {
	CollectedAt       time.Time      `json:"collected_at"`
	OS                string         `json:"os"`
	OSName            string         `json:"os_name"`
	OSVersion         string         `json:"os_version"`
	Arch              string         `json:"arch"`
	Load1             float64        `json:"load_1"`
	Load5             float64        `json:"load_5"`
	Load15            float64        `json:"load_15"`
	UpDays            int            `json:"up_days"`
	UpHours           int            `json:"up_hours"`
	UpMinutes         int            `json:"up_minutes"`
	MemTotalKB        uint64         `json:"mem_total_kb"`
	MemAvailKB        uint64         `json:"mem_available_kb"`
	MemCachedKB       uint64         `json:"mem_cached_kb"`
	Services          map[string]int `json:"services"`
}

// Collect reads Linux /proc metrics & systemd service states directly with zero shell invocations.
func Collect(ctx context.Context, runner *execsafe.Runner) Snapshot {
	snap := Snapshot{
		CollectedAt: time.Now().UTC(),
		OS:          runtime.GOOS,
		OSName:      runtime.GOOS,
		Arch:        runtime.GOARCH,
		Services: map[string]int{
			"webserver":    0,
			"smtp_server":  0,
			"imap_server":  0,
			"pop3_server":  0,
			"bind_server":  0,
			"mysql_server": 0,
			"ftp_server":   0,
		},
	}

	if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) >= 3 {
			snap.Load1, _ = strconv.ParseFloat(fields[0], 64)
			snap.Load5, _ = strconv.ParseFloat(fields[1], 64)
			snap.Load15, _ = strconv.ParseFloat(fields[2], 64)
		}
	}

	if raw, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) >= 1 {
			if secs, err := strconv.ParseFloat(fields[0], 64); err == nil {
				totalMin := int(secs) / 60
				snap.UpDays = totalMin / (60 * 24)
				snap.UpHours = (totalMin % (60 * 24)) / 60
				snap.UpMinutes = totalMin % 60
			}
		}
	}

	if raw, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "NAME=") {
				snap.OSName = strings.Trim(strings.TrimPrefix(line, "NAME="), "\"\r ")
			} else if strings.HasPrefix(line, "VERSION=") {
				snap.OSVersion = strings.Trim(strings.TrimPrefix(line, "VERSION="), "\"\r ")
			}
		}
	}

	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			val, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				continue
			}
			switch fields[0] {
			case "MemTotal:":
				snap.MemTotalKB = val
			case "MemAvailable:":
				snap.MemAvailKB = val
			case "Cached:":
				snap.MemCachedKB = val
			}
		}
	}

	if runtime.GOOS == "linux" && runner != nil && !runner.DryRun {
		check := func(units ...string) int {
			for _, u := range units {
				if _, err := runner.Run(ctx, "systemctl", "is-active", "--quiet", u); err == nil {
					return 1
				}
			}
			return 0
		}
		snap.Services["webserver"] = check("nginx", "apache2", "httpd", "caddy")
		snap.Services["smtp_server"] = check("postfix")
		dovecot := check("dovecot")
		snap.Services["imap_server"] = dovecot
		snap.Services["pop3_server"] = dovecot
		snap.Services["bind_server"] = check("bind9", "named", "pdns")
		snap.Services["mysql_server"] = check("mariadb", "mysql")
		snap.Services["ftp_server"] = check("pure-ftpd-mysql", "pure-ftpd", "ssh", "sshd")
	}

	return snap
}
