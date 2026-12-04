package handlers

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
)

var (
	safePortRe     = regexp.MustCompile(`^[0-9]{1,5}(:[0-9]{1,5})?$`)
	safeCronExprRe = regexp.MustCompile(`^[0-9*,/-]{1,32}$`)
)

// SystemHandler provisions Firewall (UFW), Cron jobs, Shell/SSH users, FTP users,
// and local MariaDB/MySQL databases & users.
type SystemHandler struct {
	runner        *execsafe.Runner
	dryRun        bool
	CronDir       string
	WebRootPrefix string
	DBClientBin   string
}

func NewSystemHandler(runner *execsafe.Runner, dryRun bool) *SystemHandler {
	return &SystemHandler{
		runner:        runner,
		dryRun:        dryRun,
		CronDir:       "/etc/cron.d",
		WebRootPrefix: "/var/www",
		DBClientBin:   "mariadb",
	}
}

func (h *SystemHandler) Tables() []string {
	return []string{"firewall", "cron", "ftp_user", "shell_user", "web_database", "web_database_user"}
}

func (h *SystemHandler) Handle(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	switch job.DBTable {
	case "firewall":
		return h.handleFirewall(ctx, job)
	case "cron":
		return h.handleCron(job)
	case "shell_user":
		return h.handleShellUser(ctx, job)
	case "ftp_user":
		return h.handleFTPUser(job, reloads)
	case "web_database":
		return h.handleDatabase(ctx, job)
	case "web_database_user":
		return h.handleDatabaseUser(ctx, job)
	default:
		return fmt.Sprintf("processed system table %s (%s)", job.DBTable, job.Action), nil
	}
}

func (h *SystemHandler) handleFirewall(ctx context.Context, job datalog.Job) (string, error) {
	if job.Action == "d" || !boolField(job.New, "active", true) {
		if _, err := h.runner.Run(ctx, "ufw", "--force", "disable"); err != nil {
			return "", err
		}
		return "disabled UFW firewall", nil
	}

	applied := 0
	for _, proto := range []struct {
		field string
		name  string
	}{
		{"tcp_port", "tcp"},
		{"udp_port", "udp"},
	} {
		raw := strField(job.New, proto.field, "")
		if raw == "" {
			continue
		}
		for _, port := range strings.Split(raw, ",") {
			p := strings.TrimSpace(port)
			if p == "" {
				continue
			}
			if !safePortRe.MatchString(p) {
				return "", fmt.Errorf("firewall handler: invalid %s port %q", proto.name, p)
			}
			if _, err := h.runner.Run(ctx, "ufw", "allow", p+"/"+proto.name); err != nil {
				return "", err
			}
			applied++
		}
	}

	if _, err := h.runner.Run(ctx, "ufw", "--force", "enable"); err != nil {
		return "", err
	}
	if _, err := h.runner.Run(ctx, "ufw", "reload"); err != nil {
		return "", err
	}
	return fmt.Sprintf("synchronized UFW firewall (%d rules)", applied), nil
}

func (h *SystemHandler) handleCron(job datalog.Job) (string, error) {
	src := job.New
	if job.Action == "d" && len(job.Old) > 0 {
		src = job.Old
	}
	cronID := intField(src, "id", job.DatalogID)
	cronFile := filepath.Join(h.CronDir, fmt.Sprintf("rivocp_%d", cronID))

	if job.Action == "d" || !boolField(src, "active", true) {
		if !h.dryRun {
			_ = os.Remove(cronFile)
		}
		return fmt.Sprintf("removed cron file %s", filepath.Base(cronFile)), nil
	}

	minExpr := strField(src, "run_min", "*")
	hourExpr := strField(src, "run_hour", "*")
	mdayExpr := strField(src, "run_mday", "*")
	monthExpr := strField(src, "run_month", "*")
	wdayExpr := strField(src, "run_wday", "*")
	for _, expr := range []string{minExpr, hourExpr, mdayExpr, monthExpr, wdayExpr} {
		if !safeCronExprRe.MatchString(expr) {
			return "", fmt.Errorf("cron handler: invalid schedule expression %q", expr)
		}
	}

	user := strField(src, "username", "www-data")
	if !safeIdentRe.MatchString(user) {
		return "", fmt.Errorf("cron handler: invalid username %q", user)
	}

	cmd := strings.TrimSpace(strField(src, "command", ""))
	if cmd == "" || strings.ContainsAny(cmd, "\r\n\x00") {
		return "", fmt.Errorf("cron handler: invalid command")
	}

	if strings.EqualFold(strField(src, "type", ""), "url") {
		if !strings.HasPrefix(cmd, "https://") && !strings.HasPrefix(cmd, "http://") {
			return "", fmt.Errorf("cron handler: url cron must start with http(s)://")
		}
		cmd = fmt.Sprintf("/usr/bin/curl -sS --max-time 30 %q >/dev/null 2>&1", cmd)
	}

	content := fmt.Sprintf("# Managed by RivoCP Go Agent (rivocpd) — cron #%d\nSHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n%s %s %s %s %s %s %s\n",
		cronID, minExpr, hourExpr, mdayExpr, monthExpr, wdayExpr, user, cmd)

	if !h.dryRun {
		if err := os.MkdirAll(h.CronDir, 0o755); err != nil {
			return "", err
		}
		if err := atomicWriteFile(cronFile, []byte(content), 0o644); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("provisioned cron job %s", filepath.Base(cronFile)), nil
}

func (h *SystemHandler) handleShellUser(ctx context.Context, job datalog.Job) (string, error) {
	src := job.New
	if job.Action == "d" && len(job.Old) > 0 {
		src = job.Old
	}

	username := strings.TrimSpace(strField(src, "username", ""))
	if !safeIdentRe.MatchString(username) {
		return "", fmt.Errorf("shell handler: invalid username %q", username)
	}

	if job.Action == "d" {
		if _, err := h.runner.Run(ctx, "userdel", username); err != nil {
			return "", err
		}
		return fmt.Sprintf("deleted shell user %s", username), nil
	}

	if !boolField(src, "active", true) {
		if _, err := h.runner.Run(ctx, "usermod", "-L", "-s", "/bin/false", username); err != nil {
			return "", err
		}
		return fmt.Sprintf("locked inactive shell user %s", username), nil
	}

	homeDir := filepath.Clean(strField(src, "dir", filepath.Join(h.WebRootPrefix, "clients", "client1", username)))
	cleanPrefix := filepath.Clean(h.WebRootPrefix)
	if !strings.HasPrefix(homeDir, cleanPrefix+string(filepath.Separator)) && homeDir != cleanPrefix {
		return "", fmt.Errorf("shell handler: dir %q escapes prefix %q", homeDir, cleanPrefix)
	}

	group := strField(src, "pgroup", "client1")
	if !safeIdentRe.MatchString(group) {
		group = "client1"
	}

	if _, err := h.runner.Run(ctx, "id", "-u", username); err != nil {
		if _, err := h.runner.Run(ctx, "useradd", "-d", homeDir, "-g", group, "-s", "/bin/bash", username); err != nil {
			return "", err
		}
	} else {
		_, _ = h.runner.Run(ctx, "usermod", "-U", "-s", "/bin/bash", username)
	}

	if strings.EqualFold(strField(src, "chroot", "none"), "jailkit") {
		if _, err := h.runner.Run(ctx, "jk_jailuser", "-m", "-j", homeDir, username); err != nil {
			return "", err
		}
	}

	// Provision ~/.ssh/authorized_keys safely
	rawKeys := strings.TrimSpace(strField(src, "ssh_rsa", ""))
	if rawKeys != "" && !h.dryRun {
		var validKeys []string
		for _, line := range strings.Split(rawKeys, "\n") {
			k := strings.TrimSpace(line)
			if k == "" || strings.ContainsAny(k, "\r\x00") {
				continue
			}
			if strings.HasPrefix(k, "ssh-ed25519 ") || strings.HasPrefix(k, "ssh-rsa ") || strings.HasPrefix(k, "ecdsa-sha2-") {
				validKeys = append(validKeys, k)
			}
		}
		if len(validKeys) > 0 {
			sshDir := filepath.Join(homeDir, ".ssh")
			if err := os.MkdirAll(sshDir, 0o700); err != nil {
				return "", err
			}
			authFile := filepath.Join(sshDir, "authorized_keys")
			if err := atomicWriteFile(authFile, []byte(strings.Join(validKeys, "\n")+"\n"), 0o600); err != nil {
				return "", err
			}
			_, _ = h.runner.Run(ctx, "chown", "-R", username+":"+group, sshDir)
		}
	}

	return fmt.Sprintf("provisioned shell user %s", username), nil
}

func (h *SystemHandler) handleFTPUser(job datalog.Job, reloads *ReloadQueue) (string, error) {
	src := job.New
	if job.Action == "d" && len(job.Old) > 0 {
		src = job.Old
	}
	username := strings.TrimSpace(strField(src, "username", ""))
	if !safeIdentRe.MatchString(username) {
		return "", fmt.Errorf("ftp handler: invalid username %q", username)
	}

	if job.Action != "d" {
		dir := filepath.Clean(strField(src, "dir", ""))
		cleanPrefix := filepath.Clean(h.WebRootPrefix)
		if dir != "" && dir != "." {
			if !strings.HasPrefix(dir, cleanPrefix+string(filepath.Separator)) && dir != cleanPrefix {
				return "", fmt.Errorf("ftp handler: dir %q escapes prefix %q", dir, cleanPrefix)
			}
			if !h.dryRun {
				if err := os.MkdirAll(dir, 0o755); err != nil {
					return "", err
				}
			}
		}
	}

	reloads.Schedule("pure-ftpd-mysql")
	return fmt.Sprintf("synchronized FTP user %s", username), nil
}
