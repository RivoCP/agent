package execsafe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// DefaultAllowlist defines the exact system binaries rivocpd is permitted to invoke.
// Commands are NEVER executed through `/bin/sh -c`, eliminating shell-injection classes.
var DefaultAllowlist = map[string]bool{
	"systemctl":       true,
	"nginx":           true,
	"caddy":           true,
	"apache2ctl":      true,
	"httpd":           true,
	"a2ensite":        true,
	"a2dissite":       true,
	"php-fpm":         true,
	"php-fpm8.6":      true,
	"php-fpm8.5":      true,
	"php-fpm8.4":      true,
	"php-fpm8.3":      true,
	"php-fpm8.2":      true,
	"php-fpm8.1":      true,
	"rndc":            true,
	"named-checkzone": true,
	"named-checkconf": true,
	"dnssec-keygen":   true,
	"dnssec-signzone": true,
	"postmap":         true,
	"doveadm":         true,
	"sievec":          true,
	"rspamadm":        true,
	"ufw":             true,
	"nft":             true,
	"cscli":                 true,
	"crowdsec-web-ui-agent": true,
	"restic":          true,
	"rclone":          true,
	"wp":              true,
	"composer":        true,
	"borg":            true,
	"acme.sh":         true,
	"certbot":         true,
	"openssl":         true,
	"useradd":         true,
	"usermod":         true,
	"userdel":         true,
	"groupadd":        true,
	"groupdel":        true,
	"chown":           true,
	"chmod":           true,
	"chattr":          true,
	"id":              true,
	"getent":          true,
	"mariadb":         true,
	"mysql":           true,
	"mariadb-dump":    true,
	"mysqldump":       true,
	"psql":            true,
	"redis-cli":       true,
	"valkey-cli":      true,
	"mongosh":         true,
	"curl":            true,
	"pdnsutil":        true,
	"postqueue":       true,
	"fail2ban-client": true,
	"tar":             true,
	"rsync":           true,
	"df":              true,
	"repquota":        true,
	"apt-get":         true,
	"awstats":         true,
	"goaccess":        true,
	"jk_jailuser":     true,
	"jk_init":         true,
	"jk_update":       true,
	"pure-pw":         true,
	"squid":           true,
	"netplan":         true,
	"htpasswd":        true,
	"lynis":           true,
	"trivy":           true,
	"testssl.sh":      true,
	"rivocp-update":   true,
	"php":             true,
	"python3":         true,
	"sshd":            true,
	"git":             true,
	"fnm":             true,
	"npm":             true,
	"node":            true,
	"docker":          true,
}

type Runner struct {
	Allowlist map[string]bool
	Timeout   time.Duration
	DryRun    bool
	// Recorded captures every allowlisted command invocation (useful for audit logs and unit tests).
	Recorded []Result
}

type Result struct {
	Binary string
	Args   []string
	Stdout string
	Stderr string
}

func NewRunner(dryRun bool) *Runner {
	return &Runner{
		Allowlist: DefaultAllowlist,
		Timeout:   30 * time.Second,
		DryRun:    dryRun,
	}
}

// Run executes an allowlisted binary directly (never via a shell) with strict argument checks and context timeout.
func (r *Runner) Run(ctx context.Context, binary string, args ...string) (Result, error) {
	return r.RunWithTimeout(ctx, r.Timeout, binary, args...)
}

// RunWithTimeout executes an allowlisted binary with a custom timeout (e.g. 5m for security scanners).
func (r *Runner) RunWithTimeout(ctx context.Context, timeout time.Duration, binary string, args ...string) (Result, error) {
	base := filepath.Base(strings.TrimSpace(binary))
	if base == "" || !r.Allowlist[base] {
		return Result{}, fmt.Errorf("execsafe: binary %q is not in allowlist", binary)
	}

	for _, a := range args {
		if strings.ContainsRune(a, 0) {
			return Result{}, errors.New("execsafe: NUL byte detected in argument")
		}
	}

	res := Result{Binary: base, Args: append([]string(nil), args...)}
	r.Recorded = append(r.Recorded, res)
	if r.DryRun {
		return res, nil
	}

	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// #nosec G204 -- binary is strictly allowlisted above and invoked directly without a shell
	cmd := exec.CommandContext(runCtx, binary, args...)
	configureCmd(cmd)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	res.Stdout = stdout.String()
	res.Stderr = stderr.String()
	if err != nil {
		return res, fmt.Errorf("execsafe: %s %v failed: %w (stderr: %s)", base, args, err, strings.TrimSpace(res.Stderr))
	}
	return res, nil
}
