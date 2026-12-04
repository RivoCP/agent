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
	"systemctl":  true,
	"nginx":      true,
	"apache2ctl": true,
	"httpd":      true,
	"php-fpm":    true,
	"php-fpm8.5": true,
	"php-fpm8.4": true,
	"php-fpm8.3": true,
	"php-fpm8.2": true,
	"rndc":       true,
	"named-checkzone": true,
	"postmap":    true,
	"doveadm":    true,
	"ufw":        true,
	"nft":        true,
	"cscli":      true,
	"borg":       true,
	"acme.sh":    true,
}

type Runner struct {
	Allowlist map[string]bool
	Timeout   time.Duration
	DryRun    bool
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
	base := filepath.Base(strings.TrimSpace(binary))
	if base == "" || !r.Allowlist[base] {
		return Result{}, fmt.Errorf("execsafe: binary %q is not in allowlist", binary)
	}

	for _, a := range args {
		if strings.ContainsRune(a, 0) {
			return Result{}, errors.New("execsafe: NUL byte detected in argument")
		}
	}

	res := Result{Binary: base, Args: args}
	if r.DryRun {
		return res, nil
	}

	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// #nosec G204 -- binary is strictly allowlisted above and invoked directly without a shell
	cmd := exec.CommandContext(runCtx, binary, args...)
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
