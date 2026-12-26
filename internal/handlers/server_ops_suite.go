package handlers

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/RivoCP/agent/internal/datalog"
)

var (
	allowedPHPVersions  = map[string]bool{"8.1": true, "8.2": true, "8.3": true, "8.4": true, "8.5": true, "8.6": true}
	disallowedPHPExts   = map[string]bool{"fpm": true, "cli": true, "cgi": true, "common": true, "dev": true, "phpdbg": true, "embed": true, "dbg": true, "all-dev": true}
	rePHPExtName        = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	rePortSpec     = regexp.MustCompile(`^\d{1,5}(:\d{1,5})?$`)
	reCIDROrIP     = regexp.MustCompile(`^[0-9a-fA-F.:/]{3,45}$`)
	reSSHPubKey    = regexp.MustCompile(`^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256)\s+[A-Za-z0-9+/=]+(\s+[^\r\n]{1,120})?$`)
	rePyEntrypoint = regexp.MustCompile(`^[a-zA-Z0-9_.-]+:[a-zA-Z0-9_]+$`)
	reIniValue     = regexp.MustCompile(`^[a-zA-Z0-9_,.-]{0,256}$`)
)

func (h *EnterpriseOpsHandler) handlePhpOps(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	op := strings.ToLower(strings.TrimSpace(strField(job.New, "operation", "")))
	ver := strings.TrimSpace(strField(job.New, "php_version", ""))
	if !allowedPHPVersions[ver] {
		return "", fmt.Errorf("php_ops: unsupported php_version %q", ver)
	}
	fpmUnit := fmt.Sprintf("php%s-fpm", ver)

	switch op {
	case "php_ext_install", "php_ext_remove":
		ext := strings.ToLower(strings.TrimSpace(strField(job.New, "extension", "")))
		if !rePHPExtName.MatchString(ext) || disallowedPHPExts[ext] || strings.HasSuffix(ext, "-dev") || strings.HasSuffix(ext, "-dbgsym") {
			return "", fmt.Errorf("php_ops: disallowed extension %q", ext)
		}
		pkg := fmt.Sprintf("php%s-%s", ver, ext)
		if h.dryRun {
			reloads.Schedule(fpmUnit)
			return fmt.Sprintf("dry-run: %s %s", op, pkg), nil
		}
		if op == "php_ext_install" {
			_, _ = h.runner.Run(ctx, "apt-get", "update", "-qq")
			if _, err := h.runner.Run(ctx, "apt-get", "install", "-y", "-qq", pkg); err != nil {
				return "", err
			}
		} else {
			if _, err := h.runner.Run(ctx, "apt-get", "remove", "-y", "-qq", pkg); err != nil {
				return "", err
			}
		}
		reloads.Schedule(fpmUnit)
		return fmt.Sprintf("%s %s completed", op, pkg), nil

	case "php_ini_update":
		mem := strings.TrimSpace(strField(job.New, "memory_limit", "256M"))
		up := strings.TrimSpace(strField(job.New, "upload_max_filesize", "64M"))
		post := strings.TrimSpace(strField(job.New, "post_max_size", "64M"))
		execTime := strings.TrimSpace(strField(job.New, "max_execution_time", "120"))
		inputTime := strings.TrimSpace(strField(job.New, "max_input_time", "60"))
		maxVars := strings.TrimSpace(strField(job.New, "max_input_vars", "3000"))
		maxUploads := strings.TrimSpace(strField(job.New, "max_file_uploads", "20"))
		tz := strings.TrimSpace(strField(job.New, "date_timezone", "UTC"))
		dispErr := strings.TrimSpace(strField(job.New, "display_errors", "Off"))
		opEnable := strings.TrimSpace(strField(job.New, "opcache_enable", "1"))
		opMem := strings.TrimSpace(strField(job.New, "opcache_memory", "128"))
		opMaxFiles := strings.TrimSpace(strField(job.New, "opcache_max_files", "10000"))
		opReval := strings.TrimSpace(strField(job.New, "opcache_revalidate_freq", "2"))
		disableFn := strings.TrimSpace(strField(job.New, "disable_functions", ""))
		for _, v := range []string{mem, up, post, execTime, inputTime, maxVars, maxUploads, dispErr, opEnable, opMem, opMaxFiles, opReval, disableFn} {
			if !reIniValue.MatchString(v) {
				return "", fmt.Errorf("php_ops: unsafe ini value %q", v)
			}
		}
		if tz == "" || strings.ContainsAny(tz, "\r\n ;'\"") {
			tz = "UTC"
		}
		iniPath := fmt.Sprintf("/etc/php/%s/fpm/conf.d/99-rivocp-custom.ini", ver)
		content := fmt.Sprintf(
			"; Managed by RivoCP Go Agent (rivocpd)\nmemory_limit = %s\nupload_max_filesize = %s\npost_max_size = %s\nmax_execution_time = %s\nmax_input_time = %s\nmax_input_vars = %s\nmax_file_uploads = %s\ndate.timezone = %s\ndisplay_errors = %s\nopcache.enable = %s\nopcache.memory_consumption = %s\nopcache.max_accelerated_files = %s\nopcache.revalidate_freq = %s\ndisable_functions = %s\n",
			mem, up, post, execTime, inputTime, maxVars, maxUploads, tz, dispErr, opEnable, opMem, opMaxFiles, opReval, disableFn,
		)
		if h.dryRun {
			reloads.Schedule(fpmUnit)
			return fmt.Sprintf("dry-run: write %s", iniPath), nil
		}
		_ = os.MkdirAll(filepath.Dir(iniPath), 0o755)
		if err := atomicWriteFile(iniPath, []byte(content), 0o644); err != nil {
			return "", err
		}
		reloads.Schedule(fpmUnit)
		return fmt.Sprintf("updated %s and scheduled %s reload", iniPath, fpmUnit), nil

	default:
		return "", fmt.Errorf("php_ops: unknown operation %q", op)
	}
}

func (h *EnterpriseOpsHandler) handleSystemOps(ctx context.Context, job datalog.Job) (string, error) {
	op := strings.ToLower(strings.TrimSpace(strField(job.New, "operation", "")))

	switch op {
	case "process_kill":
		pid := intField(job.New, "pid", 0)
		if pid <= 1 {
			return "", fmt.Errorf("system_ops: invalid pid %d", pid)
		}
		if h.dryRun {
			return fmt.Sprintf("dry-run: SIGTERM pid %d", pid), nil
		}
		proc, err := os.FindProcess(pid)
		if err != nil {
			return "", err
		}
		if err := proc.Signal(os.Interrupt); err != nil {
			return "", err
		}
		return fmt.Sprintf("signaled process %d", pid), nil

	case "ufw_add_rule":
		port := strings.TrimSpace(strField(job.New, "port", ""))
		proto := strings.ToLower(strings.TrimSpace(strField(job.New, "proto", "tcp")))
		action := strings.ToLower(strings.TrimSpace(strField(job.New, "rule_action", "allow")))
		source := strings.TrimSpace(strField(job.New, "source", ""))
		if !rePortSpec.MatchString(port) {
			return "", fmt.Errorf("system_ops: invalid ufw port %q", port)
		}
		if action != "allow" && action != "deny" && action != "limit" {
			return "", fmt.Errorf("system_ops: invalid ufw action %q", action)
		}
		if proto != "tcp" && proto != "udp" && proto != "any" {
			proto = "tcp"
		}
		var args []string
		if source != "" {
			if !reCIDROrIP.MatchString(source) {
				return "", fmt.Errorf("system_ops: invalid ufw source %q", source)
			}
			args = []string{action, "from", source, "to", "any", "port", port}
			if proto != "any" {
				args = append(args, "proto", proto)
			}
		} else {
			spec := port
			if proto != "any" {
				spec = port + "/" + proto
			}
			args = []string{action, spec}
		}
		if h.dryRun {
			return fmt.Sprintf("dry-run: ufw %s", strings.Join(args, " ")), nil
		}
		if _, err := h.runner.Run(ctx, "ufw", args...); err != nil {
			return "", err
		}
		return fmt.Sprintf("applied ufw %s", strings.Join(args, " ")), nil

	case "ufw_delete_rule":
		num := intField(job.New, "rule_num", 0)
		if num < 1 || num > 999 {
			return "", fmt.Errorf("system_ops: invalid ufw rule_num %d", num)
		}
		if h.dryRun {
			return fmt.Sprintf("dry-run: ufw --force delete %d", num), nil
		}
		if _, err := h.runner.Run(ctx, "ufw", "--force", "delete", fmt.Sprintf("%d", num)); err != nil {
			return "", err
		}
		return fmt.Sprintf("deleted ufw rule #%d", num), nil

	case "ssh_harden":
		port := intField(job.New, "ssh_port", 22)
		if port < 22 || port > 65535 {
			return "", fmt.Errorf("system_ops: invalid ssh_port %d", port)
		}
		pwAuth := strings.ToLower(strings.TrimSpace(strField(job.New, "password_auth", "no")))
		if pwAuth != "yes" && pwAuth != "no" {
			pwAuth = "no"
		}
		rootLogin := strings.ToLower(strings.TrimSpace(strField(job.New, "permit_root_login", "prohibit-password")))
		if rootLogin != "prohibit-password" && rootLogin != "no" && rootLogin != "yes" {
			rootLogin = "prohibit-password"
		}
		conf := fmt.Sprintf("# Managed by RivoCP Go Agent (rivocpd)\nPort %d\nPasswordAuthentication %s\nPermitRootLogin %s\nPubkeyAuthentication yes\n", port, pwAuth, rootLogin)
		confPath := "/etc/ssh/sshd_config.d/99-rivocp-hardening.conf"
		if h.dryRun {
			return fmt.Sprintf("dry-run: write %s (port=%d pw=%s root=%s)", confPath, port, pwAuth, rootLogin), nil
		}
		_ = os.MkdirAll(filepath.Dir(confPath), 0o755)
		if err := atomicWriteFile(confPath, []byte(conf), 0o644); err != nil {
			return "", err
		}
		if _, err := h.runner.Run(ctx, "sshd", "-t"); err != nil {
			_ = os.Remove(confPath)
			return "", fmt.Errorf("sshd -t failed (rolled back): %w", err)
		}
		_, _ = h.runner.Run(ctx, "systemctl", "reload", "ssh")
		_, _ = h.runner.Run(ctx, "systemctl", "reload", "sshd")
		return fmt.Sprintf("applied SSH hardening (port=%d, password_auth=%s)", port, pwAuth), nil

	case "ssh_add_key":
		pubKey := strings.TrimSpace(strField(job.New, "public_key", ""))
		if !reSSHPubKey.MatchString(pubKey) {
			return "", fmt.Errorf("system_ops: invalid SSH public key format")
		}
		if h.dryRun {
			return "dry-run: append SSH public key to /root/.ssh/authorized_keys", nil
		}
		sshDir := "/root/.ssh"
		_ = os.MkdirAll(sshDir, 0o700)
		akPath := filepath.Join(sshDir, "authorized_keys")
		existing, _ := os.ReadFile(akPath)
		if strings.Contains(string(existing), pubKey) {
			return "SSH public key already present", nil
		}
		next := strings.TrimRight(string(existing), "\n")
		if next != "" {
			next += "\n"
		}
		next += pubKey + "\n"
		if err := atomicWriteFile(akPath, []byte(next), 0o600); err != nil {
			return "", err
		}
		return "added SSH public key to /root/.ssh/authorized_keys", nil

	default:
		return "", fmt.Errorf("system_ops: unknown operation %q", op)
	}
}

func (h *EnterpriseOpsHandler) handleBackgroundWorker(ctx context.Context, job datalog.Job) (string, error) {
	src := job.New
	if job.Action == "d" && len(job.Old) > 0 {
		src = job.Old
	}
	slug := strings.ToLower(strings.TrimSpace(strField(src, "slug", "")))
	if !reStackSlug.MatchString(slug) {
		return "", fmt.Errorf("worker: invalid slug %q", slug)
	}
	unitName := "rivocp-worker-" + slug + ".service"
	unitPath := filepath.Join("/etc/systemd/system", unitName)

	if job.Action == "d" {
		if h.dryRun {
			return "dry-run: remove " + unitName, nil
		}
		_, _ = h.runner.Run(ctx, "systemctl", "disable", "--now", unitName)
		_ = os.Remove(unitPath)
		_, _ = h.runner.Run(ctx, "systemctl", "daemon-reload")
		return "removed worker " + unitName, nil
	}

	sysUser := strings.TrimSpace(strField(src, "system_user", "www-data"))
	workDir := filepath.Clean(strings.TrimSpace(strField(src, "working_dir", "/var/www")))
	cmd := strings.TrimSpace(strField(src, "command", ""))
	desired := strings.ToLower(strings.TrimSpace(strField(src, "desired_state", "running")))
	autoRestart := boolField(src, "auto_restart", true)

	if !reSafeUnixUser.MatchString(sysUser) || !strings.HasPrefix(filepath.ToSlash(workDir), "/var/www") || cmd == "" || strings.ContainsAny(cmd, "\r\n") {
		return "", fmt.Errorf("worker: invalid config for %s", slug)
	}
	restartPolicy := "on-failure"
	if autoRestart {
		restartPolicy = "always"
	}
	unitBody := fmt.Sprintf(`[Unit]
Description=RivoCP Background Worker (%s)
After=network.target

[Service]
Type=simple
User=%s
WorkingDirectory=%s
ExecStart=%s
Restart=%s
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
`, slug, sysUser, workDir, cmd, restartPolicy)

	if h.dryRun {
		return fmt.Sprintf("dry-run: configure %s (state=%s)", unitName, desired), nil
	}
	if err := atomicWriteFile(unitPath, []byte(unitBody), 0o644); err != nil {
		return "", err
	}
	_, _ = h.runner.Run(ctx, "systemctl", "daemon-reload")
	if desired == "stopped" {
		_, _ = h.runner.Run(ctx, "systemctl", "disable", "--now", unitName)
		return "stopped worker " + unitName, nil
	}
	if _, err := h.runner.Run(ctx, "systemctl", "enable", "--now", unitName); err != nil {
		return "", err
	}
	_, _ = h.runner.Run(ctx, "systemctl", "restart", unitName)
	return "started worker " + unitName, nil
}

func (h *EnterpriseOpsHandler) handlePythonApp(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	src := job.New
	if job.Action == "d" && len(job.Old) > 0 {
		src = job.Old
	}
	slug := strings.ToLower(strings.TrimSpace(strField(src, "slug", "")))
	if !reStackSlug.MatchString(slug) {
		return "", fmt.Errorf("python_app: invalid slug %q", slug)
	}
	unitName := "rivocp-pyapp-" + slug + ".service"
	unitPath := filepath.Join("/etc/systemd/system", unitName)

	if job.Action == "d" {
		if h.dryRun {
			return "dry-run: remove " + unitName, nil
		}
		_, _ = h.runner.Run(ctx, "systemctl", "disable", "--now", unitName)
		_ = os.Remove(unitPath)
		_, _ = h.runner.Run(ctx, "systemctl", "daemon-reload")
		return "removed python app " + unitName, nil
	}

	appRoot := filepath.Clean(strings.TrimSpace(strField(src, "app_root", "/var/www/python-apps")))
	serverType := strings.ToLower(strings.TrimSpace(strField(src, "server_type", "gunicorn")))
	entry := strings.TrimSpace(strField(src, "entrypoint", "app:app"))
	workers := intField(src, "workers", 2)
	port := intField(src, "internal_port", 8200)
	desired := strings.ToLower(strings.TrimSpace(strField(src, "desired_state", "running")))
	proxyMode := strings.ToLower(strings.TrimSpace(strField(src, "proxy_mode", "nginx")))
	domain := strings.ToLower(strings.TrimSpace(strField(src, "domain", "")))

	if !strings.HasPrefix(filepath.ToSlash(appRoot), "/var/www") || !rePyEntrypoint.MatchString(entry) || port < 1024 || port > 65535 {
		return "", fmt.Errorf("python_app: invalid config for %s", slug)
	}
	if workers < 1 || workers > 16 {
		workers = 2
	}
	appDir := filepath.Join(appRoot, slug)
	venvDir := filepath.Join(appDir, "venv")

	var execStart string
	if serverType == "uvicorn" {
		execStart = fmt.Sprintf("%s/bin/uvicorn %s --host 127.0.0.1 --port %d --workers %d", venvDir, entry, port, workers)
	} else {
		execStart = fmt.Sprintf("%s/bin/gunicorn --bind 127.0.0.1:%d --workers %d %s", venvDir, port, workers, entry)
	}

	if h.dryRun {
		return fmt.Sprintf("dry-run: python app %s (%s on 127.0.0.1:%d, proxy=%s)", slug, serverType, port, proxyMode), nil
	}

	_ = os.MkdirAll(appDir, 0o755)
	if _, err := os.Stat(venvDir); os.IsNotExist(err) {
		_, _ = h.runner.Run(ctx, "python3", "-m", "venv", venvDir)
	}
	unitBody := fmt.Sprintf(`[Unit]
Description=RivoCP Python App (%s)
After=network.target

[Service]
Type=simple
User=www-data
WorkingDirectory=%s
ExecStart=%s
Restart=always
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
`, slug, appDir, execStart)
	if err := atomicWriteFile(unitPath, []byte(unitBody), 0o644); err != nil {
		return "", err
	}
	_, _ = h.runner.Run(ctx, "systemctl", "daemon-reload")
	if desired == "stopped" {
		_, _ = h.runner.Run(ctx, "systemctl", "disable", "--now", unitName)
	} else {
		_, _ = h.runner.Run(ctx, "systemctl", "enable", "--now", unitName)
	}

	if isSafeDomain(domain) && proxyMode == "caddy" {
		caddyConf := fmt.Sprintf("%s {\n    reverse_proxy 127.0.0.1:%d\n}\n", domain, port)
		_ = os.MkdirAll("/etc/caddy/sites-enabled", 0o755)
		_ = atomicWriteFile(filepath.Join("/etc/caddy/sites-enabled", "pyapp-"+slug+".caddy"), []byte(caddyConf), 0o644)
		reloads.Schedule("caddy")
	} else if isSafeDomain(domain) && proxyMode == "nginx" {
		nginxConf := fmt.Sprintf("server {\n    listen 80;\n    server_name %s;\n    location / {\n        proxy_pass http://127.0.0.1:%d;\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto $scheme;\n    }\n}\n", domain, port)
		_ = os.MkdirAll("/etc/nginx/sites-enabled", 0o755)
		_ = atomicWriteFile(filepath.Join("/etc/nginx/sites-enabled", "pyapp-"+slug+".conf"), []byte(nginxConf), 0o644)
		reloads.Schedule("nginx")
	}

	return fmt.Sprintf("configured python app %s (%s on 127.0.0.1:%d)", slug, serverType, port), nil
}
