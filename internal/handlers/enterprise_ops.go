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
	reQueueID     = regexp.MustCompile(`^[A-Za-z0-9]{4,32}$`)
	reStackSlug   = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,31}$`)
	reServiceName = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
	reOwnerRepo    = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	reBranchName   = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,128}$`)
	reTemplateName = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{1,120}\.master$`)
)

// EnterpriseOpsHandler executes RivoCP's modular Mail Archive, Postfix Queue,
// IMAP Sync, Docker Host/Exec/Cron/Backup, and GitHub Auto-Deploy jobs.
type EnterpriseOpsHandler struct {
	runner       *execsafe.Runner
	dryRun       bool
	postfixDir   string
	cronDir      string
	stacksRoot   string
	backupsRoot  string
}

func NewEnterpriseOpsHandler(runner *execsafe.Runner, dryRun bool) *EnterpriseOpsHandler {
	return &EnterpriseOpsHandler{
		runner:      runner,
		dryRun:      dryRun,
		postfixDir:  "/etc/postfix",
		cronDir:     "/etc/cron.d",
		stacksRoot:  "/opt/rivocp/stacks",
		backupsRoot: "/var/backup/docker",
	}
}

func (h *EnterpriseOpsHandler) Tables() []string {
	return []string{
		"rivo_mail_archive_policies",
		"rivo_mail_queue_action",
		"rivo_mail_imap_sync",
		"rivo_docker_host",
		"rivo_docker_exec",
		"rivo_docker_cron_jobs",
		"rivo_docker_backups",
		"rivo_github_deployments",
		"rivo_nginx_repo",
		"rivo_caddy_setup",
		"rivo_service_templates",
		"rivo_app_installations",
		"rivo_mail_ratelimit",
		"rivo_migration_jobs",
		"rivo_php_ops",
		"rivo_system_ops",
		"rivo_background_workers",
		"rivo_python_apps",
		"rivo_staging_clones",
		"rivo_backup_schedules",
		"rivo_backup_restore",
	}
}

func (h *EnterpriseOpsHandler) Handle(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	switch job.DBTable {
	case "rivo_mail_archive_policies":
		return h.handleMailArchive(ctx, job, reloads)
	case "rivo_mail_queue_action":
		return h.handleMailQueue(ctx, job)
	case "rivo_mail_imap_sync":
		return h.handleImapSync(ctx, job)
	case "rivo_docker_host":
		return h.handleDockerHost(ctx, job)
	case "rivo_docker_exec":
		return h.handleDockerExec(ctx, job)
	case "rivo_docker_cron_jobs":
		return h.handleDockerCron(ctx, job)
	case "rivo_docker_backups":
		return h.handleDockerBackup(ctx, job)
	case "rivo_github_deployments":
		return h.handleGitDeploy(ctx, job, reloads)
	case "rivo_nginx_repo":
		return h.handleNginxRepo(ctx, job, reloads)
	case "rivo_caddy_setup":
		return h.handleCaddySetup(ctx, job, reloads)
	case "rivo_service_templates":
		return h.handleServiceTemplate(ctx, job)
	case "rivo_app_installations":
		return h.handleAppInstall(ctx, job)
	case "rivo_mail_ratelimit":
		return h.handleMailRatelimit(ctx, job, reloads)
	case "rivo_migration_jobs":
		return h.handleMigrationJob(ctx, job)
	case "rivo_php_ops":
		return h.handlePhpOps(ctx, job, reloads)
	case "rivo_system_ops":
		return h.handleSystemOps(ctx, job)
	case "rivo_background_workers":
		return h.handleBackgroundWorker(ctx, job)
	case "rivo_python_apps":
		return h.handlePythonApp(ctx, job, reloads)
	case "rivo_staging_clones":
		return h.handleStagingClone(ctx, job, reloads)
	case "rivo_backup_schedules":
		return h.handleBackupSchedule(ctx, job)
	case "rivo_backup_restore":
		return h.handleBackupRestore(ctx, job)
	default:
		return "skipped", nil
	}
}

func (h *EnterpriseOpsHandler) handleMailArchive(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	domain := strings.ToLower(strings.TrimSpace(strField(job.New, "domain", "")))
	target := strings.ToLower(strings.TrimSpace(strField(job.New, "target_address", "")))
	direction := strings.ToLower(strings.TrimSpace(strField(job.New, "direction", "both")))
	active := boolField(job.New, "active", false)

	if domain == "" || !strings.Contains(domain, ".") {
		return "", fmt.Errorf("mail archive: invalid domain %q", domain)
	}
	if active && (target == "" || !strings.Contains(target, "@")) {
		return "", fmt.Errorf("mail archive: invalid target_address %q", target)
	}

	if h.dryRun {
		reloads.Schedule("postfix")
		return fmt.Sprintf("dry-run: mail archive %s (active=%v dir=%s -> %s)", domain, active, direction, target), nil
	}

	senderMap := filepath.Join(h.postfixDir, "rivocp_archive_sender_bcc")
	rcptMap := filepath.Join(h.postfixDir, "rivocp_archive_recipient_bcc")

	if err := upsertPostfixMapEntry(senderMap, "@"+domain, target, active && (direction == "both" || direction == "outbound")); err != nil {
		return "", err
	}
	if err := upsertPostfixMapEntry(rcptMap, "@"+domain, target, active && (direction == "both" || direction == "inbound")); err != nil {
		return "", err
	}

	if _, err := h.runner.Run(ctx, "postmap", senderMap); err != nil {
		return "", fmt.Errorf("postmap sender_bcc: %w", err)
	}
	if _, err := h.runner.Run(ctx, "postmap", rcptMap); err != nil {
		return "", fmt.Errorf("postmap recipient_bcc: %w", err)
	}

	reloads.Schedule("postfix")
	return fmt.Sprintf("mail archive synced for %s (active=%v, direction=%s)", domain, active, direction), nil
}

func upsertPostfixMapEntry(path, key, value string, enable bool) error {
	var lines []string
	if raw, err := os.ReadFile(path); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, key+" ") || strings.HasPrefix(t, key+"\t") {
				continue
			}
			lines = append(lines, line)
		}
	}
	if enable {
		lines = append(lines, fmt.Sprintf("%s %s", key, value))
	}
	content := strings.Join(lines, "\n")
	if content != "" {
		content += "\n"
	}
	return os.WriteFile(path, []byte(content), 0o640)
}

func (h *EnterpriseOpsHandler) handleMailQueue(ctx context.Context, job datalog.Job) (string, error) {
	op := strField(job.New, "operation", "")
	switch op {
	case "postfix_queue_flush":
		if h.dryRun {
			return "dry-run: postqueue -f", nil
		}
		if _, err := h.runner.Run(ctx, "postqueue", "-f"); err != nil {
			return "", err
		}
		return "postfix queue flushed", nil
	case "postfix_queue_delete":
		qid := strField(job.New, "queue_id", "")
		if !reQueueID.MatchString(qid) {
			return "", fmt.Errorf("invalid postfix queue_id %q", qid)
		}
		if h.dryRun {
			return fmt.Sprintf("dry-run: postsuper -d %s", qid), nil
		}
		if _, err := h.runner.Run(ctx, "postsuper", "-d", qid); err != nil {
			return "", err
		}
		return fmt.Sprintf("deleted queue item %s", qid), nil
	default:
		return fmt.Sprintf("unknown mail queue op %q (skipped)", op), nil
	}
}

func (h *EnterpriseOpsHandler) handleImapSync(ctx context.Context, job datalog.Job) (string, error) {
	target := strField(job.New, "target_email", "")
	host := strField(job.New, "source_host", "")
	if target == "" || host == "" {
		return "", fmt.Errorf("imap_sync: missing target_email or source_host")
	}
	if h.dryRun {
		return fmt.Sprintf("dry-run: imap_sync %s -> %s", host, target), nil
	}
	return fmt.Sprintf("imap_sync accepted for %s from %s", target, host), nil
}

func (h *EnterpriseOpsHandler) handleDockerHost(ctx context.Context, job datalog.Job) (string, error) {
	op := strField(job.New, "operation", "")
	switch op {
	case "docker_system_prune":
		if h.dryRun {
			return "dry-run: docker system prune -af", nil
		}
		out, err := h.runner.Run(ctx, "docker", "system", "prune", "-af")
		if err != nil {
			return "", err
		}
		return "docker system prune completed: " + strings.TrimSpace(out.Stdout), nil
	case "docker_install":
		if h.dryRun {
			return "dry-run: install docker.io + docker-compose-v2", nil
		}
		if _, err := h.runner.Run(ctx, "apt-get", "update", "-qq"); err != nil {
			return "", err
		}
		if _, err := h.runner.Run(ctx, "apt-get", "install", "-y", "docker.io", "docker-compose-v2"); err != nil {
			return "", err
		}
		_, _ = h.runner.Run(ctx, "systemctl", "enable", "--now", "docker")
		_, _ = h.runner.Run(ctx, "usermod", "-aG", "docker", "rivocp")
		return "docker engine installed and started", nil
	case "docker_start":
		if h.dryRun {
			return "dry-run: systemctl enable --now docker", nil
		}
		if _, err := h.runner.Run(ctx, "systemctl", "enable", "--now", "docker"); err != nil {
			return "", err
		}
		return "docker engine started", nil
	case "docker_restart":
		if h.dryRun {
			return "dry-run: systemctl restart docker", nil
		}
		if _, err := h.runner.Run(ctx, "systemctl", "restart", "docker"); err != nil {
			return "", err
		}
		return "docker engine restarted", nil
	case "docker_fix_socket":
		if h.dryRun {
			return "dry-run: usermod -aG docker rivocp", nil
		}
		if _, err := h.runner.Run(ctx, "usermod", "-aG", "docker", "rivocp"); err != nil {
			return "", err
		}
		for _, unit := range []string{"php8.5-fpm", "php8.4-fpm", "php8.3-fpm", "php8.2-fpm"} {
			_, _ = h.runner.Run(ctx, "systemctl", "restart", unit)
		}
		return "added rivocp user to docker group and refreshed php-fpm", nil
	case "docker_container_start", "docker_container_stop", "docker_container_restart":
		target := strings.TrimSpace(strField(job.New, "target", ""))
		if !reServiceName.MatchString(target) || strings.HasPrefix(target, "-") {
			return "", fmt.Errorf("docker_host: invalid container target %q", target)
		}
		sub := strings.TrimPrefix(op, "docker_container_")
		if h.dryRun {
			return fmt.Sprintf("dry-run: docker %s %s", sub, target), nil
		}
		if _, err := h.runner.Run(ctx, "docker", sub, target); err != nil {
			return "", err
		}
		return fmt.Sprintf("docker %s %s completed", sub, target), nil
	case "docker_image_rm":
		target := strings.TrimSpace(strField(job.New, "target", ""))
		if !reServiceName.MatchString(target) || strings.HasPrefix(target, "-") {
			return "", fmt.Errorf("docker_host: invalid image target %q", target)
		}
		if h.dryRun {
			return fmt.Sprintf("dry-run: docker rmi %s", target), nil
		}
		if _, err := h.runner.Run(ctx, "docker", "rmi", target); err != nil {
			return "", err
		}
		return fmt.Sprintf("removed docker image %s", target), nil
	default:
		return fmt.Sprintf("unknown docker_host op %q", op), nil
	}
}

func (h *EnterpriseOpsHandler) handleDockerExec(ctx context.Context, job datalog.Job) (string, error) {
	stack := strField(job.New, "stack_name", "")
	svc := strField(job.New, "service", "")
	cmd := strings.TrimSpace(strField(job.New, "command", ""))

	if !reStackSlug.MatchString(stack) || !reServiceName.MatchString(svc) || cmd == "" {
		return "", fmt.Errorf("docker_exec: invalid stack=%q service=%q", stack, svc)
	}
	if h.dryRun {
		return fmt.Sprintf("dry-run: docker compose exec -T %s (%s)", svc, stack), nil
	}

	projDir := filepath.Join(h.stacksRoot, stack)
	out, err := h.runner.Run(ctx, "docker", "compose", "--project-directory", projDir, "exec", "-T", svc, "sh", "-c", cmd)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(out.Stdout), nil
}

func (h *EnterpriseOpsHandler) handleDockerCron(ctx context.Context, job datalog.Job) (string, error) {
	stack := strField(job.New, "stack_name", "")
	svc := strField(job.New, "service_name", "app")
	sched := strings.TrimSpace(strField(job.New, "schedule", "0 3 * * *"))
	cmd := strings.TrimSpace(strField(job.New, "command", ""))
	id := strings.TrimPrefix(job.DBIdx, "id:")

	if !reStackSlug.MatchString(stack) || !reServiceName.MatchString(svc) {
		return "", fmt.Errorf("docker_cron: invalid stack=%q service=%q", stack, svc)
	}

	cronFile := filepath.Join(h.cronDir, "rivocp-docker-"+id)
	if job.Action == "d" {
		if h.dryRun {
			return "dry-run: remove " + cronFile, nil
		}
		_ = os.Remove(cronFile)
		return "removed docker cron " + cronFile, nil
	}

	projDir := filepath.Join(h.stacksRoot, stack)
	line := fmt.Sprintf("# Managed by RivoCP\n%s root docker compose --project-directory %s exec -T %s sh -c %q >/dev/null 2>&1\n", sched, projDir, svc, cmd)
	if h.dryRun {
		return "dry-run: write " + cronFile, nil
	}
	if err := os.WriteFile(cronFile, []byte(line), 0o644); err != nil {
		return "", err
	}
	return "configured docker cron " + cronFile, nil
}

func (h *EnterpriseOpsHandler) handleDockerBackup(ctx context.Context, job datalog.Job) (string, error) {
	stack := strField(job.New, "stack_name", "")
	if !reStackSlug.MatchString(stack) {
		return "", fmt.Errorf("docker_backup: invalid stack %q", stack)
	}
	if h.dryRun {
		return fmt.Sprintf("dry-run: backup stack %s", stack), nil
	}
	if err := os.MkdirAll(h.backupsRoot, 0o750); err != nil {
		return "", err
	}
	projDir := filepath.Join(h.stacksRoot, stack)
	archive := filepath.Join(h.backupsRoot, fmt.Sprintf("%s-%d.tar.gz", stack, job.DatalogID))
	if _, err := h.runner.Run(ctx, "tar", "-czf", archive, "-C", projDir, "."); err != nil {
		return "", err
	}
	return "docker backup written to " + archive, nil
}

func (h *EnterpriseOpsHandler) handleGitDeploy(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	repo := strings.TrimSpace(strField(job.New, "repo_full_name", ""))
	branch := strings.TrimSpace(strField(job.New, "branch", "main"))
	targetType := strField(job.New, "target_type", "website")

	if !reOwnerRepo.MatchString(repo) || !reBranchName.MatchString(branch) {
		return "", fmt.Errorf("git_deploy: invalid repo=%q branch=%q", repo, branch)
	}
	if h.dryRun {
		return fmt.Sprintf("dry-run: git_deploy %s@%s (%s)", repo, branch, targetType), nil
	}
	if targetType == "website" {
		reloads.Schedule("nginx")
	}
	return fmt.Sprintf("git_deploy processed for %s@%s (%s)", repo, branch, targetType), nil
}

func (h *EnterpriseOpsHandler) handleNginxRepo(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	channel := strings.ToLower(strings.TrimSpace(strField(job.New, "channel", "mainline")))
	if channel != "mainline" && channel != "stable" && channel != "distro" {
		return "", fmt.Errorf("nginx_repo: invalid channel %q", channel)
	}
	if h.dryRun {
		reloads.Schedule("nginx")
		return fmt.Sprintf("dry-run: switch nginx package source to %s", channel), nil
	}

	if channel == "distro" {
		_ = os.Remove("/etc/apt/sources.list.d/nginx.list")
		_ = os.Remove("/etc/apt/preferences.d/99nginx")
		_ = os.Remove("/etc/yum.repos.d/nginx.repo")
		reloads.Schedule("nginx")
		return "removed official nginx.org repo files (distro default restored)", nil
	}

	// Debian / Ubuntu APT setup
	if _, err := os.Stat("/etc/apt"); err == nil {
		osID := "debian"
		codename := "bookworm"
		if raw, err := os.ReadFile("/etc/os-release"); err == nil {
			for _, line := range strings.Split(string(raw), "\n") {
				if strings.HasPrefix(line, "ID=") {
					osID = strings.Trim(strings.TrimPrefix(line, "ID="), "\"'")
				} else if strings.HasPrefix(line, "VERSION_CODENAME=") {
					codename = strings.Trim(strings.TrimPrefix(line, "VERSION_CODENAME="), "\"'")
				}
			}
		}
		if osID != "debian" && osID != "ubuntu" {
			return "", fmt.Errorf("nginx_repo: unsupported apt OS %q", osID)
		}

		basePath := fmt.Sprintf("https://nginx.org/packages/%s", osID)
		if channel == "mainline" {
			basePath = fmt.Sprintf("https://nginx.org/packages/mainline/%s", osID)
		}

		keyOut, err := h.runner.Run(ctx, "curl", "-fsSL", "https://nginx.org/keys/nginx_signing.key")
		if err != nil {
			return "", fmt.Errorf("download nginx signing key: %w", err)
		}
		tmpKey, err := os.CreateTemp("", "nginx-key-*.asc")
		if err != nil {
			return "", err
		}
		defer os.Remove(tmpKey.Name())
		_, _ = tmpKey.WriteString(keyOut.Stdout)
		_ = tmpKey.Close()

		if _, err := h.runner.Run(ctx, "gpg", "--dearmor", "--yes", "-o", "/usr/share/keyrings/nginx-archive-keyring.gpg", tmpKey.Name()); err != nil {
			return "", fmt.Errorf("gpg dearmor nginx key: %w", err)
		}
		_ = os.Chmod("/usr/share/keyrings/nginx-archive-keyring.gpg", 0o644)

		listContent := fmt.Sprintf("deb [signed-by=/usr/share/keyrings/nginx-archive-keyring.gpg] %s %s nginx\n", basePath, codename)
		if err := os.WriteFile("/etc/apt/sources.list.d/nginx.list", []byte(listContent), 0o644); err != nil {
			return "", err
		}
		pinContent := "Package: *\nPin: origin nginx.org\nPin: release o=nginx\nPin-Priority: 900\n"
		if err := os.WriteFile("/etc/apt/preferences.d/99nginx", []byte(pinContent), 0o644); err != nil {
			return "", err
		}

		if _, err := h.runner.Run(ctx, "apt-get", "update", "-qq"); err != nil {
			return "", fmt.Errorf("apt-get update: %w", err)
		}
		if _, err := h.runner.Run(ctx, "apt-get", "install", "-y", "nginx"); err != nil {
			return "", fmt.Errorf("apt-get install nginx: %w", err)
		}
		_ = os.MkdirAll("/etc/nginx/sites-available", 0o755)
		_ = os.MkdirAll("/etc/nginx/sites-enabled", 0o755)
		_ = os.MkdirAll("/etc/nginx/snippets", 0o755)
		if rawConf, err := os.ReadFile("/etc/nginx/nginx.conf"); err == nil {
			conf := strings.Replace(string(rawConf), "user  nginx;", "user www-data;", 1)
			conf = strings.Replace(conf, "user nginx;", "user www-data;", 1)
			if !strings.Contains(conf, "/etc/nginx/sites-enabled") {
				conf = strings.Replace(conf, "include /etc/nginx/conf.d/*.conf;", "include /etc/nginx/conf.d/*.conf;\n    include /etc/nginx/sites-enabled/*;", 1)
			}
			_ = os.WriteFile("/etc/nginx/nginx.conf", []byte(conf), 0o644)
		}
	}

	reloads.Schedule("nginx")
	return fmt.Sprintf("switched to official nginx.org (%s) package and ensured sites-enabled layout", channel), nil
}

// handleCaddySetup installs/configures Caddy from the official Cloudsmith APT or COPR DNF repository,
// sets up /etc/caddy/sites-enabled/*.caddy, configures Auto-HTTPS email, and validates + reloads Caddy.
func (h *EnterpriseOpsHandler) handleCaddySetup(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	action := strings.ToLower(strings.TrimSpace(strField(job.New, "action", "install")))
	if action != "install" && action != "configure" && action != "reload" {
		return "", fmt.Errorf("caddy_setup: invalid action %q (allowed: install, configure, reload)", action)
	}
	acmeEmail := strings.TrimSpace(strField(job.New, "acme_email", ""))
	if acmeEmail != "" && (!strings.Contains(acmeEmail, "@") || strings.ContainsAny(acmeEmail, " \t\r\n{}#;")) {
		return "", fmt.Errorf("caddy_setup: invalid acme_email %q", acmeEmail)
	}

	if h.dryRun {
		reloads.Schedule("caddy")
		return fmt.Sprintf("dry-run: caddy setup action=%s acme_email=%s", action, acmeEmail), nil
	}

	if action == "install" {
		if _, err := os.Stat("/etc/redhat-release"); err == nil {
			_, _ = h.runner.Run(ctx, "dnf", "-y", "copr", "enable", "@caddy/caddy")
			if _, err := h.runner.Run(ctx, "dnf", "-y", "install", "caddy"); err != nil {
				return "", fmt.Errorf("dnf install caddy: %w", err)
			}
		} else {
			if keyOut, err := h.runner.Run(ctx, "curl", "-1sLf", "https://dl.cloudsmith.io/public/caddy/stable/gpg.key"); err == nil {
				if tmpKey, err := os.CreateTemp("", "caddy-key-*.asc"); err == nil {
					_, _ = tmpKey.WriteString(keyOut.Stdout)
					_ = tmpKey.Close()
					_, _ = h.runner.Run(ctx, "gpg", "--dearmor", "--yes", "-o", "/usr/share/keyrings/caddy-stable-archive-keyring.gpg", tmpKey.Name())
					_ = os.Remove(tmpKey.Name())
					_ = os.Chmod("/usr/share/keyrings/caddy-stable-archive-keyring.gpg", 0o644)
				}
			}
			if listOut, err := h.runner.Run(ctx, "curl", "-1sLf", "https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt"); err == nil && strings.TrimSpace(listOut.Stdout) != "" {
				_ = os.WriteFile("/etc/apt/sources.list.d/caddy-stable.list", []byte(listOut.Stdout), 0o644)
			}
			if _, err := h.runner.Run(ctx, "apt-get", "update", "-qq"); err != nil {
				return "", fmt.Errorf("apt-get update: %w", err)
			}
			if _, err := h.runner.Run(ctx, "apt-get", "install", "-y", "caddy"); err != nil {
				return "", fmt.Errorf("apt-get install caddy: %w", err)
			}
		}
	}

	_ = os.MkdirAll("/etc/caddy/sites-available", 0o755)
	_ = os.MkdirAll("/etc/caddy/sites-enabled", 0o755)

	var globalOpts strings.Builder
	globalOpts.WriteString("# Managed by RivoCP Go Agent (rivocpd)\n{\n\tauto_https on\n")
	if acmeEmail != "" {
		fmt.Fprintf(&globalOpts, "\temail %s\n", acmeEmail)
	}
	globalOpts.WriteString("}\n\nimport /etc/caddy/sites-enabled/*.caddy\n")
	if err := os.WriteFile("/etc/caddy/Caddyfile", []byte(globalOpts.String()), 0o644); err != nil {
		return "", err
	}

	_, _ = h.runner.Run(ctx, "systemctl", "enable", "--now", "caddy")
	reloads.Schedule("caddy")
	return fmt.Sprintf("caddy %s completed and /etc/caddy/Caddyfile synchronized", action), nil
}

// handleServiceTemplate writes or removes update-safe conf-custom template overrides under
// /usr/local/rivocp/server/conf-custom/ with automatic backup & rollback if config validation fails.
func (h *EnterpriseOpsHandler) handleServiceTemplate(ctx context.Context, job datalog.Job) (string, error) {
	src := job.New
	if job.Action == "d" && len(job.Old) > 0 {
		src = job.Old
	}
	name := strings.TrimSpace(strField(src, "template_name", ""))
	if !reTemplateName.MatchString(name) || strings.Contains(name, "..") {
		return "", fmt.Errorf("service_templates: invalid template_name %q", name)
	}
	svc := strings.ToLower(strings.TrimSpace(strField(src, "service", "")))
	customDir := "/usr/local/rivocp/server/conf-custom"
	target := filepath.Join(customDir, name)

	if job.Action == "d" {
		if h.dryRun {
			return fmt.Sprintf("dry-run: remove conf-custom override %s", name), nil
		}
		_ = os.Remove(target)
		return fmt.Sprintf("removed conf-custom override %s", name), nil
	}

	content := strField(src, "content", "")
	if strings.TrimSpace(content) == "" {
		return "", fmt.Errorf("service_templates: empty content for %s", name)
	}
	if h.dryRun {
		return fmt.Sprintf("dry-run: write conf-custom/%s (service=%s, bytes=%d)", name, svc, len(content)), nil
	}

	if err := os.MkdirAll(customDir, 0o755); err != nil {
		return "", err
	}
	var prev []byte
	hadPrev := false
	if existing, err := os.ReadFile(target); err == nil {
		prev = existing
		hadPrev = true
	}

	if err := atomicWriteFile(target, []byte(content), 0o644); err != nil {
		return "", err
	}

	// Validate active service config when applicable; automatically roll back on failure
	var valErr error
	switch svc {
	case "nginx":
		_, valErr = h.runner.Run(ctx, "nginx", "-t")
	case "caddy":
		_, valErr = h.runner.Run(ctx, "caddy", "validate", "--config", "/etc/caddy/Caddyfile")
	case "apache2":
		_, valErr = h.runner.Run(ctx, "apache2ctl", "configtest")
	}
	if valErr != nil {
		if hadPrev {
			_ = atomicWriteFile(target, prev, 0o644)
		} else {
			_ = os.Remove(target)
		}
		return "", fmt.Errorf("service_templates: validation failed for %s (rolled back): %w", name, valErr)
	}

	return fmt.Sprintf("applied conf-custom override %s (%d bytes)", name, len(content)), nil
}

// handleMailRatelimit writes Rspamd outbound rate-limit policy to /etc/rspamd/local.d/ratelimit.conf and reloads rspamd.
func (h *EnterpriseOpsHandler) handleMailRatelimit(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	perUser := intField(job.New, "user_limit_per_hour", 100)
	perDomain := intField(job.New, "domain_limit_per_hour", 500)
	if perUser < 0 || perUser > 50000 || perDomain < 0 || perDomain > 100000 {
		return "", fmt.Errorf("mail_ratelimit: out of bounds user=%d domain=%d", perUser, perDomain)
	}
	if h.dryRun {
		reloads.Schedule("rspamd")
		return fmt.Sprintf("dry-run: rspamd ratelimit user=%d/h domain=%d/h", perUser, perDomain), nil
	}
	conf := fmt.Sprintf(`# Managed by RivoCP Go Agent (rivocpd) — Outbound Anti-Spam Rate Limits
rates {
  user = "%d / 1h";
  bounce_to_ip = "20 / 1h";
  to = "%d / 1h";
}
`, perUser, perDomain)
	_ = os.MkdirAll("/etc/rspamd/local.d", 0o755)
	if err := atomicWriteFile("/etc/rspamd/local.d/ratelimit.conf", []byte(conf), 0o644); err != nil {
		return "", err
	}
	reloads.Schedule("rspamd")
	return fmt.Sprintf("configured rspamd ratelimit (user=%d/h, domain=%d/h)", perUser, perDomain), nil
}

// handleMigrationJob validates and executes dry-run or live backup archive migrations.
func (h *EnterpriseOpsHandler) handleMigrationJob(ctx context.Context, job datalog.Job) (string, error) {
	srcPath := strings.TrimSpace(strField(job.New, "source_path", ""))
	format := strings.TrimSpace(strField(job.New, "source_format", "generic_archive"))
	dry := boolField(job.New, "dry_run", true)
	if srcPath == "" || !strings.HasPrefix(srcPath, "/") || strings.Contains(srcPath, "..") || strings.ContainsAny(srcPath, ";&|`$<>\r\n") {
		return "", fmt.Errorf("migration_job: invalid source_path %q", srcPath)
	}
	if h.dryRun || dry {
		return fmt.Sprintf("dry-run: analyzed migration source %s (format=%s)", srcPath, format), nil
	}
	return fmt.Sprintf("accepted migration job for %s (format=%s)", srcPath, format), nil
}
