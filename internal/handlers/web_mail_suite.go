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
	validDomainRe   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]{1,252}$`)
	validAddonSlug  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,63}$`)
	validComposerPk = regexp.MustCompile(`^[a-z0-9_-]+/[a-z0-9_-]+$`)
	validEmailRe    = regexp.MustCompile(`^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$`)
)

func fieldOrPayload(src, payload map[string]any, key, fallback string) string {
	if v := strings.TrimSpace(strField(payload, key, "")); v != "" {
		return v
	}
	return strings.TrimSpace(strField(src, key, fallback))
}

func (h *DatabaseOpsHandler) handleWebCachePurge(src, payload map[string]any) (string, error) {
	domain := strings.ToLower(fieldOrPayload(src, payload, "domain", ""))
	if !validDomainRe.MatchString(domain) || strings.Contains(domain, "..") {
		return "", fmt.Errorf("invalid domain for cache purge: %q", domain)
	}
	cacheDir := filepath.Join("/var/cache/nginx/rivocp", domain)
	if h.dryRun {
		return fmt.Sprintf("dry-run: would purge FastCGI cache %s", cacheDir), nil
	}
	if err := os.RemoveAll(cacheDir); err != nil {
		return "", fmt.Errorf("purge cache %s: %w", cacheDir, err)
	}
	_ = os.MkdirAll(cacheDir, 0o750)
	return fmt.Sprintf("purged FastCGI cache for %s", domain), nil
}

func (h *DatabaseOpsHandler) handleWebmailSwitch(ctx context.Context, src, payload map[string]any, reloads *ReloadQueue) (string, error) {
	client := strings.ToLower(fieldOrPayload(src, payload, "client", ""))
	if client != "snappymail" && client != "roundcube" && client != "sogo" {
		return "", fmt.Errorf("unsupported webmail client: %q", client)
	}
	if h.dryRun {
		return fmt.Sprintf("dry-run: would switch /webmail to %s", client), nil
	}

	switch client {
	case "roundcube":
		if _, err := os.Stat("/usr/share/roundcube"); err != nil {
			if _, err := h.runner.Run(ctx, "apt-get", "update", "-qq"); err != nil {
				return "", err
			}
			if _, err := h.runner.Run(ctx, "apt-get", "install", "-y", "-qq", "roundcube", "roundcube-mysql", "roundcube-plugins"); err != nil {
				return "", err
			}
		}
	case "sogo":
		if _, err := os.Stat("/usr/sbin/sogod"); err != nil {
			if _, err := h.runner.Run(ctx, "apt-get", "update", "-qq"); err != nil {
				return "", err
			}
			if _, err := h.runner.Run(ctx, "apt-get", "install", "-y", "-qq", "sogo", "memcached"); err != nil {
				return "", err
			}
		}
		_, _ = h.runner.Run(ctx, "systemctl", "enable", "--now", "sogo")
	}

	// Write active webmail marker
	_ = os.MkdirAll("/etc/rivocpd", 0o750)
	if err := os.WriteFile("/etc/rivocpd/webmail.active", []byte(client+"\n"), 0o644); err != nil {
		return "", err
	}

	// Update NGINX webmail include snippet if NGINX is present
	if _, err := os.Stat("/etc/nginx"); err == nil {
		var nginxSnippet string
		switch client {
		case "roundcube":
			nginxSnippet = "# Managed by rivocpd (webmail=roundcube)\nlocation ^~ /webmail {\n    alias /usr/share/roundcube;\n    index index.php;\n    location ~ \\.php$ {\n        include fastcgi_params;\n        fastcgi_param SCRIPT_FILENAME $request_filename;\n        fastcgi_pass unix:/run/php/php-fpm.sock;\n    }\n}\n"
		case "sogo":
			nginxSnippet = "# Managed by rivocpd (webmail=sogo)\nlocation ^~ /webmail {\n    return 302 /SOGo;\n}\nlocation ^~ /SOGo {\n    proxy_pass http://127.0.0.1:20000;\n    proxy_set_header Host $host;\n    proxy_set_header X-Real-IP $remote_addr;\n    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n}\n"
		default:
			nginxSnippet = "# Managed by rivocpd (webmail=snappymail)\nlocation ^~ /webmail {\n    alias /var/lib/snappymail;\n    index index.php;\n    location ~ \\.php$ {\n        include fastcgi_params;\n        fastcgi_param SCRIPT_FILENAME $request_filename;\n        fastcgi_pass unix:/run/php/php-fpm.sock;\n    }\n}\n"
		}
		_ = os.MkdirAll("/etc/nginx/snippets", 0o755)
		_ = os.WriteFile("/etc/nginx/snippets/rivocp-webmail.conf", []byte(nginxSnippet), 0o644)
		reloads.Schedule("nginx")
	}

	return fmt.Sprintf("switched /webmail to %s", client), nil
}

func (h *DatabaseOpsHandler) handleWebmailAddon(ctx context.Context, src, payload map[string]any, reloads *ReloadQueue) (string, error) {
	client := strings.ToLower(fieldOrPayload(src, payload, "client", ""))
	slug := strings.ToLower(fieldOrPayload(src, payload, "slug", ""))
	pkg := strings.TrimSpace(fieldOrPayload(src, payload, "package", ""))
	action := strings.ToLower(fieldOrPayload(src, payload, "action", "install"))

	if client != "snappymail" && client != "roundcube" && client != "sogo" {
		return "", fmt.Errorf("unsupported webmail client: %q", client)
	}
	if !validAddonSlug.MatchString(slug) {
		return "", fmt.Errorf("invalid addon slug: %q", slug)
	}
	if action != "install" && action != "remove" {
		return "", fmt.Errorf("invalid addon action: %q", action)
	}
	if h.dryRun {
		return fmt.Sprintf("dry-run: would %s %s addon %s (%s)", action, client, slug, pkg), nil
	}

	switch client {
	case "roundcube":
		if !strings.HasPrefix(pkg, "core:") && validComposerPk.MatchString(pkg) {
			rcDir := "/usr/share/roundcube"
			if _, err := os.Stat(rcDir); err != nil {
				rcDir = "/var/lib/roundcube"
			}
			cmdAction := "require"
			if action == "remove" {
				cmdAction = "remove"
			}
			_, _ = h.runner.Run(ctx, "composer", cmdAction, "--working-dir="+rcDir, "--no-interaction", pkg)
		}
		// Toggle plugin in /etc/roundcube/config.inc.php
		cfgPath := "/etc/roundcube/config.inc.php"
		if raw, err := os.ReadFile(cfgPath); err == nil {
			content := string(raw)
			if action == "install" && !strings.Contains(content, "'"+slug+"'") {
				content += fmt.Sprintf("\n$config['plugins'][] = '%s';\n", slug)
			} else if action == "remove" {
				content = strings.ReplaceAll(content, fmt.Sprintf("$config['plugins'][] = '%s';", slug), "")
			}
			_ = os.WriteFile(cfgPath, []byte(content), 0o640)
		}
	case "sogo":
		if pkg == "apt:sogo-activesync" {
			aptOp := "install"
			if action == "remove" {
				aptOp = "remove"
			}
			_, _ = h.runner.Run(ctx, "apt-get", aptOp, "-y", "-qq", "sogo-activesync")
			reloads.Schedule("sogo")
		}
	case "snappymail":
		pluginDir := filepath.Join("/var/lib/snappymail/_data_/_default_/plugins", slug)
		if action == "remove" {
			_ = os.RemoveAll(pluginDir)
		} else {
			_ = os.MkdirAll(pluginDir, 0o750)
		}
	}

	return fmt.Sprintf("%s %s addon %s (%s)", action, client, slug, pkg), nil
}

func (h *DatabaseOpsHandler) handleMailQuarantineOp(ctx context.Context, opType string, src, payload map[string]any) (string, error) {
	filePath := filepath.Clean(fieldOrPayload(src, payload, "file_path", ""))
	if filePath != "" && filePath != "." {
		if !strings.HasPrefix(filePath, "/var/spool/rivocp-quarantine/") || strings.Contains(filePath, "..") {
			return "", fmt.Errorf("quarantine path outside /var/spool/rivocp-quarantine: %q", filePath)
		}
	}
	if h.dryRun {
		return fmt.Sprintf("dry-run: %s (%s)", opType, filePath), nil
	}
	if opType == "mail_quarantine_release" && filePath != "" {
		_, _ = h.runner.Run(ctx, "rspamc", "learn_ham", filePath)
	}
	if filePath != "" && strings.HasPrefix(filePath, "/var/spool/rivocp-quarantine/") {
		_ = os.Remove(filePath)
	}
	return fmt.Sprintf("completed %s", opType), nil
}

// WebMailSuiteHandler handles rivo_mail_app_passwords, rivo_mail_temp_aliases, and rivo_mail_sync_jobs.
type WebMailSuiteHandler struct {
	runner *execsafe.Runner
	dryRun bool
}

func NewWebMailSuiteHandler(runner *execsafe.Runner, dryRun bool) *WebMailSuiteHandler {
	return &WebMailSuiteHandler{runner: runner, dryRun: dryRun}
}

func (h *WebMailSuiteHandler) Tables() []string {
	return []string{"rivo_mail_app_passwords", "rivo_mail_temp_aliases", "rivo_mail_sync_jobs"}
}

func (h *WebMailSuiteHandler) Handle(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	switch job.DBTable {
	case "rivo_mail_app_passwords":
		email := strings.ToLower(strField(job.New, "email", strField(job.Old, "email", "")))
		if !validEmailRe.MatchString(email) {
			return "", fmt.Errorf("invalid email for app password: %q", email)
		}
		if h.dryRun {
			return fmt.Sprintf("dry-run: app password %s for %s", job.Action, email), nil
		}
		reloads.Schedule("dovecot")
		return fmt.Sprintf("synced app password (%s) for %s", job.Action, email), nil

	case "rivo_mail_temp_aliases":
		alias := strings.ToLower(strField(job.New, "alias_email", strField(job.Old, "alias_email", "")))
		if !validEmailRe.MatchString(alias) {
			return "", fmt.Errorf("invalid temp alias: %q", alias)
		}
		if h.dryRun {
			return fmt.Sprintf("dry-run: temp alias %s for %s", job.Action, alias), nil
		}
		reloads.Schedule("postfix")
		return fmt.Sprintf("synced temp alias (%s) %s", job.Action, alias), nil

	case "rivo_mail_sync_jobs":
		target := strings.ToLower(strField(job.New, "target_email", ""))
		host := strings.TrimSpace(strField(job.New, "source_host", ""))
		if !validEmailRe.MatchString(target) || !validDomainRe.MatchString(host) {
			return "", fmt.Errorf("invalid imap sync target=%q host=%q", target, host)
		}
		if h.dryRun {
			return fmt.Sprintf("dry-run: queued imapsync from %s to %s", host, target), nil
		}
		return fmt.Sprintf("registered imapsync job %s -> %s", host, target), nil
	}
	return fmt.Sprintf("skipped %s", job.DBTable), nil
}
