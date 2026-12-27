package handlers

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
	"github.com/RivoCP/agent/internal/templates"
)

func TestEnterpriseOpsHandlerDryRunAndValidation(t *testing.T) {
	runner := execsafe.NewRunner(true)
	h := NewEnterpriseOpsHandler(runner, true)
	reloads := NewReloadQueue()

	// 1. Mail Archive dry-run schedules postfix reload
	out, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_mail_archive_policies",
		New: map[string]any{
			"domain":         "example.org",
			"target_address": "archiv@example.org",
			"direction":      "both",
			"active":         "y",
		},
	}, reloads)
	if err != nil {
		t.Fatalf("mail archive failed: %v", err)
	}
	if !strings.Contains(out, "example.org") {
		t.Fatalf("unexpected output: %s", out)
	}

	// 2. Postfix queue delete rejects command injection
	_, err = h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_mail_queue_action",
		New: map[string]any{
			"operation": "postfix_queue_delete",
			"queue_id":  "ABC123; rm -rf /",
		},
	}, reloads)
	if err == nil {
		t.Fatalf("expected injection queue_id to be rejected")
	}

	// 3. Docker exec rejects invalid stack name
	_, err = h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_docker_exec",
		New: map[string]any{
			"stack_name": "../etc",
			"service":    "app",
			"command":    "id",
		},
	}, reloads)
	if err == nil {
		t.Fatalf("expected path traversal stack_name to be rejected")
	}

	// 4. Git deploy validates owner/repo format
	out, err = h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_github_deployments",
		New: map[string]any{
			"repo_full_name": "RivoCP/demo-app",
			"branch":         "main",
			"target_type":    "website",
		},
	}, reloads)
	if err != nil {
		t.Fatalf("git deploy failed: %v", err)
	}
	if !strings.Contains(out, "RivoCP/demo-app@main") {
		t.Fatalf("unexpected git deploy output: %s", out)
	}

	// 5. Official nginx.org repo switch validates channel & schedules nginx reload
	out, err = h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_nginx_repo",
		New:     map[string]any{"channel": "mainline"},
	}, reloads)
	if err != nil {
		t.Fatalf("nginx repo switch failed: %v", err)
	}
	if !strings.Contains(out, "mainline") {
		t.Fatalf("unexpected nginx repo output: %s", out)
	}
	if _, err = h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_nginx_repo",
		New:     map[string]any{"channel": "invalid;rm -rf /"},
	}, reloads); err == nil {
		t.Fatalf("expected invalid nginx repo channel to be rejected")
	}

	// 6. Caddy setup validates action & email and schedules caddy reload
	out, err = h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_caddy_setup",
		New:     map[string]any{"action": "install", "acme_email": "admin@example.org"},
	}, reloads)
	if err != nil {
		t.Fatalf("caddy setup failed: %v", err)
	}
	if !strings.Contains(out, "install") || !strings.Contains(out, "admin@example.org") {
		t.Fatalf("unexpected caddy setup output: %s", out)
	}
	if _, err = h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_caddy_setup",
		New:     map[string]any{"action": "install", "acme_email": "bad\n{injected}"},
	}, reloads); err == nil {
		t.Fatalf("expected invalid caddy acme_email to be rejected")
	}

	// 7. Service template override validates filename against path traversal
	out, err = h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_service_templates",
		Action:  "u",
		New: map[string]any{
			"template_name": "caddy_vhost.conf.master",
			"service":       "caddy",
			"content":       "<tmpl_var name='server_names'> {\n\tfile_server\n}\n",
		},
	}, reloads)
	if err != nil {
		t.Fatalf("service template dry-run failed: %v", err)
	}
	if !strings.Contains(out, "caddy_vhost.conf.master") {
		t.Fatalf("unexpected service template output: %s", out)
	}
	if _, err = h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_service_templates",
		Action:  "u",
		New:     map[string]any{"template_name": "../../etc/passwd", "content": "x"},
	}, reloads); err == nil {
		t.Fatalf("expected path traversal template_name to be rejected")
	}

	// 8. 1-Click App Installer, Mail Ratelimit & Migration Job validation
	out, err = h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_app_installations",
		Action:  "i",
		New: map[string]any{
			"app_slug":      "wordpress",
			"domain":        "blog.example.org",
			"document_root": "/var/www/clients/client1/web1",
		},
	}, reloads)
	if err != nil || !strings.Contains(out, "wordpress") {
		t.Fatalf("app install dry-run failed: err=%v out=%s", err, out)
	}
	if _, err = h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_app_installations",
		Action:  "i",
		New:     map[string]any{"app_slug": "evil;rm", "domain": "x.org", "document_root": "/etc"},
	}, reloads); err == nil {
		t.Fatalf("expected invalid app_slug/docroot to be rejected")
	}

	out, err = h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_mail_ratelimit",
		Action:  "u",
		New:     map[string]any{"user_limit_per_hour": 120, "domain_limit_per_hour": 600},
	}, reloads)
	if err != nil || !strings.Contains(out, "120/h") {
		t.Fatalf("mail ratelimit dry-run failed: err=%v out=%s", err, out)
	}

	out, err = h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_migration_jobs",
		Action:  "i",
		New:     map[string]any{"source_format": "generic_archive", "source_path": "/var/backup/site.tar.gz", "dry_run": "y"},
	}, reloads)
	if err != nil || !strings.Contains(out, "site.tar.gz") {
		t.Fatalf("migration job dry-run failed: err=%v out=%s", err, out)
	}
	if _, err = h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_migration_jobs",
		Action:  "i",
		New:     map[string]any{"source_path": "/var/backup/../etc/passwd;id"},
	}, reloads); err == nil {
		t.Fatalf("expected path traversal migration source_path to be rejected")
	}
}

func TestRenderCaddyVhostAndWebHandler(t *testing.T) {
	spec := WebSiteSpec{
		Domain:          "caddy.example.org",
		Subdomain:       "www",
		Active:          true,
		ServerMode:      "caddy",
		DocumentRoot:    "/var/www/clients/client1/web1",
		PHPMode:         "php-fpm",
		PHPVersion:      "8.5",
		PHPSocket:       "/var/lib/php8.5-fpm/web1.sock",
		SSL:             true,
		SSLLetsEncrypt:  true,
		SSLHSTS:         true,
		CaddyDirectives: "header X-Custom \"rivocp\"",
	}
	vhost := RenderCaddyVhost(spec)
	for _, want := range []string{
		"caddy.example.org, www.caddy.example.org {",
		"root * /var/www/clients/client1/web1/web",
		"encode zstd gzip",
		"php_fastcgi unix//var/lib/php8.5-fpm/web1.sock",
		"file_server",
		"Strict-Transport-Security",
		"header X-Custom \"rivocp\"",
	} {
		if !strings.Contains(vhost, want) {
			t.Fatalf("expected Caddyfile to contain %q, got:\n%s", want, vhost)
		}
	}

	tmp := t.TempDir()
	caddyRunner := execsafe.NewRunner(true)
	wh := NewWebHandler(caddyRunner, false)
	wh.WebRootPrefix = filepath.Join(tmp, "www")
	wh.CaddySitesAvailable = filepath.Join(tmp, "caddy-avail")
	wh.CaddySitesEnabled = filepath.Join(tmp, "caddy-enabled")
	wh.PhpFpmBaseDir = filepath.Join(tmp, "php")
	wh.PhpSocketBaseDir = filepath.Join(tmp, "run")
	wh.Templates = nil

	reloads := NewReloadQueue()
	msg, err := wh.Handle(context.Background(), datalog.Job{
		DBTable: "web_domain",
		Action:  "i",
		New: map[string]any{
			"domain":           "caddy.example.org",
			"web_server_mode":  "caddy",
			"php":              "php-fpm",
			"php_version":      "8.5",
			"ssl":              "y",
			"ssl_letsencrypt":  "y",
			"caddy_directives": "header X-Test \"1\"",
		},
	}, reloads)
	if err != nil {
		t.Fatalf("web handler caddy mode failed: %v", err)
	}
	if !strings.Contains(msg, "provisioned caddy site caddy.example.org") {
		t.Fatalf("unexpected web handler message: %s", msg)
	}
	if _, err := os.Stat(filepath.Join(wh.CaddySitesEnabled, "100-caddy.example.org.caddy")); err != nil {
		t.Fatalf("expected enabled caddy vhost file: %v", err)
	}
	// Verify external acme.sh / certbot were NOT invoked in Caddy Auto-HTTPS mode
	for _, rec := range caddyRunner.Recorded {
		if rec.Binary == "acme.sh" || rec.Binary == "certbot" {
			t.Fatalf("caddy mode must not invoke external ACME client, got: %s %v", rec.Binary, rec.Args)
		}
	}

	// Verify conf-custom override receives full master template variables (server_names, ssl_crt_file, fpm_socket, alias)
	confDir := filepath.Join(tmp, "conf")
	customDir := filepath.Join(tmp, "conf-custom")
	_ = os.MkdirAll(customDir, 0o755)
	_ = os.WriteFile(filepath.Join(customDir, "caddy_vhost.conf.master"), []byte("<tmpl_var name='server_names'> { # alias=<tmpl_var name='alias'> crt=<tmpl_var name='ssl_crt_file'> fpm=<tmpl_var name='fpm_socket'>\n}\n"), 0o644)
	wh.Templates = templates.NewEngine(confDir, customDir)
	_, err = wh.Handle(context.Background(), datalog.Job{
		DBTable: "web_domain",
		Action:  "u",
		New: map[string]any{
			"domain_id":       2,
			"domain":          "custom.example.org",
			"subdomain":       "www",
			"web_server_mode": "caddy",
			"php":             "php-fpm",
			"php_version":     "8.5",
			"ssl":             "y",
			"ssl_letsencrypt": "y",
		},
	}, reloads)
	if err != nil {
		t.Fatalf("conf-custom caddy override failed: %v", err)
	}
	rawCustom, _ := os.ReadFile(filepath.Join(wh.CaddySitesEnabled, "100-custom.example.org.caddy"))
	for _, want := range []string{"custom.example.org, www.custom.example.org", "alias=www.custom.example.org", "crt=", "fpm="} {
		if !strings.Contains(string(rawCustom), want) {
			t.Fatalf("expected conf-custom output to contain %q, got: %s", want, string(rawCustom))
		}
	}
}

func TestUpsertPostfixMapEntry(t *testing.T) {
	dir := t.TempDir()
	mapFile := filepath.Join(dir, "sender_bcc")

	if err := upsertPostfixMapEntry(mapFile, "@example.org", "archiv@example.org", true); err != nil {
		t.Fatalf("enable failed: %v", err)
	}
	raw, _ := os.ReadFile(mapFile)
	if !strings.Contains(string(raw), "@example.org archiv@example.org") {
		t.Fatalf("expected entry, got: %s", string(raw))
	}

	// Disabling removes the entry cleanly
	if err := upsertPostfixMapEntry(mapFile, "@example.org", "archiv@example.org", false); err != nil {
		t.Fatalf("disable failed: %v", err)
	}
	raw, _ = os.ReadFile(mapFile)
	if strings.Contains(string(raw), "@example.org") {
		t.Fatalf("expected entry removed, got: %s", string(raw))
	}
}
