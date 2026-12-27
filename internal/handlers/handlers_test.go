package handlers

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
)

func newTestWebHandler(t *testing.T, runner *execsafe.Runner) (*WebHandler, string) {
	t.Helper()
	root := t.TempDir()
	h := NewWebHandler(runner, false)
	h.WebRootPrefix = filepath.Join(root, "www")
	h.NginxSitesAvailable = filepath.Join(root, "nginx", "sites-available")
	h.NginxSitesEnabled = filepath.Join(root, "nginx", "sites-enabled")
	h.ApacheSitesAvail = filepath.Join(root, "apache2", "sites-available")
	h.ApacheSitesEnabled = filepath.Join(root, "apache2", "sites-enabled")
	h.PhpFpmBaseDir = filepath.Join(root, "php")
	h.PhpSocketBaseDir = filepath.Join(root, "run")
	return h, root
}

func hasRecordedCmd(recorded []execsafe.Result, bin string, mustContainArg string) bool {
	for _, r := range recorded {
		if r.Binary != bin {
			continue
		}
		if mustContainArg == "" {
			return true
		}
		for _, a := range r.Args {
			if strings.Contains(a, mustContainArg) {
				return true
			}
		}
	}
	return false
}

func TestWebHandlerHybridFullProvisionAndDelete(t *testing.T) {
	runner := execsafe.NewRunner(true) // dryRun on external OS commands, real file writes in TempDir
	h, root := newTestWebHandler(t, runner)
	docRoot := filepath.Join(root, "www", "clients", "client1", "web42")

	reloads := NewReloadQueue()
	msg, err := h.Handle(context.Background(), datalog.Job{
		DatalogID: 10,
		DBTable:   "web_domain",
		Action:    "i",
		New: map[string]any{
			"domain_id":        42,
			"domain":           "drloki.fun",
			"subdomain":        "www",
			"alias_domains":    "app.drloki.fun, cdn.drloki.fun",
			"active":           "y",
			"web_server_mode":  "hybrid",
			"document_root":    docRoot,
			"system_user":      "web42",
			"system_group":     "client1",
			"php":              "php-fpm",
			"php_version":      "8.4",
			"pm":               "ondemand",
			"pm_max_children":  20,
			"custom_php_ini":   "memory_limit = 512M\nupload_max_filesize = 64M",
			"ssl":              "y",
			"ssl_letsencrypt":  "y",
			"ssl_hsts":         "y",
			"rewrite_to_https": "y",
			"nginx_directives": "client_max_body_size 64M;",
			"apache_directives": "KeepAliveTimeout 15",
		},
	}, reloads)
	if err != nil {
		t.Fatalf("WebHandler hybrid failed: %v", err)
	}
	if !strings.Contains(msg, "hybrid") || !strings.Contains(msg, "drloki.fun") {
		t.Fatalf("unexpected message: %s", msg)
	}

	// 1. Verify directory tree created
	for _, sub := range []string{"web", "web/error", "private", "ssl", "tmp", "log", "cgi-bin", "home/web42"} {
		if _, err := os.Stat(filepath.Join(docRoot, sub)); err != nil {
			t.Fatalf("expected subdir %s to exist: %v", sub, err)
		}
	}

	// 2. Verify NGINX vhost (HTTP/3 QUIC + reverse proxy + aliases + custom directive)
	nginxRaw, err := os.ReadFile(filepath.Join(h.NginxSitesEnabled, "100-drloki.fun.vhost"))
	if err != nil {
		t.Fatalf("expected NGINX vhost: %v", err)
	}
	nginxStr := string(nginxRaw)
	for _, want := range []string{
		"listen 443 quic;",
		"server_name drloki.fun www.drloki.fun app.drloki.fun cdn.drloki.fun;",
		"proxy_pass http://127.0.0.1:8088;",
		"client_max_body_size 64M;",
		"/.well-known/acme-challenge/",
		"-le.crt;",
	} {
		if !strings.Contains(nginxStr, want) {
			t.Fatalf("NGINX vhost missing %q:\n%s", want, nginxStr)
		}
	}

	// 3. Verify Apache2 backend vhost
	apacheRaw, err := os.ReadFile(filepath.Join(h.ApacheSitesEnabled, "100-drloki.fun.vhost"))
	if err != nil {
		t.Fatalf("expected Apache2 vhost: %v", err)
	}
	apacheStr := string(apacheRaw)
	for _, want := range []string{
		"<VirtualHost *:8088>",
		"ServerName drloki.fun",
		"ServerAlias www.drloki.fun app.drloki.fun cdn.drloki.fun",
		"proxy:unix:" + filepath.ToSlash(filepath.Join(h.PhpSocketBaseDir, "php8.4-fpm", "web42.sock")) + "|fcgi://localhost",
		"KeepAliveTimeout 15",
	} {
		if !strings.Contains(apacheStr, want) {
			t.Fatalf("Apache2 vhost missing %q:\n%s", want, apacheStr)
		}
	}

	// 4. Verify PHP-FPM pool
	poolRaw, err := os.ReadFile(filepath.Join(h.PhpFpmBaseDir, "8.4", "fpm", "pool.d", "web42.conf"))
	if err != nil {
		t.Fatalf("expected PHP-FPM pool: %v", err)
	}
	poolStr := string(poolRaw)
	for _, want := range []string{
		"[web42]",
		"pm = ondemand",
		"pm.max_children = 20",
		"php_admin_value[open_basedir]",
		"php_admin_value[memory_limit] = 512M",
	} {
		if !strings.Contains(poolStr, want) {
			t.Fatalf("PHP-FPM pool missing %q:\n%s", want, poolStr)
		}
	}

	// 5. Verify allowlisted Linux commands recorded (groupadd, chattr, chown, acme.sh)
	if !hasRecordedCmd(runner.Recorded, "groupadd", "client1") {
		t.Fatalf("expected groupadd client1")
	}
	if !hasRecordedCmd(runner.Recorded, "chattr", "+i") {
		t.Fatalf("expected chattr +i immutable lock")
	}
	if !hasRecordedCmd(runner.Recorded, "acme.sh", "--issue") || !hasRecordedCmd(runner.Recorded, "acme.sh", "--install-cert") {
		t.Fatalf("expected acme.sh issue & install-cert commands")
	}

	// 6. Verify deduplicated reload queue & flush validation commands
	wantReloads := []string{"apache2", "nginx", "php8.4-fpm"}
	gotReloads := reloads.List()
	if strings.Join(gotReloads, ",") != strings.Join(wantReloads, ",") {
		t.Fatalf("expected reloads %v, got %v", wantReloads, gotReloads)
	}
	if err := reloads.Flush(context.Background(), runner, slog.Default()); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}
	if !hasRecordedCmd(runner.Recorded, "nginx", "-t") ||
		!hasRecordedCmd(runner.Recorded, "apache2ctl", "configtest") ||
		!hasRecordedCmd(runner.Recorded, "php-fpm8.4", "-t") {
		t.Fatalf("expected nginx -t, apache2ctl configtest, and php-fpm8.4 -t on flush")
	}

	// 7. Verify site deletion cleans up vhosts, pool, docRoot, and runs userdel
	delReloads := NewReloadQueue()
	if _, err := h.Handle(context.Background(), datalog.Job{
		DatalogID: 11,
		DBTable:   "web_domain",
		Action:    "d",
		Old: map[string]any{
			"domain_id":     42,
			"domain":        "drloki.fun",
			"document_root": docRoot,
			"system_user":   "web42",
			"system_group":  "client1",
			"php_version":   "8.4",
		},
	}, delReloads); err != nil {
		t.Fatalf("deleteSite failed: %v", err)
	}
	if _, err := os.Stat(docRoot); !os.IsNotExist(err) {
		t.Fatalf("expected docRoot removed on delete")
	}
	if !hasRecordedCmd(runner.Recorded, "userdel", "web42") {
		t.Fatalf("expected userdel web42 on delete")
	}
}

func TestWebHandlerCustomSSLAndInactiveSite(t *testing.T) {
	runner := execsafe.NewRunner(true)
	h, root := newTestWebHandler(t, runner)
	docRoot := filepath.Join(root, "www", "clients", "client2", "web9")

	reloads := NewReloadQueue()
	_, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "web_domain",
		Action:  "i",
		New: map[string]any{
			"domain_id":       9,
			"domain":          "custom.example.org",
			"active":          "n",
			"web_server_mode": "nginx",
			"document_root":   docRoot,
			"system_user":     "web9",
			"system_group":    "client2",
			"ssl":             "y",
			"ssl_letsencrypt": "n",
			"ssl_cert":        "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----",
			"ssl_key":         "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----",
			"ssl_bundle":      "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----",
		},
	}, reloads)
	if err != nil {
		t.Fatalf("custom SSL inactive site failed: %v", err)
	}

	// Custom cert & key written
	crt, err := os.ReadFile(filepath.Join(docRoot, "ssl", "custom.example.org.crt"))
	if err != nil || !strings.Contains(string(crt), "CERT") || !strings.Contains(string(crt), "CA") {
		t.Fatalf("expected custom cert+bundle written, err=%v", err)
	}
	// sites-available exists, sites-enabled does NOT exist (inactive)
	if _, err := os.Stat(filepath.Join(h.NginxSitesAvailable, "100-custom.example.org.vhost")); err != nil {
		t.Fatalf("expected sites-available vhost for inactive site")
	}
	if _, err := os.Stat(filepath.Join(h.NginxSitesEnabled, "100-custom.example.org.vhost")); !os.IsNotExist(err) {
		t.Fatalf("expected sites-enabled absent for inactive site")
	}
}

func TestWebHandlerBlocksPathTraversal(t *testing.T) {
	runner := execsafe.NewRunner(true)
	h, _ := newTestWebHandler(t, runner)
	_, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "web_domain",
		Action:  "i",
		New: map[string]any{
			"domain":        "evil.example.org",
			"document_root": "/etc/systemd/system",
		},
	}, NewReloadQueue())
	if err == nil {
		t.Fatalf("expected document_root outside WebRootPrefix to be rejected")
	}
}

func TestRegistryDispatchesFirewallAndMail(t *testing.T) {
	runner := execsafe.NewRunner(true)
	reg := NewDefaultRegistry(runner, slog.Default(), true)
	reloads := NewReloadQueue()

	if _, err := reg.Dispatch(context.Background(), datalog.Job{
		DBTable: "firewall", Action: "u", New: map[string]any{"tcp_port": "80,443,8090"},
	}, reloads); err != nil {
		t.Fatalf("firewall dispatch failed: %v", err)
	}

	if _, err := reg.Dispatch(context.Background(), datalog.Job{
		DBTable: "mail_user", Action: "i", New: map[string]any{"maildir": "/var/vmail/drloki.fun/info"},
	}, reloads); err != nil {
		t.Fatalf("mail dispatch failed: %v", err)
	}

	got := reloads.List()
	if len(got) != 2 || got[0] != "dovecot" || got[1] != "postfix" {
		t.Fatalf("expected [dovecot postfix] reloads, got %v", got)
	}
}
