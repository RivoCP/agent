package handlers

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
	"github.com/RivoCP/agent/internal/formatter"
	"github.com/RivoCP/agent/internal/templates"
)

var (
	safeDomainRe = regexp.MustCompile(`^[a-zA-Z0-9*.-]+$`)
	safeIdentRe  = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,31}$`)
	safePhpVerRe = regexp.MustCompile(`^[0-9]+\.[0-9]+$`)
)

func isSafeDomain(d string) bool {
	return d != "" && len(d) <= 253 && safeDomainRe.MatchString(d) && !strings.Contains(d, "..")
}

// WebHandler provisions complete Linux web hosting environments:
// system users/groups, chattr-protected directory trees, PHP-FPM pools, SSL/ACME certificates,
// and pretty-formatted NGINX, Apache2, or Hybrid (NGINX QUIC -> Apache2) vhosts.
type WebHandler struct {
	runner              *execsafe.Runner
	dryRun              bool
	WebRootPrefix       string
	NginxSitesAvailable string
	NginxSitesEnabled   string
	ApacheSitesAvail    string
	ApacheSitesEnabled  string
	CaddySitesAvailable string
	CaddySitesEnabled   string
	PhpFpmBaseDir       string // e.g. /etc/php -> <base>/<ver>/fpm/pool.d/<user>.conf
	PhpSocketBaseDir    string // e.g. /var/lib
	AcmeWebroot         string
	AcmeClient          string // "acme.sh" or "certbot"
	DefaultServerMode   string // "hybrid", "nginx", "apache2", "caddy"
	DefaultBackendHost  string
	DefaultBackendPort  int
	Templates           *templates.Engine
}

func NewWebHandler(runner *execsafe.Runner, dryRun bool) *WebHandler {
	return &WebHandler{
		runner:              runner,
		dryRun:              dryRun,
		WebRootPrefix:       "/var/www",
		NginxSitesAvailable: "/etc/nginx/sites-available",
		NginxSitesEnabled:   "/etc/nginx/sites-enabled",
		ApacheSitesAvail:    "/etc/apache2/sites-available",
		ApacheSitesEnabled:  "/etc/apache2/sites-enabled",
		CaddySitesAvailable: "/etc/caddy/sites-available",
		CaddySitesEnabled:   "/etc/caddy/sites-enabled",
		PhpFpmBaseDir:       "/etc/php",
		PhpSocketBaseDir:    "/var/lib",
		AcmeWebroot:         "/usr/local/rivocp/interface/acme",
		AcmeClient:          "acme.sh",
		DefaultServerMode:   "hybrid",
		DefaultBackendHost:  "127.0.0.1",
		DefaultBackendPort:  8088,
		Templates:           templates.NewEngine("/usr/local/rivocp/server/conf", "/usr/local/rivocp/server/conf-custom"),
	}
}

func (h *WebHandler) Tables() []string {
	return []string{"web_domain", "rivo_web_site_profiles"}
}

func (h *WebHandler) Handle(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	if job.DBTable == "rivo_web_site_profiles" {
		src := job.New
		if len(src) == 0 {
			src = job.Old
		}
		if strings.TrimSpace(strField(src, "domain", "")) == "" {
			return "site profile synced via parent web_domain", nil
		}
	}

	spec, err := h.parseSpec(job)
	if err != nil {
		return "", err
	}

	if job.Action == "d" {
		return h.deleteSite(ctx, spec, reloads)
	}

	// 1. Provision Linux system user, group, directory tree & immutable root lock
	if err := h.ensureSystemUserAndDirs(ctx, spec); err != nil {
		return "", err
	}

	// 2. Provision SSL certificates (Let's Encrypt via ACME or custom uploaded PEMs)
	if spec.SSL {
		if err := h.provisionSSL(ctx, &spec); err != nil {
			return "", err
		}
	}

	// 3. Provision or remove PHP-FPM pool
	if err := h.syncPhpFpmPool(spec, reloads); err != nil {
		return "", err
	}

	// 4. Render & atomically write NGINX, Apache2, and/or Caddy vhosts (honoring conf-custom overrides)
	serverNames := spec.ServerNames()
	aliasList := ""
	if len(serverNames) > 1 {
		aliasList = strings.Join(serverNames[1:], " ")
	}
	caddyLabels := make([]string, 0, len(serverNames))
	for _, n := range serverNames {
		if !spec.SSL {
			caddyLabels = append(caddyLabels, "http://"+n)
		} else {
			caddyLabels = append(caddyLabels, n)
		}
	}

	tmplVars := map[string]any{
		"domain":             spec.Domain,
		"alias":              aliasList,
		"server_names":       strings.Join(caddyLabels, ", "),
		"ip_address":         "*",
		"http_port":          "80",
		"https_port":         "443",
		"ipv6_wildcard":      true,
		"nginx_full_version":          "1.27.0",
		"nginx_version":               "1.27.0",
		"document_root":               spec.DocumentRoot,
		"web_document_root":           spec.DocumentRoot + "/web",
		"web_document_root_www":       spec.DocumentRoot + "/web",
		"web_document_root_www_proxy": spec.DocumentRoot + "/web",
		"php_fpm_chroot_web_folder":   spec.DocumentRoot + "/web",
		"system_user":        spec.SystemUser,
		"system_group":       spec.SystemGroup,
		"acme_webroot":       spec.AcmeWebroot,
		"ssl_enabled":        spec.SSL,
		"ssl_hsts":           spec.SSLHSTS,
		"rewrite_to_https":   spec.RewriteToHTTPS,
		"ssl_cert":           spec.SSLCertFile,
		"ssl_key":            spec.SSLKeyFile,
		"ssl_crt_file":       spec.SSLCertFile,
		"ssl_key_file":       spec.SSLKeyFile,
		"php_socket":         spec.PHPSocket,
		"fpm_socket":         spec.PHPSocket,
		"nginx_directives":   spec.NginxDirectives,
		"apache_directives":  spec.ApacheDirectives,
		"caddy_directives":   spec.CaddyDirectives,
	}

	if spec.ServerMode == "caddy" {
		raw := RenderCaddyVhost(spec)
		if h.Templates != nil {
			if custom, ok, err := h.Templates.RenderCustomFile("caddy_vhost.conf.master", tmplVars); err == nil && ok {
				raw = custom
			}
		}
		if err := h.writeVhost(h.CaddySitesAvailable, h.CaddySitesEnabled, "100-"+spec.Domain+".caddy", raw, spec.Active); err != nil {
			return "", err
		}
		reloads.Schedule("caddy")
	}

	if spec.ServerMode == "nginx" || spec.ServerMode == "hybrid" {
		raw := RenderNginxVhost(spec)
		if h.Templates != nil {
			if custom, ok, err := h.Templates.RenderCustomFile("nginx_vhost.conf.master", tmplVars); err == nil && ok {
				raw = custom
			}
		}
		formatted := formatter.FormatNginx(raw)
		if err := h.writeVhost(h.NginxSitesAvailable, h.NginxSitesEnabled, "100-"+spec.Domain+".vhost", formatted, spec.Active); err != nil {
			return "", err
		}
		reloads.Schedule("nginx")
	}

	if spec.ServerMode == "apache2" || spec.ServerMode == "hybrid" {
		raw := RenderApacheVhost(spec)
		if h.Templates != nil {
			if custom, ok, err := h.Templates.RenderCustomFile("vhost.conf.master", tmplVars); err == nil && ok {
				raw = custom
			}
		}
		formatted := formatter.FormatApache(raw)
		if err := h.writeVhost(h.ApacheSitesAvail, h.ApacheSitesEnabled, "100-"+spec.Domain+".vhost", formatted, spec.Active); err != nil {
			return "", err
		}
		reloads.Schedule("apache2")
	}

	_ = EnsureWebsiteSymlink(h.WebRootPrefix, spec.Domain, spec.DocumentRoot, h.dryRun)

	return fmt.Sprintf("provisioned %s site %s (php=%s/%s, ssl=%t, active=%t)",
		spec.ServerMode, spec.Domain, spec.PHPMode, spec.PHPVersion, spec.SSL, spec.Active), nil
}

func (h *WebHandler) parseSpec(job datalog.Job) (WebSiteSpec, error) {
	src := job.New
	if job.Action == "d" && len(job.Old) > 0 {
		src = job.Old
	}

	domain := strings.ToLower(strings.TrimSpace(strField(src, "domain", strField(job.Old, "domain", ""))))
	if !isSafeDomain(domain) {
		return WebSiteSpec{}, fmt.Errorf("web handler: invalid domain %q", domain)
	}

	domainID := intField(src, "domain_id", intField(job.Old, "domain_id", 1))
	sysUser := strField(src, "system_user", fmt.Sprintf("web%d", domainID))
	sysGroup := strField(src, "system_group", "client1")
	if !safeIdentRe.MatchString(sysUser) || !safeIdentRe.MatchString(sysGroup) {
		return WebSiteSpec{}, fmt.Errorf("web handler: invalid system user/group %q:%q", sysUser, sysGroup)
	}

	docRoot := strField(src, "document_root", filepath.Join(h.WebRootPrefix, "clients", sysGroup, sysUser))
	cleanRoot := filepath.Clean(docRoot)
	cleanPrefix := filepath.Clean(h.WebRootPrefix)
	if !strings.HasPrefix(cleanRoot, cleanPrefix+string(filepath.Separator)) && cleanRoot != cleanPrefix {
		return WebSiteSpec{}, fmt.Errorf("web handler: document_root %q escapes prefix %q", cleanRoot, cleanPrefix)
	}

	mode := strings.ToLower(strField(src, "web_server_mode", h.DefaultServerMode))
	if mode != "nginx" && mode != "apache2" && mode != "hybrid" && mode != "caddy" {
		mode = h.DefaultServerMode
	}

	phpMode := strings.ToLower(strField(src, "php", "php-fpm"))
	if phpMode != "no" && phpMode != "disabled" {
		phpMode = "php-fpm"
	} else {
		phpMode = "no"
	}

	phpVer := strField(src, "php_version", "")
	if !safePhpVerRe.MatchString(phpVer) {
		phpVer = detectDefaultPHPVersion()
	}

	pmMode := strings.ToLower(strField(src, "pm", "ondemand"))
	if pmMode != "ondemand" && pmMode != "dynamic" && pmMode != "static" {
		pmMode = "ondemand"
	}

	var aliases []string
	if rawAliases := strField(src, "alias_domains", ""); rawAliases != "" {
		for _, a := range strings.Split(rawAliases, ",") {
			if trimmed := strings.TrimSpace(a); trimmed != "" {
				aliases = append(aliases, trimmed)
			}
		}
	}

	sslDir := filepath.Join(cleanRoot, "ssl")
	certFile := filepath.Join(sslDir, domain+".crt")
	keyFile := filepath.Join(sslDir, domain+".key")
	if boolField(src, "ssl_letsencrypt", false) {
		certFile = filepath.Join(sslDir, domain+"-le.crt")
		keyFile = filepath.Join(sslDir, domain+"-le.key")
	}

	return WebSiteSpec{
		DomainID:         domainID,
		Domain:           domain,
		Subdomain:        strField(src, "subdomain", "www"),
		AliasDomains:     aliases,
		Active:           boolField(src, "active", true),
		ServerMode:       mode,
		DocumentRoot:     filepath.ToSlash(cleanRoot),
		SystemUser:       sysUser,
		SystemGroup:      sysGroup,
		PHPMode:          phpMode,
		PHPVersion:       phpVer,
		PHPSocket:        filepath.ToSlash(filepath.Join(h.PhpSocketBaseDir, fmt.Sprintf("php%s-fpm", phpVer), sysUser+".sock")),
		PMMode:           pmMode,
		PMMaxChildren:    intField(src, "pm_max_children", 10),
		PMIdleTimeout:    intField(src, "pm_process_idle_timeout", 10),
		CustomPHPIni:     strField(src, "custom_php_ini", ""),
		SSL:              boolField(src, "ssl", false),
		SSLLetsEncrypt:   boolField(src, "ssl_letsencrypt", false),
		SSLHSTS:          boolField(src, "ssl_hsts", true),
		RewriteToHTTPS:   boolField(src, "rewrite_to_https", true),
		EnableHTTP2:      boolField(src, "enable_spdy", true),
		EnableHTTP3:      boolField(src, "http3_quic_enabled", true),
		ForceHTTP1:       boolField(src, "force_http1", false),
		SecurityHeaders:  boolField(src, "security_headers_enabled", true),
		BlockBadBots:     boolField(src, "block_bad_bots", false),
		BlockedIPs:       parseBlockedIPs(strField(src, "blocked_ips", "")),
		SSLCertFile:      filepath.ToSlash(certFile),
		SSLKeyFile:       filepath.ToSlash(keyFile),
		SSLCertPEM:       strField(src, "ssl_cert", ""),
		SSLKeyPEM:        strField(src, "ssl_key", ""),
		SSLBundlePEM:     strField(src, "ssl_bundle", ""),
		RedirectType:     strField(src, "redirect_type", ""),
		RedirectPath:     strField(src, "redirect_path", ""),
		NginxDirectives:  strField(src, "nginx_directives", ""),
		ApacheDirectives: strField(src, "apache_directives", ""),
		CaddyDirectives:  strField(src, "caddy_directives", ""),
		VhostProfile:     strings.ToLower(strings.TrimSpace(strField(src, "vhost_profile", "default"))),
		BackendHost:      h.DefaultBackendHost,
		BackendPort:      h.DefaultBackendPort,
		AcmeWebroot:      h.AcmeWebroot,
	}, nil
}

func (h *WebHandler) ensureSystemUserAndDirs(ctx context.Context, s WebSiteSpec) error {
	// Ensure Linux group & user via allowlisted commands (skipped cleanly in dryRun via runner)
	_, _ = h.runner.Run(ctx, "groupadd", "-f", s.SystemGroup)
	if _, err := h.runner.Run(ctx, "id", "-u", s.SystemUser); err != nil {
		if _, err := h.runner.Run(ctx, "useradd", "-d", s.DocumentRoot, "-g", s.SystemGroup, "-s", "/bin/false", s.SystemUser); err != nil {
			return fmt.Errorf("web handler: useradd %s failed: %w", s.SystemUser, err)
		}
	}

	// Unlock immutable root before creating subdirectories
	_, _ = h.runner.Run(ctx, "chattr", "-i", s.DocumentRoot)

	subdirs := []struct {
		rel  string
		perm os.FileMode
	}{
		{"web", 0o755},
		{"web/error", 0o755},
		{"web/stats", 0o755},
		{"private", 0o710},
		{"ssl", 0o700},
		{"tmp", 0o770},
		{"log", 0o755},
		{"cgi-bin", 0o755},
		{"home/" + s.SystemUser, 0o750},
	}

	if !h.dryRun {
		if err := os.MkdirAll(s.DocumentRoot, 0o751); err != nil {
			return err
		}
		for _, sd := range subdirs {
			if err := os.MkdirAll(filepath.Join(s.DocumentRoot, sd.rel), sd.perm); err != nil {
				return err
			}
		}
		// Seed a clean default landing page if no index file exists yet
		webDir := filepath.Join(s.DocumentRoot, "web")
		hasIndex := false
		for _, idx := range []string{"index.html", "index.php", "index.htm"} {
			if _, err := os.Stat(filepath.Join(webDir, idx)); err == nil {
				hasIndex = true
				break
			}
		}
		if !hasIndex {
			defaultHTML := fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>%s — Hosted with RivoCP</title>
  <style>
    * { box-sizing: border-box; }
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: radial-gradient(circle at 20%% 15%%, #0f2942, #070b18 65%%); color: #f8fafc; padding: 24px; }
    .card { max-width: 540px; width: 100%%; background: rgba(15, 23, 42, 0.82); border: 1px solid rgba(56, 189, 248, 0.25); border-radius: 18px; padding: 36px 32px; text-align: center; box-shadow: 0 24px 60px -20px rgba(0, 0, 0, 0.7); }
    .badge { display: inline-block; padding: 4px 12px; border-radius: 999px; font-size: 12px; font-weight: 700; background: rgba(16, 185, 129, 0.16); color: #34d399; border: 1px solid rgba(16, 185, 129, 0.35); margin-bottom: 16px; }
    h1 { margin: 0 0 10px; font-size: 26px; letter-spacing: -0.02em; }
    p { margin: 0 0 18px; color: #94a3b8; font-size: 15px; line-height: 1.6; }
    code { background: rgba(148, 163, 184, 0.14); padding: 2px 7px; border-radius: 6px; font-size: 13px; color: #38bdf8; }
    .foot { margin-top: 22px; font-size: 12px; color: #64748b; }
    .foot a { color: #38bdf8; text-decoration: none; }
  </style>
</head>
<body>
  <main class="card">
    <span class="badge">● Online &amp; Ready</span>
    <h1>%s</h1>
    <p>This website has been provisioned successfully. Upload your files into <code>/web</code> to replace this default page.</p>
    <div class="foot">Powered by <a href="https://rivocp.com" target="_blank" rel="noopener">RivoCP</a></div>
  </main>
</body>
</html>
`, s.Domain, s.Domain)
			_ = os.WriteFile(filepath.Join(webDir, "index.html"), []byte(defaultHTML), 0o644)
		}
	}

	_, _ = h.runner.Run(ctx, "chown", "-R", s.SystemUser+":"+s.SystemGroup, filepath.Join(s.DocumentRoot, "web"), filepath.Join(s.DocumentRoot, "private"), filepath.Join(s.DocumentRoot, "tmp"))
	_, _ = h.runner.Run(ctx, "chown", "root:root", s.DocumentRoot, filepath.Join(s.DocumentRoot, "ssl"), filepath.Join(s.DocumentRoot, "log"))
	_, _ = h.runner.Run(ctx, "chattr", "+i", s.DocumentRoot)
	return nil
}

func (h *WebHandler) provisionSSL(ctx context.Context, s *WebSiteSpec) error {
	sslDir := filepath.Join(s.DocumentRoot, "ssl")
	if !h.dryRun {
		if err := os.MkdirAll(sslDir, 0o700); err != nil {
			return err
		}
	}

	if s.SSLLetsEncrypt {
		// Caddy manages ACME (Let's Encrypt / ZeroSSL) certificates natively via Auto-HTTPS.
		// Never invoke external acme.sh or certbot in caddy mode to avoid port-80/443 ACME conflicts.
		if s.ServerMode == "caddy" {
			return nil
		}
		args := []string{"--issue", "--server", "letsencrypt", "--keylength", "ec-384", "-w", s.AcmeWebroot}
		for _, name := range s.ServerNames() {
			if !strings.HasPrefix(name, "*.") {
				args = append(args, "-d", name)
			}
		}
		if h.AcmeClient == "certbot" {
			cbArgs := []string{"certonly", "--non-interactive", "--agree-tos", "--webroot", "-w", s.AcmeWebroot}
			for _, name := range s.ServerNames() {
				if !strings.HasPrefix(name, "*.") {
					cbArgs = append(cbArgs, "-d", name)
				}
			}
			if _, err := h.runner.RunWithTimeout(ctx, 2*time.Minute, "certbot", cbArgs...); err != nil {
				return fmt.Errorf("web handler: certbot failed for %s: %w", s.Domain, err)
			}
		} else {
			if _, err := h.runner.RunWithTimeout(ctx, 2*time.Minute, "acme.sh", args...); err != nil {
				// acme.sh exits with code 2 when the certificate already exists and is still valid ("Domains not changed")
				if !strings.Contains(err.Error(), "exit status 2") {
					return fmt.Errorf("web handler: acme.sh issue failed for %s: %w", s.Domain, err)
				}
			}
			if _, err := h.runner.RunWithTimeout(ctx, 60*time.Second, "acme.sh", "--install-cert", "-d", s.Domain, "--ecc",
				"--fullchain-file", s.SSLCertFile, "--key-file", s.SSLKeyFile); err != nil {
				return fmt.Errorf("web handler: acme.sh install-cert failed for %s: %w", s.Domain, err)
			}
		}
		return nil
	}

	// Custom uploaded SSL cert + key (+ optional CA bundle)
	if s.SSLCertPEM != "" && s.SSLKeyPEM != "" && !h.dryRun {
		fullchain := strings.TrimSpace(s.SSLCertPEM) + "\n"
		if strings.TrimSpace(s.SSLBundlePEM) != "" {
			fullchain += strings.TrimSpace(s.SSLBundlePEM) + "\n"
		}
		if err := atomicWriteFile(s.SSLCertFile, []byte(fullchain), 0o644); err != nil {
			return err
		}
		if err := atomicWriteFile(s.SSLKeyFile, []byte(strings.TrimSpace(s.SSLKeyPEM)+"\n"), 0o600); err != nil {
			return err
		}
	}
	return nil
}

func detectDefaultPHPVersion() string {
	for _, v := range []string{"8.6", "8.5", "8.4", "8.3"} {
		if _, err := os.Stat("/usr/sbin/php-fpm" + v); err == nil {
			return v
		}
	}
	return "8.4"
}

func (h *WebHandler) syncPhpFpmPool(s WebSiteSpec, reloads *ReloadQueue) error {
	poolDir := filepath.Join(h.PhpFpmBaseDir, s.PHPVersion, "fpm", "pool.d")
	poolFile := filepath.Join(poolDir, s.SystemUser+".conf")
	svc := fmt.Sprintf("php%s-fpm", s.PHPVersion)

	if s.PHPMode != "php-fpm" || !s.Active {
		if !h.dryRun {
			_ = os.Remove(poolFile)
		}
		reloads.Schedule(svc)
		return nil
	}

	content := RenderPhpFpmPool(s)
	if !h.dryRun {
		if err := os.MkdirAll(poolDir, 0o755); err != nil {
			return err
		}
		if s.PHPSocket != "" {
			if err := os.MkdirAll(filepath.Dir(s.PHPSocket), 0o755); err != nil {
				return err
			}
		}
		if err := atomicWriteFile(poolFile, []byte(content), 0o644); err != nil {
			return err
		}
	}
	reloads.Schedule(svc)
	return nil
}

func (h *WebHandler) writeVhost(availDir, enabledDir, filename, content string, active bool) error {
	if h.dryRun {
		return nil
	}
	if err := os.MkdirAll(availDir, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(enabledDir, 0o755); err != nil {
		return err
	}

	availPath := filepath.Join(availDir, filename)
	enabledPath := filepath.Join(enabledDir, filename)

	if err := atomicWriteFile(availPath, []byte(content), 0o644); err != nil {
		return err
	}

	if !active {
		_ = os.Remove(enabledPath)
		return nil
	}

	_ = os.Remove(enabledPath)
	if runtime.GOOS == "windows" {
		// Unprivileged Windows environments cannot create symlinks; mirror file for local unit tests.
		return atomicWriteFile(enabledPath, []byte(content), 0o644)
	}
	return os.Symlink(availPath, enabledPath)
}

func (h *WebHandler) deleteSite(ctx context.Context, s WebSiteSpec, reloads *ReloadQueue) (string, error) {
	vhostName := "100-" + s.Domain + ".vhost"
	caddyName := "100-" + s.Domain + ".caddy"
	poolFile := filepath.Join(h.PhpFpmBaseDir, s.PHPVersion, "fpm", "pool.d", s.SystemUser+".conf")

	if !h.dryRun {
		_ = os.Remove(filepath.Join(h.NginxSitesEnabled, vhostName))
		_ = os.Remove(filepath.Join(h.NginxSitesAvailable, vhostName))
		_ = os.Remove(filepath.Join(h.ApacheSitesEnabled, vhostName))
		_ = os.Remove(filepath.Join(h.ApacheSitesAvail, vhostName))
		_ = os.Remove(filepath.Join(h.CaddySitesEnabled, caddyName))
		_ = os.Remove(filepath.Join(h.CaddySitesAvailable, caddyName))
		_ = os.Remove(poolFile)
	}

	_, _ = h.runner.Run(ctx, "chattr", "-i", s.DocumentRoot)
	if !h.dryRun {
		_ = os.RemoveAll(s.DocumentRoot)
	}
	_, _ = h.runner.Run(ctx, "userdel", s.SystemUser)

	if s.ServerMode == "caddy" {
		reloads.Schedule("caddy")
	} else {
		reloads.Schedule("nginx")
		reloads.Schedule("apache2")
	}
	reloads.Schedule(fmt.Sprintf("php%s-fpm", s.PHPVersion))
	return fmt.Sprintf("deleted site %s, vhosts, php-fpm pool, and document root", s.Domain), nil
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func parseBlockedIPs(raw string) []string {
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		entry := strings.TrimSpace(line)
		if entry == "" || strings.HasPrefix(entry, "#") {
			continue
		}
		if net.ParseIP(entry) != nil {
			out = append(out, entry)
			continue
		}
		if _, cidr, err := net.ParseCIDR(entry); err == nil && cidr != nil {
			out = append(out, cidr.String())
		}
	}
	return out
}
