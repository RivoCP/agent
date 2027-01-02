package handlers

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
)

var reFMHost = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

// FileManagerHandler provisions FileGator v8 WebFTP instances (`rivo_filemanager_instances`),
// including hardened NGINX/Caddy HTTPS vhosts and Let's Encrypt EC-384 certificates.
type FileManagerHandler struct {
	runner         *execsafe.Runner
	dryRun         bool
	nginxAvailDir  string
	nginxEnableDir string
	caddyEnableDir string
	sslDir         string
}

func NewFileManagerHandler(runner *execsafe.Runner, dryRun bool) *FileManagerHandler {
	return &FileManagerHandler{
		runner:         runner,
		dryRun:         dryRun,
		nginxAvailDir:  "/etc/nginx/sites-available",
		nginxEnableDir: "/etc/nginx/sites-enabled",
		caddyEnableDir: "/etc/caddy/sites-enabled",
		sslDir:         "/etc/ssl/rivocp/filemanager",
	}
}

func (h *FileManagerHandler) Tables() []string {
	return []string{"rivo_filemanager_instances"}
}

func (h *FileManagerHandler) Handle(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	rec := job.New
	if job.Action == "d" {
		rec = job.Old
	}

	rawURL := strings.TrimSpace(fmStr(rec["public_url"]))
	if rawURL == "" {
		return "filemanager: no public_url configured, skipped", nil
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Hostname() == "" {
		return "", fmt.Errorf("invalid filemanager public_url %q", rawURL)
	}
	host := strings.ToLower(strings.TrimSpace(parsed.Hostname()))
	if !reFMHost.MatchString(host) {
		return "", fmt.Errorf("invalid filemanager hostname %q", host)
	}

	installPath := strings.TrimRight(strings.TrimSpace(fmStr(rec["install_path"])), "/")
	if installPath == "" {
		installPath = "/var/www/rivocp-filemanager"
	}
	if !strings.HasPrefix(installPath, "/var/www/") && !strings.HasPrefix(installPath, "/opt/rivocp/") {
		return "", fmt.Errorf("unsafe filemanager install_path %q", installPath)
	}

	maxUploadMB := fmInt(rec["max_upload_mb"])
	if maxUploadMB < 8 {
		maxUploadMB = 256
	}
	active := strings.ToLower(strings.TrimSpace(fmStr(rec["active"]))) != "n"
	forceSSL := strings.ToLower(strings.TrimSpace(fmStr(rec["force_ssl"]))) != "n"

	vhostName := "090-rivocp-filemanager-" + host + ".vhost"
	nginxAvail := filepath.Join(h.nginxAvailDir, vhostName)
	nginxEnabled := filepath.Join(h.nginxEnableDir, vhostName)
	caddyConf := filepath.Join(h.caddyEnableDir, "090-rivocp-filemanager-"+host+".caddy")

	if job.Action == "d" || !active {
		if !h.dryRun {
			_ = os.Remove(nginxEnabled)
			_ = os.Remove(nginxAvail)
			_ = os.Remove(caddyConf)
		}
		if _, err := os.Stat(h.caddyEnableDir); err == nil {
			reloads.Schedule("caddy")
		} else {
			reloads.Schedule("nginx")
		}
		return fmt.Sprintf("removed filemanager vhost for %s", host), nil
	}

	if h.dryRun {
		return fmt.Sprintf("[dry-run] would provision filemanager %s at %s", host, installPath), nil
	}

	// Detect active PHP-FPM socket (8.6 -> 8.5 -> 8.4 -> 8.3 -> default)
	phpSock := detectFileManagerPhpSocket()

	// Caddy mode (Auto-HTTPS native — skip external acme.sh)
	if _, err := os.Stat(h.caddyEnableDir); err == nil {
		caddyContent := fmt.Sprintf(`# RivoCP FileManager (FileGator v8) — %s
%s {
    root * %s/dist
    encode zstd gzip
    @blocked path /private* /repository* /vendor* /backend* /.env*
    respond @blocked 404
    php_fastcgi unix/%s
    file_server
}
`, host, host, installPath, strings.TrimPrefix(phpSock, "unix:"))
		if err := os.WriteFile(caddyConf, []byte(caddyContent), 0644); err != nil {
			return "", fmt.Errorf("write caddy filemanager config: %w", err)
		}
		reloads.Schedule("caddy")
		return fmt.Sprintf("provisioned caddy filemanager vhost for %s", host), nil
	}

	// NGINX mode: write HTTP vhost first so ACME HTTP-01 challenge works, then upgrade to HTTPS
	_ = os.MkdirAll(h.nginxAvailDir, 0755)
	_ = os.MkdirAll(h.nginxEnableDir, 0755)
	_ = os.MkdirAll(h.sslDir, 0750)
	_ = os.MkdirAll("/var/www/html/.well-known/acme-challenge", 0755)

	certFile := filepath.Join(h.sslDir, host+".crt")
	keyFile := filepath.Join(h.sslDir, host+".key")

	hasCert := fileNonEmpty(certFile) && fileNonEmpty(keyFile)
	if forceSSL && !hasCert {
		// Write temporary HTTP-only vhost for ACME HTTP-01 validation
		httpVhost := renderFileManagerNginxVhost(host, installPath, phpSock, maxUploadMB, "", "")
		if err := os.WriteFile(nginxAvail, []byte(httpVhost), 0644); err != nil {
			return "", err
		}
		_ = os.Remove(nginxEnabled)
		_ = os.Symlink(nginxAvail, nginxEnabled)
		_, _ = h.runner.Run(ctx, "systemctl", "reload", "nginx")

		if h.issueFileManagerCert(ctx, host, certFile, keyFile) {
			hasCert = fileNonEmpty(certFile) && fileNonEmpty(keyFile)
		}
	}

	var vhost string
	if forceSSL && hasCert {
		vhost = renderFileManagerNginxVhost(host, installPath, phpSock, maxUploadMB, certFile, keyFile)
	} else {
		vhost = renderFileManagerNginxVhost(host, installPath, phpSock, maxUploadMB, "", "")
	}

	if err := os.WriteFile(nginxAvail, []byte(vhost), 0644); err != nil {
		return "", fmt.Errorf("write nginx filemanager vhost: %w", err)
	}
	_ = os.Remove(nginxEnabled)
	if err := os.Symlink(nginxAvail, nginxEnabled); err != nil {
		// Fall back to direct file copy when symlinks are unsupported (e.g. unprivileged Windows unit tests)
		if copyErr := os.WriteFile(nginxEnabled, []byte(vhost), 0644); copyErr != nil {
			return "", fmt.Errorf("enable nginx filemanager vhost: %w", err)
		}
	}
	reloads.Schedule("nginx")

	return fmt.Sprintf("provisioned filemanager vhost for %s (ssl=%v)", host, hasCert), nil
}

func (h *FileManagerHandler) issueFileManagerCert(ctx context.Context, host, certFile, keyFile string) bool {
	acmeBin := "/root/.acme.sh/acme.sh"
	if _, err := os.Stat(acmeBin); err != nil {
		return false
	}
	issueCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	_, err := h.runner.Run(issueCtx, acmeBin, "--issue", "--server", "letsencrypt", "-d", host, "-w", "/var/www/html", "--keylength", "ec-384")
	if err != nil && !strings.Contains(err.Error(), "exit status 2") {
		return false
	}
	_, err = h.runner.Run(issueCtx, acmeBin, "--install-cert", "-d", host, "--ecc",
		"--fullchain-file", certFile,
		"--key-file", keyFile,
		"--reloadcmd", "systemctl reload nginx")
	return err == nil
}

func renderFileManagerNginxVhost(host, installPath, phpSock string, maxUploadMB int, certFile, keyFile string) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("# Managed by RivoCP rivocpd — FileManager (%s)\n", host))
	b.WriteString("server {\n")
	b.WriteString("    listen 80;\n")
	b.WriteString("    listen [::]:80;\n")
	b.WriteString(fmt.Sprintf("    server_name %s;\n", host))
	b.WriteString("    location ^~ /.well-known/acme-challenge/ { root /var/www/html; allow all; }\n")
	if certFile != "" && keyFile != "" {
		b.WriteString("    location / { return 301 https://$host$request_uri; }\n")
		b.WriteString("}\n\n")
		b.WriteString("server {\n")
		b.WriteString("    listen 443 ssl;\n")
		b.WriteString("    listen [::]:443 ssl;\n")
		b.WriteString("    http2 on;\n")
		b.WriteString(fmt.Sprintf("    server_name %s;\n", host))
		b.WriteString(fmt.Sprintf("    ssl_certificate %s;\n", certFile))
		b.WriteString(fmt.Sprintf("    ssl_certificate_key %s;\n", keyFile))
		b.WriteString("    ssl_protocols TLSv1.2 TLSv1.3;\n")
		b.WriteString("    ssl_prefer_server_ciphers off;\n")
	}
	b.WriteString(fmt.Sprintf("    root %s/dist;\n", installPath))
	b.WriteString("    index index.php;\n")
	b.WriteString(fmt.Sprintf("    client_max_body_size %dM;\n", maxUploadMB))
	b.WriteString("    add_header X-Frame-Options \"SAMEORIGIN\" always;\n")
	b.WriteString("    add_header X-Content-Type-Options \"nosniff\" always;\n")
	b.WriteString("    add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n")
	b.WriteString("    location ~ ^/(private|repository|vendor|backend|\\.env) { deny all; return 404; }\n")
	b.WriteString("    location / { try_files $uri $uri/ /index.php?$query_string; }\n")
	b.WriteString("    location ~ \\.php$ {\n")
	b.WriteString("        include fastcgi_params;\n")
	b.WriteString("        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\n")
	b.WriteString(fmt.Sprintf("        fastcgi_pass %s;\n", phpSock))
	b.WriteString("    }\n")
	b.WriteString("}\n")
	return b.String()
}

func detectFileManagerPhpSocket() string {
	for _, v := range []string{"8.6", "8.5", "8.4", "8.3", "8.2"} {
		p := fmt.Sprintf("/run/php/php%s-fpm.sock", v)
		if _, err := os.Stat(p); err == nil {
			return "unix:" + p
		}
	}
	return "unix:/run/php/php8.4-fpm.sock"
}

func fileNonEmpty(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.Size() > 0
}

func fmStr(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

func fmInt(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	default:
		return 0
	}
}
