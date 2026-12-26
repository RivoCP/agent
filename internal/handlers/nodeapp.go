package handlers

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
	"github.com/RivoCP/agent/internal/formatter"
)

// NodeAppHandler provisions native Node.js apps (systemd service + NGINX HTTP/2+3 WebSocket
// reverse proxy + optional ACME SSL) for rivo_node_apps datalog events.
type NodeAppHandler struct {
	runner              *execsafe.Runner
	dryRun              bool
	AppsBaseDir         string
	SystemdDir          string
	NginxSitesAvailable string
	NginxSitesEnabled   string
	CaddySitesAvailable string
	CaddySitesEnabled   string
	AcmeWebroot         string
}

func NewNodeAppHandler(runner *execsafe.Runner, dryRun bool) *NodeAppHandler {
	return &NodeAppHandler{
		runner:              runner,
		dryRun:              dryRun,
		AppsBaseDir:         "/var/www/node-apps",
		SystemdDir:          "/etc/systemd/system",
		NginxSitesAvailable: "/etc/nginx/sites-available",
		NginxSitesEnabled:   "/etc/nginx/sites-enabled",
		CaddySitesAvailable: "/etc/caddy/sites-available",
		CaddySitesEnabled:   "/etc/caddy/sites-enabled",
		AcmeWebroot:         "/usr/local/rivocp/interface/acme",
	}
}

func (h *NodeAppHandler) Tables() []string {
	return []string{"rivo_node_apps"}
}

func (h *NodeAppHandler) Handle(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	src := job.New
	if job.Action == "d" && len(job.Old) > 0 {
		src = job.Old
	}

	appName := strings.TrimSpace(strField(src, "app_name", ""))
	if !safeIdentRe.MatchString(appName) {
		return "", fmt.Errorf("nodeapp handler: invalid app_name %q", appName)
	}
	domain := strings.ToLower(strings.TrimSpace(strField(src, "domain", "")))
	if !isSafeDomain(domain) {
		return "", fmt.Errorf("nodeapp handler: invalid domain %q", domain)
	}

	unitName := "rivocp-node-" + appName + ".service"
	unitPath := filepath.Join(h.SystemdDir, unitName)
	vhostName := "100-node-" + domain + ".vhost"
	appDir := filepath.Clean(strField(src, "app_root", filepath.Join(h.AppsBaseDir, appName)))
	cleanBase := filepath.Clean(h.AppsBaseDir)
	if !strings.HasPrefix(appDir, cleanBase+string(filepath.Separator)) && appDir != cleanBase {
		return "", fmt.Errorf("nodeapp handler: app_root %q escapes %q", appDir, cleanBase)
	}

	if job.Action == "d" || !boolField(src, "active", true) {
		_, _ = h.runner.Run(ctx, "systemctl", "disable", "--now", unitName)
		if !h.dryRun {
			_ = os.Remove(filepath.Join(h.NginxSitesEnabled, vhostName))
			if job.Action == "d" {
				_ = os.Remove(filepath.Join(h.NginxSitesAvailable, vhostName))
				_ = os.Remove(unitPath)
			}
		}
		_, _ = h.runner.Run(ctx, "systemctl", "daemon-reload")
		reloads.Schedule("nginx")
		return fmt.Sprintf("stopped/removed node app %s (%s)", appName, domain), nil
	}

	port := intField(src, "listen_port", 3001)
	if port < 1024 || port > 65535 {
		return "", fmt.Errorf("nodeapp handler: invalid listen_port %d", port)
	}
	nodeVer := strField(src, "node_version", "22")
	if nodeVer != "20" && nodeVer != "22" && nodeVer != "24" {
		nodeVer = "22"
	}
	startCmd := strings.TrimSpace(strField(src, "start_command", "npm start"))
	if startCmd == "" || strings.ContainsAny(startCmd, "\r\n\x00") {
		startCmd = "npm start"
	}

	if !h.dryRun {
		if err := os.MkdirAll(appDir, 0o755); err != nil {
			return "", err
		}
		if err := os.MkdirAll(filepath.Join(appDir, "ssl"), 0o700); err != nil {
			return "", err
		}
	}

	// Write hardened systemd unit for this Node.js app
	unitContent := fmt.Sprintf(`[Unit]
Description=RivoCP Node.js App — %s (%s)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=%s
Environment=NODE_ENV=production
Environment=PORT=%d
EnvironmentFile=-%s/.env
ExecStart=/usr/bin/env fnm exec --using=%s %s
Restart=always
RestartSec=3
MemoryMax=1G
PrivateTmp=true
ProtectSystem=full

[Install]
WantedBy=multi-user.target
`, appName, domain, filepath.ToSlash(appDir), port, filepath.ToSlash(appDir), nodeVer, startCmd)

	if !h.dryRun {
		if err := os.MkdirAll(h.SystemdDir, 0o755); err != nil {
			return "", err
		}
		if err := atomicWriteFile(unitPath, []byte(unitContent), 0o644); err != nil {
			return "", err
		}
	}

	_, _ = h.runner.Run(ctx, "systemctl", "daemon-reload")
	_, _ = h.runner.Run(ctx, "systemctl", "enable", "--now", unitName)

	sslEnabled := boolField(src, "ssl_enabled", true)
	certFile := filepath.ToSlash(filepath.Join(appDir, "ssl", domain+".crt"))
	keyFile := filepath.ToSlash(filepath.Join(appDir, "ssl", domain+".key"))
	if sslEnabled {
		_, _ = h.runner.Run(ctx, "acme.sh", "--issue", "--server", "letsencrypt", "--keylength", "ec-384", "-w", h.AcmeWebroot, "-d", domain)
		_, _ = h.runner.Run(ctx, "acme.sh", "--install-cert", "-d", domain, "--ecc", "--fullchain-file", certFile, "--key-file", keyFile)
	}

	rawVhost := RenderNodeAppNginxVhost(domain, port, sslEnabled, certFile, keyFile, h.AcmeWebroot)
	formatted := formatter.FormatNginx(rawVhost)
	if !h.dryRun {
		if err := os.MkdirAll(h.NginxSitesAvailable, 0o755); err != nil {
			return "", err
		}
		if err := os.MkdirAll(h.NginxSitesEnabled, 0o755); err != nil {
			return "", err
		}
		availPath := filepath.Join(h.NginxSitesAvailable, vhostName)
		enabledPath := filepath.Join(h.NginxSitesEnabled, vhostName)
		if err := atomicWriteFile(availPath, []byte(formatted), 0o644); err != nil {
			return "", err
		}
		_ = os.Remove(enabledPath)
		if runtime.GOOS == "windows" {
			if err := atomicWriteFile(enabledPath, []byte(formatted), 0o644); err != nil {
				return "", err
			}
		} else if err := os.Symlink(availPath, enabledPath); err != nil {
			return "", err
		}
	}

	proxyMode := strings.ToLower(strings.TrimSpace(strField(src, "web_server_mode", "")))
	if proxyMode == "caddy" {
		if !h.dryRun {
			caddyContent := RenderReverseProxyCaddyVhost(domain, port, sslEnabled)
			if err := writeCaddySnippet(h.CaddySitesAvailable, h.CaddySitesEnabled, "100-node-"+appName+".caddy", caddyContent); err != nil {
				return "", err
			}
		}
		reloads.Schedule("caddy")
		return fmt.Sprintf("provisioned Node.js %s app %s on %s (caddy) -> 127.0.0.1:%d", nodeVer, appName, domain, port), nil
	}

	reloads.Schedule("nginx")
	return fmt.Sprintf("provisioned Node.js %s app %s on %s -> 127.0.0.1:%d", nodeVer, appName, domain, port), nil
}

// RenderReverseProxyCaddyVhost generates a Caddyfile reverse proxy snippet with Auto-HTTPS & WebSocket support.
func RenderReverseProxyCaddyVhost(domain string, port int, ssl bool) string {
	label := domain
	if !ssl {
		label = "http://" + domain
	}
	return fmt.Sprintf(`# Managed by RivoCP Go Agent (rivocpd) — Reverse Proxy %s
%s {
	encode zstd gzip
	header {
		Strict-Transport-Security "max-age=31536000; includeSubDomains"
		X-Content-Type-Options "nosniff"
		-Server
	}
	reverse_proxy 127.0.0.1:%d
}
`, domain, label, port)
}

func writeCaddySnippet(availDir, enabledDir, filename, content string) error {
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
	_ = os.Remove(enabledPath)
	if runtime.GOOS == "windows" {
		return atomicWriteFile(enabledPath, []byte(content), 0o644)
	}
	return os.Symlink(availPath, enabledPath)
}

// RenderNodeAppNginxVhost generates an HTTP/2+3 NGINX reverse proxy vhost with full WebSocket support.
func RenderNodeAppNginxVhost(domain string, port int, ssl bool, certFile, keyFile, acmeWebroot string) string {
	proxyBlock := fmt.Sprintf(`    location / {
        proxy_pass http://127.0.0.1:%d;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 86400s;
    }
`, port)

	var b strings.Builder
	fmt.Fprintf(&b, "# Managed by RivoCP Go Agent (rivocpd) — Node.js App %s\n", domain)
	b.WriteString("server {\n    listen 80;\n    listen [::]:80;\n")
	fmt.Fprintf(&b, "    server_name %s;\n", domain)
	fmt.Fprintf(&b, "    location ^~ /.well-known/acme-challenge/ {\n        root %s;\n        try_files $uri =404;\n    }\n", acmeWebroot)
	if ssl {
		b.WriteString("    location / {\n        return 301 https://$host$request_uri;\n    }\n}\n\n")
		b.WriteString("server {\n    listen 443 ssl;\n    listen [::]:443 ssl;\n    listen 443 quic;\n    listen [::]:443 quic;\n    http2 on;\n    http3 on;\n")
		fmt.Fprintf(&b, "    server_name %s;\n", domain)
		fmt.Fprintf(&b, "    ssl_certificate %s;\n    ssl_certificate_key %s;\n", certFile, keyFile)
		b.WriteString("    ssl_protocols TLSv1.2 TLSv1.3;\n")
		b.WriteString("    add_header Alt-Svc 'h3=\":443\"; ma=86400' always;\n")
		b.WriteString("    add_header Strict-Transport-Security \"max-age=31536000\" always;\n")
		b.WriteString(proxyBlock)
		b.WriteString("}\n")
	} else {
		b.WriteString(proxyBlock)
		b.WriteString("}\n")
	}
	return b.String()
}
