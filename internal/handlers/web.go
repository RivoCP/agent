package handlers

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
	"github.com/RivoCP/agent/internal/formatter"
)

type WebHandler struct {
	runner         *execsafe.Runner
	dryRun         bool
	NginxSitesDir  string
	ApacheSitesDir string
}

func NewWebHandler(runner *execsafe.Runner, dryRun bool) *WebHandler {
	return &WebHandler{
		runner:         runner,
		dryRun:         dryRun,
		NginxSitesDir:  "/etc/nginx/sites-enabled",
		ApacheSitesDir: "/etc/apache2/sites-enabled",
	}
}

func (h *WebHandler) Tables() []string {
	return []string{"web_domain", "rivo_web_site_profiles"}
}

func (h *WebHandler) Handle(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	domain := strField(job.New, "domain", strField(job.Old, "domain", ""))
	if domain == "" || strings.ContainsAny(domain, "/\\ \t\n\r") {
		return "", fmt.Errorf("web handler: invalid domain %q", domain)
	}

	vhostFile := filepath.Join(h.NginxSitesDir, "100-"+domain+".vhost")
	if job.Action == "d" {
		if !h.dryRun {
			_ = os.Remove(vhostFile)
		}
		reloads.Schedule("nginx")
		return fmt.Sprintf("removed vhost for %s", domain), nil
	}

	docRoot := strField(job.New, "document_root", "/var/www/"+domain) + "/web"
	raw := RenderNginxProxyVhost(domain, docRoot, "127.0.0.1", 8088)
	formatted := formatter.FormatNginx(raw)

	if !h.dryRun {
		if err := os.MkdirAll(h.NginxSitesDir, 0o755); err != nil {
			return "", err
		}
		tmp := vhostFile + ".tmp"
		if err := os.WriteFile(tmp, []byte(formatted), 0o644); err != nil {
			return "", err
		}
		if err := os.Rename(tmp, vhostFile); err != nil {
			return "", err
		}
	}

	reloads.Schedule("nginx")
	return fmt.Sprintf("provisioned pretty-formatted NGINX vhost for %s", domain), nil
}

// RenderNginxProxyVhost generates a hardened HTTP/2 + HTTP/3 QUIC NGINX reverse proxy vhost.
func RenderNginxProxyVhost(domain, webRoot, backendHost string, backendPort int) string {
	return fmt.Sprintf(`# Managed by RivoCP Go Agent (rivocpd) — %s
server {
    listen 80;
    listen [::]:80;
    server_name %s www.%s;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    listen [::]:443 ssl;
    listen 443 quic;
    listen [::]:443 quic;
    http2 on;
    http3 on;
    server_name %s www.%s;
    root %s;

    ssl_protocols TLSv1.2 TLSv1.3;
    add_header Alt-Svc 'h3=":443"; ma=86400' always;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "SAMEORIGIN" always;

    location ~* \.(css|js|jpg|jpeg|png|gif|ico|svg|webp|woff2)$ {
        expires 30d;
        access_log off;
        try_files $uri @apache_backend;
    }

    location / {
        try_files $uri @apache_backend;
    }

    location @apache_backend {
        proxy_pass http://%s:%d;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
`, domain, domain, domain, domain, domain, webRoot, backendHost, backendPort)
}
