package handlers

import (
	"fmt"
	"strings"
)

// WebSiteSpec normalizes all fields from web_domain / rivo_web_site_profiles datalog payloads.
type WebSiteSpec struct {
	DomainID         int
	Domain           string
	Subdomain        string // "www", "*", "none"
	AliasDomains     []string
	Active           bool
	ServerMode       string // "hybrid", "nginx", "apache2", "caddy"
	DocumentRoot     string
	SystemUser       string
	SystemGroup      string
	PHPMode          string // "php-fpm", "no"
	PHPVersion       string // "8.5", "8.4", "8.3", "8.2", "8.1"
	PHPSocket        string
	PMMode           string // "ondemand", "dynamic", "static"
	PMMaxChildren    int
	PMIdleTimeout    int
	CustomPHPIni     string
	SSL              bool
	SSLLetsEncrypt   bool
	SSLHSTS          bool
	RewriteToHTTPS   bool
	EnableHTTP2      bool
	EnableHTTP3      bool
	ForceHTTP1       bool
	SecurityHeaders  bool
	BlockBadBots     bool
	BlockedIPs       []string
	SSLCertFile      string
	SSLKeyFile       string
	SSLCertPEM       string
	SSLKeyPEM        string
	SSLBundlePEM     string
	RedirectType     string // "", "R", "R=301", "L", "proxy"
	RedirectPath     string
	NginxDirectives  string
	ApacheDirectives string
	CaddyDirectives  string
	VhostProfile     string // "default", "wordpress", "laravel", "nextcloud", "spa", "proxy"
	BackendHost      string
	BackendPort      int
	AcmeWebroot      string
}

func (s WebSiteSpec) ServerNames() []string {
	names := []string{s.Domain}
	switch strings.ToLower(strings.TrimSpace(s.Subdomain)) {
	case "www":
		names = append(names, "www."+s.Domain)
	case "*":
		names = append(names, "*."+s.Domain)
	}
	for _, a := range s.AliasDomains {
		a = strings.TrimSpace(a)
		if a != "" && isSafeDomain(a) {
			names = append(names, a)
		}
	}
	return names
}

// RenderNginxVhost renders a complete NGINX vhost for either native "nginx" (FastCGI PHP-FPM)
// or "hybrid" (HTTP/2 + HTTP/3 QUIC reverse proxy to Apache2 backend) mode.
func RenderNginxVhost(s WebSiteSpec) string {
	var b strings.Builder
	names := strings.Join(s.ServerNames(), " ")
	webRoot := s.DocumentRoot + "/web"
	if s.VhostProfile == "laravel" {
		webRoot = s.DocumentRoot + "/web/public"
	}
	logDir := s.DocumentRoot + "/log"

	fmt.Fprintf(&b, "# Managed by RivoCP Go Agent (rivocpd) — %s (mode: %s)\n", s.Domain, s.ServerMode)

	// HTTP (Port 80) server block
	b.WriteString("server {\n")
	b.WriteString("    listen 80;\n")
	b.WriteString("    listen [::]:80;\n")
	fmt.Fprintf(&b, "    server_name %s;\n", names)
	fmt.Fprintf(&b, "    root %s;\n", webRoot)
	b.WriteString("    index index.php index.html index.htm;\n\n")
	fmt.Fprintf(&b, "    access_log %s/access.log combined;\n", logDir)
	fmt.Fprintf(&b, "    error_log %s/error.log warn;\n\n", logDir)

	// ACME HTTP-01 challenge location (always reachable on port 80)
	b.WriteString("    location ^~ /.well-known/acme-challenge/ {\n")
	fmt.Fprintf(&b, "        root %s;\n", s.AcmeWebroot)
	b.WriteString("        default_type \"text/plain\";\n")
	b.WriteString("        try_files $uri =404;\n")
	b.WriteString("    }\n\n")

	if s.SSL && s.RewriteToHTTPS {
		b.WriteString("    location / {\n")
		b.WriteString("        return 301 https://$host$request_uri;\n")
		b.WriteString("    }\n")
		b.WriteString("}\n")
	} else {
		writeNginxLocations(&b, s)
		b.WriteString("}\n")
	}

	// HTTPS (Port 443 + optional HTTP/2 & HTTP/3 QUIC) server block
	if s.SSL {
		b.WriteString("\nserver {\n")
		b.WriteString("    listen 443 ssl;\n")
		b.WriteString("    listen [::]:443 ssl;\n")
		if s.EnableHTTP3 && !s.ForceHTTP1 {
			b.WriteString("    listen 443 quic;\n")
			b.WriteString("    listen [::]:443 quic;\n")
		}
		if s.EnableHTTP2 && !s.ForceHTTP1 {
			b.WriteString("    http2 on;\n")
		}
		if s.EnableHTTP3 && !s.ForceHTTP1 {
			b.WriteString("    http3 on;\n")
		}
		fmt.Fprintf(&b, "    server_name %s;\n", names)
		fmt.Fprintf(&b, "    root %s;\n", webRoot)
		b.WriteString("    index index.php index.html index.htm;\n\n")
		fmt.Fprintf(&b, "    access_log %s/access.log combined;\n", logDir)
		fmt.Fprintf(&b, "    error_log %s/error.log warn;\n\n", logDir)
		fmt.Fprintf(&b, "    ssl_certificate %s;\n", s.SSLCertFile)
		fmt.Fprintf(&b, "    ssl_certificate_key %s;\n", s.SSLKeyFile)
		b.WriteString("    ssl_protocols TLSv1.2 TLSv1.3;\n")
		b.WriteString("    ssl_prefer_server_ciphers off;\n")
		b.WriteString("    ssl_session_cache shared:SSL:10m;\n")
		b.WriteString("    ssl_session_timeout 1d;\n\n")
		if s.EnableHTTP3 && !s.ForceHTTP1 {
			b.WriteString("    add_header Alt-Svc 'h3=\":443\"; ma=86400' always;\n")
		}
		if s.SSLHSTS {
			b.WriteString("    add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n")
		}
		if s.SecurityHeaders {
			b.WriteString("    add_header X-Content-Type-Options \"nosniff\" always;\n")
			b.WriteString("    add_header X-Frame-Options \"SAMEORIGIN\" always;\n")
			b.WriteString("    add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n")
			b.WriteString("    add_header Permissions-Policy \"geolocation=(), microphone=(), camera=()\" always;\n\n")
		}
		if len(s.BlockedIPs) > 0 {
			for _, ip := range s.BlockedIPs {
				fmt.Fprintf(&b, "    deny %s;\n", ip)
			}
			b.WriteString("\n")
		}
		if s.BlockBadBots {
			b.WriteString("    if ($http_user_agent ~* \"(GPTBot|Bytespider|CCBot|ClaudeBot|SemrushBot|AhrefsBot|MJ12bot|DotBot|PetalBot)\") {\n")
			b.WriteString("        return 403;\n")
			b.WriteString("    }\n\n")
		}

		writeNginxLocations(&b, s)
		b.WriteString("}\n")
	}

	return b.String()
}

func writeNginxLocations(b *strings.Builder, s WebSiteSpec) {
	// Block hidden dotfiles (.git, .env, .htaccess) except .well-known
	b.WriteString("    location ~ /\\.(?!well-known) {\n")
	b.WriteString("        deny all;\n")
	b.WriteString("        access_log off;\n")
	b.WriteString("        log_not_found off;\n")
	b.WriteString("    }\n\n")

	// Explicit redirect rule
	if s.RedirectType != "" && s.RedirectPath != "" {
		switch strings.ToUpper(s.RedirectType) {
		case "R=301":
			b.WriteString("    location / {\n")
			fmt.Fprintf(b, "        return 301 %s$request_uri;\n", s.RedirectPath)
			b.WriteString("    }\n")
			return
		case "R":
			b.WriteString("    location / {\n")
			fmt.Fprintf(b, "        return 302 %s$request_uri;\n", s.RedirectPath)
			b.WriteString("    }\n")
			return
		case "PROXY":
			b.WriteString("    location / {\n")
			fmt.Fprintf(b, "        proxy_pass %s;\n", s.RedirectPath)
			b.WriteString("        proxy_http_version 1.1;\n")
			b.WriteString("        proxy_set_header Upgrade $http_upgrade;\n")
			b.WriteString("        proxy_set_header Connection \"upgrade\";\n")
			b.WriteString("        proxy_set_header Host $host;\n")
			b.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
			b.WriteString("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
			b.WriteString("        proxy_set_header X-Forwarded-Proto $scheme;\n")
			b.WriteString("        proxy_ssl_server_name on;\n")
			b.WriteString("        proxy_read_timeout 300s;\n")
			b.WriteString("        proxy_send_timeout 300s;\n")
			b.WriteString("    }\n")
			if strings.TrimSpace(s.NginxDirectives) != "" {
				b.WriteString("\n    # Custom NGINX Directives\n")
				for _, line := range strings.Split(strings.TrimSpace(s.NginxDirectives), "\n") {
					b.WriteString("    " + strings.TrimSpace(line) + "\n")
				}
			}
			return
		}
	}

	if s.ServerMode == "hybrid" {
		b.WriteString("    location ~* \\.(css|js|jpg|jpeg|png|gif|ico|svg|webp|woff2)$ {\n")
		b.WriteString("        expires 30d;\n")
		b.WriteString("        access_log off;\n")
		b.WriteString("        try_files $uri @apache_backend;\n")
		b.WriteString("    }\n\n")
		b.WriteString("    location / {\n")
		b.WriteString("        try_files $uri @apache_backend;\n")
		b.WriteString("    }\n\n")
		b.WriteString("    location @apache_backend {\n")
		fmt.Fprintf(b, "        proxy_pass http://%s:%d;\n", s.BackendHost, s.BackendPort)
		b.WriteString("        proxy_set_header Host $host;\n")
		b.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
		b.WriteString("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
		b.WriteString("        proxy_set_header X-Forwarded-Proto $scheme;\n")
		b.WriteString("    }\n")
	} else {
		if s.VhostProfile == "wordpress" {
			b.WriteString("    location = /xmlrpc.php { deny all; access_log off; log_not_found off; }\n")
			b.WriteString("    location ~* /(?:uploads|files)/.*\\.php$ { deny all; }\n\n")
		} else if s.VhostProfile == "nextcloud" {
			b.WriteString("    client_max_body_size 10G;\n")
			b.WriteString("    location = /.well-known/carddav { return 301 $scheme://$host/remote.php/dav; }\n")
			b.WriteString("    location = /.well-known/caldav { return 301 $scheme://$host/remote.php/dav; }\n\n")
		}
		b.WriteString("    location / {\n")
		if s.VhostProfile == "spa" {
			b.WriteString("        try_files $uri $uri/ /index.html;\n")
		} else {
			b.WriteString("        try_files $uri $uri/ /index.php?$args;\n")
		}
		b.WriteString("    }\n")
		if s.PHPMode == "php-fpm" && s.PHPSocket != "" {
			b.WriteString("\n    location ~ \\.php$ {\n")
			b.WriteString("        try_files $uri =404;\n")
			b.WriteString("        include fastcgi_params;\n")
			b.WriteString("        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\n")
			fmt.Fprintf(b, "        fastcgi_pass unix:%s;\n", s.PHPSocket)
			b.WriteString("        fastcgi_intercept_errors on;\n")
			b.WriteString("    }\n")
		}
	}

	if strings.TrimSpace(s.NginxDirectives) != "" {
		b.WriteString("\n    # Custom NGINX Directives\n")
		for _, line := range strings.Split(strings.TrimSpace(s.NginxDirectives), "\n") {
			b.WriteString("    " + strings.TrimSpace(line) + "\n")
		}
	}
}

// RenderApacheVhost renders a complete Apache2 VirtualHost (for native "apache2" or "hybrid" backend mode).
func RenderApacheVhost(s WebSiteSpec) string {
	var b strings.Builder
	webRoot := s.DocumentRoot + "/web"
	logDir := s.DocumentRoot + "/log"
	aliases := s.ServerNames()[1:]

	listenPort := 80
	if s.ServerMode == "hybrid" {
		listenPort = s.BackendPort
	}

	fmt.Fprintf(&b, "# Managed by RivoCP Go Agent (rivocpd) — %s (mode: %s)\n", s.Domain, s.ServerMode)
	fmt.Fprintf(&b, "<VirtualHost *:%d>\n", listenPort)
	fmt.Fprintf(&b, "    ServerName %s\n", s.Domain)
	if len(aliases) > 0 {
		fmt.Fprintf(&b, "    ServerAlias %s\n", strings.Join(aliases, " "))
	}
	fmt.Fprintf(&b, "    DocumentRoot %s\n", webRoot)
	fmt.Fprintf(&b, "    ErrorLog %s/error.log\n", logDir)
	fmt.Fprintf(&b, "    CustomLog %s/access.log combined\n\n", logDir)

	fmt.Fprintf(&b, "    <Directory %s>\n", webRoot)
	b.WriteString("        Options -Indexes +FollowSymLinks\n")
	b.WriteString("        AllowOverride All\n")
	b.WriteString("        Require all granted\n")
	b.WriteString("    </Directory>\n")

	if s.PHPMode == "php-fpm" && s.PHPSocket != "" {
		b.WriteString("\n    <FilesMatch \\.php$>\n")
		fmt.Fprintf(&b, "        SetHandler \"proxy:unix:%s|fcgi://localhost\"\n", s.PHPSocket)
		b.WriteString("    </FilesMatch>\n")
	}

	if s.ServerMode == "apache2" && s.SSL && s.RewriteToHTTPS {
		b.WriteString("\n    RewriteEngine On\n")
		b.WriteString("    RewriteCond %{REQUEST_URI} !^/\\.well-known/acme-challenge/\n")
		b.WriteString("    RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]\n")
	}

	if strings.TrimSpace(s.ApacheDirectives) != "" {
		b.WriteString("\n    # Custom Apache Directives\n")
		for _, line := range strings.Split(strings.TrimSpace(s.ApacheDirectives), "\n") {
			b.WriteString("    " + strings.TrimSpace(line) + "\n")
		}
	}

	b.WriteString("</VirtualHost>\n")

	// In native apache2 mode (not behind NGINX), also emit the :443 SSL VirtualHost.
	if s.ServerMode == "apache2" && s.SSL {
		b.WriteString("\n<VirtualHost *:443>\n")
		fmt.Fprintf(&b, "    ServerName %s\n", s.Domain)
		if len(aliases) > 0 {
			fmt.Fprintf(&b, "    ServerAlias %s\n", strings.Join(aliases, " "))
		}
		fmt.Fprintf(&b, "    DocumentRoot %s\n", webRoot)
		fmt.Fprintf(&b, "    ErrorLog %s/error.log\n", logDir)
		fmt.Fprintf(&b, "    CustomLog %s/access.log combined\n\n", logDir)
		b.WriteString("    SSLEngine on\n")
		fmt.Fprintf(&b, "    SSLCertificateFile %s\n", s.SSLCertFile)
		fmt.Fprintf(&b, "    SSLCertificateKeyFile %s\n", s.SSLKeyFile)
		b.WriteString("    SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\n")
		if s.SSLHSTS {
			b.WriteString("    Header always set Strict-Transport-Security \"max-age=31536000; includeSubDomains\"\n")
		}
		b.WriteString("    Header always set X-Content-Type-Options \"nosniff\"\n")
		b.WriteString("    Header always set X-Frame-Options \"SAMEORIGIN\"\n\n")

		fmt.Fprintf(&b, "    <Directory %s>\n", webRoot)
		b.WriteString("        Options -Indexes +FollowSymLinks\n")
		b.WriteString("        AllowOverride All\n")
		b.WriteString("        Require all granted\n")
		b.WriteString("    </Directory>\n")

		if s.PHPMode == "php-fpm" && s.PHPSocket != "" {
			b.WriteString("\n    <FilesMatch \\.php$>\n")
			fmt.Fprintf(&b, "        SetHandler \"proxy:unix:%s|fcgi://localhost\"\n", s.PHPSocket)
			b.WriteString("    </FilesMatch>\n")
		}
		b.WriteString("</VirtualHost>\n")
	}

	return b.String()
}

// RenderPhpFpmPool generates a hardened per-site PHP-FPM pool configuration with open_basedir chrooting.
func RenderPhpFpmPool(s WebSiteSpec) string {
	var b strings.Builder
	openBasedir := fmt.Sprintf("%s/web:%s/private:%s/tmp:/usr/share/php:/usr/share/pear", s.DocumentRoot, s.DocumentRoot, s.DocumentRoot)

	fmt.Fprintf(&b, "; Managed by RivoCP Go Agent (rivocpd) — %s\n", s.Domain)
	fmt.Fprintf(&b, "[%s]\n", s.SystemUser)
	fmt.Fprintf(&b, "listen = %s\n", s.PHPSocket)
	b.WriteString("listen.owner = www-data\n")
	b.WriteString("listen.group = www-data\n")
	b.WriteString("listen.mode = 0660\n\n")

	fmt.Fprintf(&b, "user = %s\n", s.SystemUser)
	fmt.Fprintf(&b, "group = %s\n\n", s.SystemGroup)

	fmt.Fprintf(&b, "pm = %s\n", s.PMMode)
	fmt.Fprintf(&b, "pm.max_children = %d\n", s.PMMaxChildren)
	if s.PMMode == "ondemand" {
		fmt.Fprintf(&b, "pm.process_idle_timeout = %ds\n", s.PMIdleTimeout)
	}
	b.WriteString("pm.max_requests = 500\n\n")

	fmt.Fprintf(&b, "chdir = %s/web\n", s.DocumentRoot)
	fmt.Fprintf(&b, "php_admin_value[open_basedir] = %s\n", openBasedir)
	fmt.Fprintf(&b, "php_admin_value[upload_tmp_dir] = %s/tmp\n", s.DocumentRoot)
	fmt.Fprintf(&b, "php_admin_value[session.save_path] = %s/tmp\n", s.DocumentRoot)
	fmt.Fprintf(&b, "php_admin_value[sys_temp_dir] = %s/tmp\n", s.DocumentRoot)
	b.WriteString("php_admin_value[disable_functions] = exec,passthru,shell_exec,system,proc_open,popen\n")
	b.WriteString("php_admin_flag[allow_url_include] = off\n")
	b.WriteString("php_admin_flag[expose_php] = off\n")

	if strings.TrimSpace(s.CustomPHPIni) != "" {
		b.WriteString("\n; Custom PHP Settings\n")
		for _, line := range strings.Split(strings.TrimSpace(s.CustomPHPIni), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, ";") || strings.HasPrefix(trimmed, "#") {
				continue
			}
			if k, v, ok := strings.Cut(trimmed, "="); ok {
				fmt.Fprintf(&b, "php_admin_value[%s] = %s\n", strings.TrimSpace(k), strings.TrimSpace(v))
			}
		}
	}

	return b.String()
}

// RenderCaddyVhost renders a complete Caddyfile site block with native Auto-HTTPS,
// HTTP/3 QUIC, Zstd/Gzip compression, PHP-FPM FastCGI, dotfile protection, and security headers.
func RenderCaddyVhost(s WebSiteSpec) string {
	var b strings.Builder
	names := s.ServerNames()
	webRoot := s.DocumentRoot + "/web"
	if s.VhostProfile == "laravel" {
		webRoot = s.DocumentRoot + "/web/public"
	}
	logDir := s.DocumentRoot + "/log"

	siteLabels := make([]string, 0, len(names))
	for _, n := range names {
		if !s.SSL {
			siteLabels = append(siteLabels, "http://"+n)
		} else {
			siteLabels = append(siteLabels, n)
		}
	}

	fmt.Fprintf(&b, "# Managed by RivoCP Go Agent (rivocpd) — %s (mode: caddy)\n", s.Domain)
	fmt.Fprintf(&b, "%s {\n", strings.Join(siteLabels, ", "))
	fmt.Fprintf(&b, "\troot * %s\n", webRoot)
	b.WriteString("\tencode zstd gzip\n\n")

	// TLS: automatic HTTPS by default; use custom certificate files when provided without Let's Encrypt
	if s.SSL && !s.SSLLetsEncrypt && s.SSLCertFile != "" && s.SSLKeyFile != "" && strings.TrimSpace(s.SSLCertPEM) != "" {
		fmt.Fprintf(&b, "\ttls %s %s\n\n", s.SSLCertFile, s.SSLKeyFile)
	}

	// Access logging
	b.WriteString("\tlog {\n")
	fmt.Fprintf(&b, "\t\toutput file %s/access.log\n", logDir)
	b.WriteString("\t}\n\n")

	// Security headers
	b.WriteString("\theader {\n")
	if s.SSL && s.SSLHSTS {
		b.WriteString("\t\tStrict-Transport-Security \"max-age=31536000; includeSubDomains\"\n")
	}
	b.WriteString("\t\tX-Content-Type-Options \"nosniff\"\n")
	b.WriteString("\t\tX-Frame-Options \"SAMEORIGIN\"\n")
	b.WriteString("\t\tReferrer-Policy \"strict-origin-when-cross-origin\"\n")
	b.WriteString("\t\t-Server\n")
	b.WriteString("\t}\n\n")

	// Block hidden dotfiles (.git, .env, .htaccess) except .well-known
	b.WriteString("\t@dotfiles path_regexp ^/\\.(?!well-known)\n")
	b.WriteString("\trespond @dotfiles 403\n\n")

	// Redirect / reverse proxy rules or PHP-FPM + static file server
	handled := false
	if s.RedirectType != "" && s.RedirectPath != "" {
		switch strings.ToUpper(s.RedirectType) {
		case "R=301":
			fmt.Fprintf(&b, "\tredir %s{uri} permanent\n", s.RedirectPath)
			handled = true
		case "R":
			fmt.Fprintf(&b, "\tredir %s{uri} temporary\n", s.RedirectPath)
			handled = true
		case "PROXY":
			fmt.Fprintf(&b, "\treverse_proxy %s\n", s.RedirectPath)
			handled = true
		}
	}

	if !handled {
		if s.VhostProfile == "wordpress" {
			b.WriteString("\t@wpblocked path /xmlrpc.php /wp-config.php /wp-content/uploads/*.php\n")
			b.WriteString("\trespond @wpblocked 403\n\n")
		} else if s.VhostProfile == "nextcloud" {
			b.WriteString("\tredir /.well-known/carddav /remote.php/dav 301\n")
			b.WriteString("\tredir /.well-known/caldav /remote.php/dav 301\n\n")
		} else if s.VhostProfile == "spa" {
			b.WriteString("\ttry_files {path} /index.html\n")
		}
		if s.PHPMode == "php-fpm" && s.PHPSocket != "" && s.VhostProfile != "spa" {
			fmt.Fprintf(&b, "\tphp_fastcgi unix/%s\n", s.PHPSocket)
		}
		b.WriteString("\tfile_server\n")
	}

	if strings.TrimSpace(s.CaddyDirectives) != "" {
		b.WriteString("\n\t# Custom Caddy Directives\n")
		for _, line := range strings.Split(strings.TrimSpace(s.CaddyDirectives), "\n") {
			b.WriteString("\t" + strings.TrimSpace(line) + "\n")
		}
	}

	b.WriteString("}\n")
	return b.String()
}
