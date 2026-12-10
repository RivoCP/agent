package handlers

import (
	"strings"
	"testing"
)

// TestAllWebTemplatesHaveBalancedBracesAndZeroUnresolvedPlaceholders verifies every
// built-in Go template renderer (NGINX, Hybrid, Apache2, Caddy, PHP-FPM) across SSL,
// non-SSL, redirect, proxy, and custom-directive permutations.
func TestAllWebTemplatesHaveBalancedBracesAndZeroUnresolvedPlaceholders(t *testing.T) {
	specs := []WebSiteSpec{
		{
			Domain:          "plain.example.org",
			Subdomain:       "www",
			ServerMode:      "nginx",
			DocumentRoot:    "/var/www/clients/client1/web1",
			SystemUser:      "web1",
			SystemGroup:     "client1",
			PHPMode:         "php-fpm",
			PHPVersion:      "8.5",
			PHPSocket:       "/var/lib/php8.5-fpm/web1.sock",
			PMMode:          "ondemand",
			PMMaxChildren:   10,
			PMIdleTimeout:   10,
			SSL:             false,
			AcmeWebroot:     "/usr/local/rivocp/interface/acme",
			NginxDirectives: "add_header X-Rivo \"ok\";",
		},
		{
			Domain:           "ssl.example.org",
			Subdomain:        "www",
			AliasDomains:     []string{"alt.example.org"},
			ServerMode:       "hybrid",
			DocumentRoot:     "/var/www/clients/client1/web2",
			SystemUser:       "web2",
			SystemGroup:      "client1",
			PHPMode:          "php-fpm",
			PHPVersion:       "8.4",
			PHPSocket:        "/var/lib/php8.4-fpm/web2.sock",
			PMMode:           "dynamic",
			PMMaxChildren:    20,
			SSL:              true,
			SSLLetsEncrypt:   true,
			SSLHSTS:          true,
			RewriteToHTTPS:   true,
			SSLCertFile:      "/var/www/clients/client1/web2/ssl/ssl.example.org-le.crt",
			SSLKeyFile:       "/var/www/clients/client1/web2/ssl/ssl.example.org-le.key",
			BackendHost:      "127.0.0.1",
			BackendPort:      8088,
			AcmeWebroot:      "/usr/local/rivocp/interface/acme",
			ApacheDirectives: "Header set X-Backend \"apache\"",
		},
		{
			Domain:          "caddy.example.org",
			Subdomain:       "www",
			AliasDomains:    []string{"shop.example.org"},
			ServerMode:      "caddy",
			DocumentRoot:    "/var/www/clients/client1/web3",
			SystemUser:      "web3",
			SystemGroup:     "client1",
			PHPMode:         "php-fpm",
			PHPVersion:      "8.5",
			PHPSocket:       "/var/lib/php8.5-fpm/web3.sock",
			PMMode:          "ondemand",
			PMMaxChildren:   10,
			PMIdleTimeout:   15,
			SSL:             true,
			SSLLetsEncrypt:  true,
			SSLHSTS:         true,
			CaddyDirectives: "header X-Edge \"caddy\"",
		},
		{
			Domain:       "proxy.example.org",
			Subdomain:    "none",
			ServerMode:   "caddy",
			DocumentRoot: "/var/www/clients/client1/web4",
			SystemUser:   "web4",
			SystemGroup:  "client1",
			PHPMode:      "no",
			SSL:          false,
			RedirectType: "proxy",
			RedirectPath: "127.0.0.1:3000",
		},
	}

	forbidden := []string{"<tmpl_var", "{tmpl_var", "<tmpl_if", "<no value>", "%!s(", "%!d(", "%!(EXTRA", "MISSING)"}

	for _, s := range specs {
		outputs := map[string]string{
			"nginx":   RenderNginxVhost(s),
			"apache":  RenderApacheVhost(s),
			"caddy":   RenderCaddyVhost(s),
			"php-fpm": RenderPhpFpmPool(s),
		}
		for kind, out := range outputs {
			if strings.TrimSpace(out) == "" {
				t.Fatalf("%s/%s: rendered output is empty", s.Domain, kind)
			}
			for _, bad := range forbidden {
				if strings.Contains(out, bad) {
					t.Fatalf("%s/%s: contains unresolved placeholder/format error %q:\n%s", s.Domain, kind, bad, out)
				}
			}
			if kind == "nginx" || kind == "caddy" {
				openBraces := strings.Count(out, "{")
				closeBraces := strings.Count(out, "}")
				if openBraces != closeBraces {
					t.Fatalf("%s/%s: unbalanced braces (%d '{' vs %d '}'):\n%s", s.Domain, kind, openBraces, closeBraces, out)
				}
			}
		}
	}
}
