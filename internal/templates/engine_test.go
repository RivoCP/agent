package templates

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnginePrefersConfCustomAndRendersDirectives(t *testing.T) {
	confDir := t.TempDir()
	customDir := t.TempDir()

	_ = os.WriteFile(filepath.Join(confDir, "nginx_vhost.conf.master"), []byte("default {tmpl_var name='domain'}"), 0o644)
	_ = os.WriteFile(filepath.Join(customDir, "nginx_vhost.conf.master"), []byte(
		"server {\n  server_name {tmpl_var name='domain'};\n  <tmpl_if name='ssl_enabled'>listen 443 ssl;<tmpl_else>listen 80;</tmpl_if>\n}",
	), 0o644)

	eng := NewEngine(confDir, customDir)
	out, ok, err := eng.RenderFile("nginx_vhost.conf.master", map[string]any{
		"domain":      "drloki.fun",
		"ssl_enabled": true,
	})
	if err != nil || !ok {
		t.Fatalf("RenderFile failed: ok=%t err=%v", ok, err)
	}
	if !strings.Contains(out, "server_name drloki.fun;") || !strings.Contains(out, "listen 443 ssl;") {
		t.Fatalf("unexpected rendered output:\n%s", out)
	}
}

