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

func TestRenderStringSupportsAngleAndCurlyTmplVarsAndMissingValues(t *testing.T) {
	tpl := strings.Join([]string{
		"a=<tmpl_var name='domain'>",
		`b=<tmpl_var name="alias">`,
		"c=<tmpl_var name='php_socket'/>",
		"d={tmpl_var name='ssl_crt_file'}",
		"missing=<tmpl_var name='does_not_exist'>",
		"nilval=<tmpl_var name='nil_key'>",
	}, "\n")

	out := RenderString(tpl, map[string]any{
		"domain":       "example.org",
		"alias":        "www.example.org",
		"php_socket":   "/var/lib/php8.5-fpm/web1.sock",
		"ssl_crt_file": "/var/www/ssl/example.org.crt",
		"nil_key":      nil,
	})

	for _, want := range []string{
		"a=example.org",
		"b=www.example.org",
		"c=/var/lib/php8.5-fpm/web1.sock",
		"d=/var/www/ssl/example.org.crt",
		"missing=\n",
		"nilval=",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected output to contain %q, got:\n%s", want, out)
		}
	}
	for _, forbidden := range []string{"<tmpl_var", "{tmpl_var", "<no value>", "%!"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("rendered output contains unresolved artifact %q:\n%s", forbidden, out)
		}
	}
}

func TestRenderStringTruthyAndFalsyConditionsAndPathTraversalGuard(t *testing.T) {
	tpl := "<tmpl_if name='flag'>YES<tmpl_else>NO</tmpl_if>"
	cases := []struct {
		val  any
		want string
	}{
		{true, "YES"},
		{false, "NO"},
		{"y", "YES"},
		{"n", "NO"},
		{"no", "NO"},
		{"0", "NO"},
		{"", "NO"},
		{nil, "NO"},
		{1, "YES"},
		{0, "NO"},
	}
	for _, tc := range cases {
		if got := RenderString(tpl, map[string]any{"flag": tc.val}); got != tc.want {
			t.Fatalf("flag=%v: expected %q, got %q", tc.val, tc.want, got)
		}
	}

	// Path traversal in ResolvePath must never escape ConfDir / ConfCustomDir
	eng := NewEngine(t.TempDir(), t.TempDir())
	if _, ok := eng.ResolvePath("../../etc/passwd"); ok {
		t.Fatalf("expected path traversal lookup to return ok=false")
	}
}

