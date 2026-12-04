package formatter

import (
	"strings"
	"testing"
)

func TestFormatNginx(t *testing.T) {
	raw := "\n\nserver {\nlisten 443 ssl;\n\n\n# comment { ignored }\nlocation / {\nproxy_pass http://127.0.0.1:8088;\nadd_header X-Test \"{ok}\";\n\n}\n}\n"
	got := FormatNginx(raw)
	if strings.Contains(got, "\n\n\n") {
		t.Fatalf("expected collapsed blank lines, got:\n%s", got)
	}
	want := "    location / {\n        proxy_pass http://127.0.0.1:8088;\n        add_header X-Test \"{ok}\";\n    }\n"
	if !strings.Contains(got, want) {
		t.Fatalf("expected formatted block:\n%s\ngot:\n%s", want, got)
	}
}

func TestFormatApache(t *testing.T) {
	raw := "\n<VirtualHost *:8088>\nServerName drloki.fun\n<Directory /var/www/drloki.fun/web>\nAllowOverride All\n\n</Directory>\n</VirtualHost>\n"
	got := FormatApache(raw)
	want := "    <Directory /var/www/drloki.fun/web>\n        AllowOverride All\n    </Directory>\n</VirtualHost>\n"
	if !strings.Contains(got, want) {
		t.Fatalf("expected formatted apache block:\n%s\ngot:\n%s", want, got)
	}
}
