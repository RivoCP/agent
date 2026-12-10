package handlers

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
)

func TestHandleAppInstallAllCuratedDryRun(t *testing.T) {
	runner := execsafe.NewRunner(true)
	h := NewEnterpriseOpsHandler(runner, true)
	reloads := NewReloadQueue()

	for slug := range builtinAppSources {
		msg, err := h.Handle(context.Background(), datalog.Job{
			DBTable: "rivo_app_installations",
			Action:  "i",
			New: map[string]any{
				"app_slug":      slug,
				"domain":        "example.org",
				"document_root": "/var/www/clients/client1/web1",
				"install_path":  "/web",
				"database_name": "c1_" + slug + "_1",
			},
		}, reloads)
		if err != nil {
			t.Fatalf("dry-run failed for %s: %v", slug, err)
		}
		if !strings.Contains(msg, slug) {
			t.Fatalf("unexpected message for %s: %q", slug, msg)
		}
	}
}

func TestHandleAppInstallRejectsUnsafeInput(t *testing.T) {
	runner := execsafe.NewRunner(true)
	h := NewEnterpriseOpsHandler(runner, true)
	reloads := NewReloadQueue()

	cases := []map[string]any{
		{"app_slug": "wordpress", "domain": "example.org", "document_root": "/etc/passwd"},
		{"app_slug": "wordpress", "domain": "bad;domain", "document_root": "/var/www/clients/client1/web1"},
		{"app_slug": "../evil", "domain": "example.org", "document_root": "/var/www/clients/client1/web1"},
		{"app_slug": "unknown_app_xyz", "domain": "example.org", "document_root": "/var/www/clients/client1/web1"},
	}
	for i, tc := range cases {
		if _, err := h.Handle(context.Background(), datalog.Job{
			DBTable: "rivo_app_installations",
			Action:  "i",
			New:     tc,
		}, reloads); err == nil {
			t.Fatalf("case %d: expected error for unsafe input %+v", i, tc)
		}
	}
}

func TestExtractTarSafeStripsTopDirAndBlocksTraversal(t *testing.T) {
	// 1. Valid tar.gz with single top-level directory "wordpress/"
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	payload := []byte("<?php echo 'ok';")
	_ = tw.WriteHeader(&tar.Header{Name: "wordpress/index.php", Mode: 0o644, Size: int64(len(payload))})
	_, _ = tw.Write(payload)
	_ = tw.Close()
	_ = gz.Close()

	tmpArchive := filepath.Join(t.TempDir(), "wordpress.tar.gz")
	if err := os.WriteFile(tmpArchive, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	dest := t.TempDir()
	if err := extractArchiveFile(tmpArchive, "wordpress.tar.gz", dest); err != nil {
		t.Fatalf("extractArchiveFile failed: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dest, "index.php"))
	if err != nil || string(got) != string(payload) {
		t.Fatalf("expected stripped index.php, got err=%v content=%q", err, string(got))
	}

	// 2. Zip-Slip tar must be rejected
	var badBuf bytes.Buffer
	badTw := tar.NewWriter(&badBuf)
	_ = badTw.WriteHeader(&tar.Header{Name: "../../evil.php", Mode: 0o644, Size: 4})
	_, _ = badTw.Write([]byte("evil"))
	_ = badTw.Close()
	if err := extractTarSafe(bytes.NewReader(badBuf.Bytes()), t.TempDir()); err == nil {
		t.Fatal("expected path traversal error in extractTarSafe")
	}
}

func TestExtractZipSafeBlocksTraversal(t *testing.T) {
	zipPath := filepath.Join(t.TempDir(), "evil.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, _ := zw.Create("../../../pwn.txt")
	_, _ = w.Write([]byte("nope"))
	_ = zw.Close()
	_ = f.Close()

	if err := extractZipSafe(zipPath, t.TempDir()); err == nil {
		t.Fatal("expected zip path traversal error")
	}
}

func TestConfigureWordPressAndDotEnv(t *testing.T) {
	wpDir := t.TempDir()
	sample := `<?php
define( 'DB_NAME', 'database_name_here' );
define( 'DB_USER', 'username_here' );
define( 'DB_PASSWORD', 'password_here' );
define( 'DB_HOST', 'localhost' );
define( 'AUTH_KEY', 'put your unique phrase here' );
/* That's all, stop editing! Happy publishing. */
`
	if err := os.WriteFile(filepath.Join(wpDir, "wp-config-sample.php"), []byte(sample), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := configureWordPress(wpDir, "c1_wp_1", "c1_wp_1", "secret123"); err != nil {
		t.Fatalf("configureWordPress failed: %v", err)
	}
	out, err := os.ReadFile(filepath.Join(wpDir, "wp-config.php"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if !strings.Contains(s, "c1_wp_1") || !strings.Contains(s, "secret123") || !strings.Contains(s, "DISALLOW_FILE_EDIT") || strings.Contains(s, "put your unique phrase here") {
		t.Fatalf("unexpected wp-config.php:\n%s", s)
	}

	envDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(envDir, ".env.example"), []byte("APP_URL=http://localhost\nDB_DATABASE=laravel\nDB_USERNAME=root\nDB_PASSWORD=\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := configureDotEnv(envDir, "app.example.org", "c1_laravel_1", "c1_laravel_1", "pass999"); err != nil {
		t.Fatalf("configureDotEnv failed: %v", err)
	}
	envOut, _ := os.ReadFile(filepath.Join(envDir, ".env"))
	if !strings.Contains(string(envOut), "APP_URL=https://app.example.org") || !strings.Contains(string(envOut), "DB_PASSWORD=pass999") {
		t.Fatalf("unexpected .env:\n%s", string(envOut))
	}
}
