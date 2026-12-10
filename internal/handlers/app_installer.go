package handlers

import (
	"archive/tar"
	"archive/zip"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/RivoCP/agent/internal/datalog"
)

const maxAppArchiveBytes = 250 * 1024 * 1024 // 250 MiB hard download cap

var (
	reAppSlug         = regexp.MustCompile(`^[a-z0-9_-]{2,32}$`)
	reComposerPackage = regexp.MustCompile(`^[a-z0-9_.-]+/[a-z0-9_.-]+$`)
	reSafeDBIdent     = regexp.MustCompile(`^[a-z0-9_]{3,64}$`)
	reSafeUnixUser    = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,31}$`)
)

type appSourceSpec struct {
	SourceType         string
	SourceURL          string
	ComposerPackage    string
	GitHubRepo         string
	GitHubAssetPattern string
	NeedsDB            bool
}

var builtinAppSources = map[string]appSourceSpec{
	"wordpress":  {SourceType: "archive", SourceURL: "https://wordpress.org/latest.tar.gz", NeedsDB: true},
	"nextcloud":  {SourceType: "archive", SourceURL: "https://download.nextcloud.com/server/releases/latest.tar.bz2", NeedsDB: true},
	"laravel":    {SourceType: "composer", ComposerPackage: "laravel/laravel", NeedsDB: true},
	"matomo":     {SourceType: "archive", SourceURL: "https://builds.matomo.org/matomo-latest.tar.gz", NeedsDB: true},
	"bookstack":  {SourceType: "github_release", GitHubRepo: "BookStackApp/BookStack", GitHubAssetPattern: "tarball", NeedsDB: true},
	"joomla":     {SourceType: "github_release", GitHubRepo: "joomla/joomla-cms", GitHubAssetPattern: "Full_Package.tar.gz", NeedsDB: true},
	"drupal":     {SourceType: "composer", ComposerPackage: "drupal/recommended-project", NeedsDB: true},
	"mediawiki":  {SourceType: "archive", SourceURL: "https://releases.wikimedia.org/mediawiki/1.43/mediawiki-1.43.0.tar.gz", NeedsDB: true},
	"typo3":      {SourceType: "composer", ComposerPackage: "typo3/cms-base-distribution", NeedsDB: true},
	"contao":     {SourceType: "composer", ComposerPackage: "contao/managed-edition", NeedsDB: true},
	"flarum":     {SourceType: "composer", ComposerPackage: "flarum/flarum", NeedsDB: true},
	"prestashop": {SourceType: "github_release", GitHubRepo: "PrestaShop/PrestaShop", GitHubAssetPattern: ".zip", NeedsDB: true},
	"grav":       {SourceType: "github_release", GitHubRepo: "getgrav/grav", GitHubAssetPattern: "grav-admin-v", NeedsDB: false},
	"freshrss":   {SourceType: "github_release", GitHubRepo: "FreshRSS/FreshRSS", GitHubAssetPattern: "tarball", NeedsDB: true},
}

// handleAppInstall deploys curated 1-click PHP web apps from official upstream sources
// (archive, Composer, or GitHub Releases), provisions a MariaDB database if required,
// generates initial config files (wp-config.php / .env), and fixes ownership.
func (h *EnterpriseOpsHandler) handleAppInstall(ctx context.Context, job datalog.Job) (string, error) {
	appSlug := strings.ToLower(strings.TrimSpace(strField(job.New, "app_slug", "")))
	domain := strings.ToLower(strings.TrimSpace(strField(job.New, "domain", "")))
	docRoot := filepath.Clean(strings.TrimSpace(strField(job.New, "document_root", "")))
	installPath := strings.TrimSpace(strField(job.New, "install_path", "/web"))
	sysUser := strings.TrimSpace(strField(job.New, "system_user", ""))
	sysGroup := strings.TrimSpace(strField(job.New, "system_group", ""))
	dbName := strings.ToLower(strings.TrimSpace(strField(job.New, "database_name", "")))

	if !reAppSlug.MatchString(appSlug) || !isSafeDomain(domain) || !strings.HasPrefix(filepath.ToSlash(docRoot), "/var/www/") || strings.Contains(docRoot, "..") {
		return "", fmt.Errorf("app_install: invalid app=%q domain=%q docRoot=%q", appSlug, domain, docRoot)
	}

	// Resolve source specification from job payload or built-in defaults
	spec := builtinAppSources[appSlug]
	if st := strings.ToLower(strings.TrimSpace(strField(job.New, "source_type", ""))); st != "" {
		spec.SourceType = st
	}
	if su := strings.TrimSpace(strField(job.New, "source_url", "")); su != "" {
		spec.SourceURL = su
	}
	if cp := strings.TrimSpace(strField(job.New, "composer_package", "")); cp != "" {
		spec.ComposerPackage = cp
	}
	if gr := strings.TrimSpace(strField(job.New, "github_repo", "")); gr != "" {
		spec.GitHubRepo = gr
	}
	if gp := strings.TrimSpace(strField(job.New, "github_asset_pattern", "")); gp != "" {
		spec.GitHubAssetPattern = gp
	}
	if _, hasNeedsDB := job.New["needs_db"]; hasNeedsDB {
		spec.NeedsDB = boolField(job.New, "needs_db", spec.NeedsDB)
	}

	if spec.SourceType == "" {
		return "", fmt.Errorf("app_install: unsupported app %q (no source_type)", appSlug)
	}

	// Safely resolve target directory inside docRoot
	relInstall := strings.TrimLeft(filepath.ToSlash(filepath.Clean("/"+installPath)), "/")
	if relInstall == "" || strings.Contains(relInstall, "..") {
		relInstall = "web"
	}
	targetDir := filepath.Join(docRoot, filepath.FromSlash(relInstall))
	if !strings.HasPrefix(filepath.Clean(targetDir), filepath.Clean(docRoot)) {
		return "", fmt.Errorf("app_install: target %q escapes docRoot %q", targetDir, docRoot)
	}

	if h.dryRun {
		return fmt.Sprintf("dry-run: install %s (%s) for %s into %s (db=%s)", appSlug, spec.SourceType, domain, targetDir, dbName), nil
	}

	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return "", fmt.Errorf("app_install: mkdir %s: %w", targetDir, err)
	}

	// 1. Download / install application files from official upstream
	switch spec.SourceType {
	case "archive":
		if !strings.HasPrefix(spec.SourceURL, "https://") {
			return "", fmt.Errorf("app_install: archive source_url must be https:// (%q)", spec.SourceURL)
		}
		if err := downloadAndExtractArchive(ctx, spec.SourceURL, targetDir); err != nil {
			return "", fmt.Errorf("app_install: %s archive: %w", appSlug, err)
		}

	case "github_release":
		if !reOwnerRepo.MatchString(spec.GitHubRepo) {
			return "", fmt.Errorf("app_install: invalid github_repo %q", spec.GitHubRepo)
		}
		dlURL, err := resolveGitHubReleaseURL(ctx, spec.GitHubRepo, spec.GitHubAssetPattern)
		if err != nil {
			return "", fmt.Errorf("app_install: resolve github release %s: %w", spec.GitHubRepo, err)
		}
		if err := downloadAndExtractArchive(ctx, dlURL, targetDir); err != nil {
			return "", fmt.Errorf("app_install: extract %s: %w", appSlug, err)
		}

	case "composer":
		if !reComposerPackage.MatchString(spec.ComposerPackage) {
			return "", fmt.Errorf("app_install: invalid composer_package %q", spec.ComposerPackage)
		}
		if _, err := h.runner.Run(ctx, "composer", "create-project", spec.ComposerPackage, targetDir, "--no-interaction", "--prefer-dist"); err != nil {
			return "", fmt.Errorf("app_install: composer create-project %s: %w", spec.ComposerPackage, err)
		}

	default:
		return "", fmt.Errorf("app_install: unknown source_type %q", spec.SourceType)
	}

	// 2. Provision MariaDB database & dedicated user if required
	dbPass := ""
	dbUser := ""
	if spec.NeedsDB && reSafeDBIdent.MatchString(dbName) {
		dbUser = dbName
		if len(dbUser) > 32 {
			dbUser = dbUser[:32]
		}
		dbPass = randomHexSecret(16)
		sqlStmt := fmt.Sprintf(
			"CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci; "+
				"CREATE USER IF NOT EXISTS '%s'@'localhost' IDENTIFIED BY '%s'; "+
				"ALTER USER '%s'@'localhost' IDENTIFIED BY '%s'; "+
				"GRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'localhost'; FLUSH PRIVILEGES;",
			dbName, dbUser, dbPass, dbUser, dbPass, dbName, dbUser,
		)
		if _, err := h.runner.Run(ctx, "mysql", "-e", sqlStmt); err != nil {
			// Non-fatal fallback: try mariadb binary if mysql symlink is absent
			_, _ = h.runner.Run(ctx, "mariadb", "-e", sqlStmt)
		}
	}

	// 3. Generate initial hardened app config
	switch appSlug {
	case "wordpress":
		_ = configureWordPress(targetDir, dbName, dbUser, dbPass)
	case "laravel", "bookstack":
		_ = configureDotEnv(targetDir, domain, dbName, dbUser, dbPass)
		if _, err := os.Stat(filepath.Join(targetDir, "artisan")); err == nil {
			_, _ = h.runner.Run(ctx, "php", filepath.Join(targetDir, "artisan"), "key:generate", "--force")
		}
	}

	// 4. Enforce isolated domain ownership
	if reSafeUnixUser.MatchString(sysUser) && reSafeUnixUser.MatchString(sysGroup) {
		_, _ = h.runner.Run(ctx, "chown", "-R", sysUser+":"+sysGroup, targetDir)
	}

	return fmt.Sprintf("installed %s (%s) for %s into %s (db=%s)", appSlug, spec.SourceType, domain, targetDir, dbName), nil
}

func randomHexSecret(numBytes int) string {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("rivo%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func resolveGitHubReleaseURL(ctx context.Context, repo, assetPattern string) (string, error) {
	apiURL := "https://api.github.com/repos/" + repo + "/releases/latest"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "RivoCP-Agent/0.1")

	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("github api status %d", resp.StatusCode)
	}

	var rel struct {
		TarballURL string `json:"tarball_url"`
		Assets     []struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2*1024*1024)).Decode(&rel); err != nil {
		return "", err
	}

	if assetPattern != "" && assetPattern != "tarball" {
		for _, a := range rel.Assets {
			if strings.Contains(a.Name, assetPattern) && strings.HasPrefix(a.BrowserDownloadURL, "https://") {
				return a.BrowserDownloadURL, nil
			}
		}
	}
	if strings.HasPrefix(rel.TarballURL, "https://") {
		return rel.TarballURL, nil
	}
	return "", fmt.Errorf("no matching release asset found for %s (pattern=%q)", repo, assetPattern)
}

func downloadAndExtractArchive(ctx context.Context, url, destDir string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "RivoCP-Agent/0.1")

	client := &http.Client{Timeout: 120 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: http %d", url, resp.StatusCode)
	}

	tmpFile, err := os.CreateTemp("", "rivocp-app-*")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	if _, err := io.Copy(tmpFile, io.LimitReader(resp.Body, maxAppArchiveBytes)); err != nil {
		tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}

	return extractArchiveFile(tmpPath, url, destDir)
}

func extractArchiveFile(archivePath, hintName, destDir string) error {
	lower := strings.ToLower(hintName)
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	header := make([]byte, 4)
	n, _ := f.Read(header)
	_ = f.Close()

	// Detect format by magic bytes first, then filename hint
	isZip := (n >= 2 && header[0] == 'P' && header[1] == 'K') || strings.HasSuffix(lower, ".zip")
	isGzip := (n >= 2 && header[0] == 0x1f && header[1] == 0x8b) || strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz")
	isBzip2 := (n >= 3 && header[0] == 'B' && header[1] == 'Z' && header[2] == 'h') || strings.HasSuffix(lower, ".tar.bz2")

	if isZip {
		return extractZipSafe(archivePath, destDir)
	}
	if isGzip {
		rf, err := os.Open(archivePath)
		if err != nil {
			return err
		}
		defer rf.Close()
		gz, err := gzip.NewReader(rf)
		if err != nil {
			return err
		}
		defer gz.Close()
		return extractTarSafe(gz, destDir)
	}
	if isBzip2 {
		rf, err := os.Open(archivePath)
		if err != nil {
			return err
		}
		defer rf.Close()
		return extractTarSafe(bzip2.NewReader(rf), destDir)
	}
	return fmt.Errorf("unsupported archive format for %s", hintName)
}

// extractTarSafe extracts a tar stream into destDir with strict Zip-Slip protection
// and automatically strips a single common top-level directory (e.g. "wordpress/").
func extractTarSafe(r io.Reader, destDir string) error {
	stageDir, err := os.MkdirTemp("", "rivocp-stage-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stageDir)

	tr := tar.NewReader(r)
	cleanStage := filepath.Clean(stageDir) + string(os.PathSeparator)

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		target := filepath.Clean(filepath.Join(stageDir, hdr.Name))
		if !strings.HasPrefix(target, cleanStage) {
			return fmt.Errorf("archive path traversal blocked: %q", hdr.Name)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode)&0o755|0o600)
			if err != nil {
				return err
			}
			if _, err := io.Copy(out, io.LimitReader(tr, maxAppArchiveBytes)); err != nil {
				out.Close()
				return err
			}
			out.Close()
		}
	}

	return moveStagedContent(stageDir, destDir)
}

func extractZipSafe(zipPath, destDir string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()

	stageDir, err := os.MkdirTemp("", "rivocp-stage-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stageDir)
	cleanStage := filepath.Clean(stageDir) + string(os.PathSeparator)

	for _, f := range zr.File {
		target := filepath.Clean(filepath.Join(stageDir, f.Name))
		if !strings.HasPrefix(target, cleanStage) {
			return fmt.Errorf("zip path traversal blocked: %q", f.Name)
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			rc.Close()
			return err
		}
		_, copyErr := io.Copy(out, io.LimitReader(rc, maxAppArchiveBytes))
		out.Close()
		rc.Close()
		if copyErr != nil {
			return copyErr
		}
	}

	return moveStagedContent(stageDir, destDir)
}

func moveStagedContent(stageDir, destDir string) error {
	entries, err := os.ReadDir(stageDir)
	if err != nil {
		return err
	}
	srcRoot := stageDir
	if len(entries) == 1 && entries[0].IsDir() {
		srcRoot = filepath.Join(stageDir, entries[0].Name())
	}
	return filepath.Walk(srcRoot, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcRoot, path)
		if err != nil || rel == "." {
			return err
		}
		dst := filepath.Join(destDir, rel)
		if info.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm()|0o600)
		if err != nil {
			return err
		}
		defer out.Close()
		_, err = io.Copy(out, in)
		return err
	})
}

func configureWordPress(targetDir, dbName, dbUser, dbPass string) error {
	sample := filepath.Join(targetDir, "wp-config-sample.php")
	raw, err := os.ReadFile(sample)
	if err != nil {
		return err
	}
	content := string(raw)
	content = strings.ReplaceAll(content, "database_name_here", dbName)
	content = strings.ReplaceAll(content, "username_here", dbUser)
	content = strings.ReplaceAll(content, "password_here", dbPass)
	content = strings.ReplaceAll(content, "'localhost'", "'127.0.0.1'")
	for strings.Contains(content, "put your unique phrase here") {
		content = strings.Replace(content, "put your unique phrase here", randomHexSecret(32), 1)
	}
	content = strings.Replace(
		content,
		"/* That's all, stop editing!",
		"define( 'DISALLOW_FILE_EDIT', true );\n\n/* That's all, stop editing!",
		1,
	)
	return atomicWriteFile(filepath.Join(targetDir, "wp-config.php"), []byte(content), 0o640)
}

func configureDotEnv(targetDir, domain, dbName, dbUser, dbPass string) error {
	envPath := filepath.Join(targetDir, ".env")
	if _, err := os.Stat(envPath); os.IsNotExist(err) {
		if ex, err := os.ReadFile(filepath.Join(targetDir, ".env.example")); err == nil {
			_ = os.WriteFile(envPath, ex, 0o640)
		}
	}
	raw, err := os.ReadFile(envPath)
	if err != nil {
		return err
	}
	lines := strings.Split(string(raw), "\n")
	replacements := map[string]string{
		"APP_URL":       "https://" + domain,
		"DB_CONNECTION": "mysql",
		"DB_HOST":       "127.0.0.1",
		"DB_PORT":       "3306",
		"DB_DATABASE":   dbName,
		"DB_USERNAME":   dbUser,
		"DB_PASSWORD":   dbPass,
	}
	for i, line := range lines {
		for k, v := range replacements {
			if strings.HasPrefix(line, k+"=") || strings.HasPrefix(line, "# "+k+"=") {
				lines[i] = k + "=" + v
			}
		}
	}
	return atomicWriteFile(envPath, []byte(strings.Join(lines, "\n")), 0o640)
}
