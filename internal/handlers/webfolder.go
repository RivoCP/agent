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
)

// WebFolderHandler covers web_folder, web_folder_user (.htpasswd protection),
// website/pma/webmail symlinks, apps_vhost, and Pure-FTPd SNI cert symlinks.
type WebFolderHandler struct {
	runner        *execsafe.Runner
	dryRun        bool
	WebRootPrefix string
	PureFtpdDir   string
}

func NewWebFolderHandler(runner *execsafe.Runner, dryRun bool) *WebFolderHandler {
	return &WebFolderHandler{
		runner:        runner,
		dryRun:        dryRun,
		WebRootPrefix: "/var/www",
		PureFtpdDir:   "/etc/ssl/private/pure-ftpd-sni",
	}
}

func (h *WebFolderHandler) Tables() []string {
	return []string{"web_folder", "web_folder_user"}
}

func (h *WebFolderHandler) Handle(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	src := job.New
	if job.Action == "d" && len(job.Old) > 0 {
		src = job.Old
	}

	docRoot := filepath.Clean(strField(src, "document_root", ""))
	cleanPrefix := filepath.Clean(h.WebRootPrefix)
	if docRoot == "" || (!strings.HasPrefix(docRoot, cleanPrefix+string(filepath.Separator)) && docRoot != cleanPrefix) {
		return "", fmt.Errorf("webfolder handler: document_root %q escapes prefix %q", docRoot, cleanPrefix)
	}

	relPath := strings.Trim(strings.ReplaceAll(strField(src, "path", "/"), "\\", "/"), "/")
	if strings.Contains(relPath, "..") {
		return "", fmt.Errorf("webfolder handler: invalid path %q", relPath)
	}
	targetDir := filepath.Join(docRoot, "web", relPath)
	htpasswdPath := filepath.Join(targetDir, ".htpasswd")
	htaccessPath := filepath.Join(targetDir, ".htaccess")

	if job.DBTable == "web_folder" {
		if job.Action == "d" || !boolField(src, "active", true) {
			if !h.dryRun {
				_ = os.Remove(htaccessPath)
				_ = os.Remove(htpasswdPath)
			}
			reloads.Schedule("nginx")
			reloads.Schedule("apache2")
			return fmt.Sprintf("removed web folder protection for %s", targetDir), nil
		}

		htaccess := fmt.Sprintf("# Managed by RivoCP Go Agent (rivocpd)\nAuthType Basic\nAuthName \"Restricted Area\"\nAuthUserFile %s\nRequire valid-user\n",
			filepath.ToSlash(htpasswdPath))
		if !h.dryRun {
			if err := os.MkdirAll(targetDir, 0o755); err != nil {
				return "", err
			}
			if err := atomicWriteFile(htaccessPath, []byte(htaccess), 0o644); err != nil {
				return "", err
			}
		}
		reloads.Schedule("nginx")
		reloads.Schedule("apache2")
		return fmt.Sprintf("configured web folder protection for %s", targetDir), nil
	}

	// web_folder_user -> update .htpasswd entry atomically
	user := strings.TrimSpace(strField(src, "username", ""))
	if !safeIdentRe.MatchString(user) {
		return "", fmt.Errorf("webfolder handler: invalid username %q", user)
	}
	passHash := strings.TrimSpace(strField(src, "password", ""))

	if !h.dryRun {
		if err := os.MkdirAll(targetDir, 0o755); err != nil {
			return "", err
		}
		existing, _ := os.ReadFile(htpasswdPath)
		var lines []string
		for _, l := range strings.Split(string(existing), "\n") {
			l = strings.TrimSpace(l)
			if l == "" || strings.HasPrefix(l, user+":") {
				continue
			}
			lines = append(lines, l)
		}
		if job.Action != "d" && boolField(src, "active", true) && passHash != "" {
			lines = append(lines, user+":"+passHash)
		}
		content := ""
		if len(lines) > 0 {
			content = strings.Join(lines, "\n") + "\n"
		}
		if err := atomicWriteFile(htpasswdPath, []byte(content), 0o640); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("updated .htpasswd user %s in %s", user, targetDir), nil
}

// EnsureWebsiteSymlink maintains /var/www/<domain> -> <document_root> (website_symlink_plugin parity).
func EnsureWebsiteSymlink(webRootPrefix, domain, docRoot string, dryRun bool) error {
	if dryRun || !isSafeDomain(domain) {
		return nil
	}
	linkPath := filepath.Join(webRootPrefix, domain)
	_ = os.Remove(linkPath)
	if runtime.GOOS == "windows" {
		return nil
	}
	return os.Symlink(docRoot, linkPath)
}

