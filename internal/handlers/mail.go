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

// MailHandler provisions Maildir structures, vmail ownership, Dovecot Sieve filter/autoresponder
// scripts, Rspamd DKIM keys, and zero-config RFC 8461 MTA-STS policy endpoints.
type MailHandler struct {
	runner              *execsafe.Runner
	dryRun              bool
	VmailPrefix         string
	VmailUser           string
	VmailGroup          string
	DKIMDir             string
	RspamdDir           string
	MtaStsRoot          string
	NginxSitesAvailable string
	NginxSitesEnabled   string
	CaddySitesAvailable string
	CaddySitesEnabled   string
	AcmeWebroot         string
}

func NewMailHandler(runner *execsafe.Runner, dryRun bool) *MailHandler {
	return &MailHandler{
		runner:              runner,
		dryRun:              dryRun,
		VmailPrefix:         "/var/vmail",
		VmailUser:           "vmail",
		VmailGroup:          "vmail",
		DKIMDir:             "/var/lib/rspamd/dkim",
		RspamdDir:           "/etc/rspamd/local.d",
		MtaStsRoot:          "/var/www/mta-sts",
		NginxSitesAvailable: "/etc/nginx/sites-available",
		NginxSitesEnabled:   "/etc/nginx/sites-enabled",
		CaddySitesAvailable: "/etc/caddy/sites-available",
		CaddySitesEnabled:   "/etc/caddy/sites-enabled",
		AcmeWebroot:         "/usr/local/rivocp/interface/acme",
	}
}

func (h *MailHandler) Tables() []string {
	return []string{"mail_domain", "mail_user", "mail_forwarding", "mail_user_filter", "rivo_mail_domain_security"}
}

func (h *MailHandler) Handle(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	switch job.DBTable {
	case "mail_user", "mail_user_filter":
		return h.handleMailUser(ctx, job, reloads)
	case "mail_domain":
		return h.handleMailDomain(ctx, job, reloads)
	case "rivo_mail_domain_security":
		return h.handleMtaSts(ctx, job, reloads)
	default:
		reloads.Schedule("postfix")
		reloads.Schedule("dovecot")
		return fmt.Sprintf("processed %s (%s) and scheduled postfix/dovecot reload", job.DBTable, job.Action), nil
	}
}

func (h *MailHandler) handleMailUser(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	src := job.New
	if job.Action == "d" && len(job.Old) > 0 {
		src = job.Old
	}

	maildir := strings.TrimSpace(strField(src, "maildir", ""))
	if maildir != "" {
		cleanDir := filepath.Clean(maildir)
		cleanPrefix := filepath.Clean(h.VmailPrefix)
		if !strings.HasPrefix(cleanDir, cleanPrefix+string(filepath.Separator)) {
			return "", fmt.Errorf("mail handler: maildir %q escapes prefix %q", cleanDir, cleanPrefix)
		}

		if job.Action == "d" {
			if !h.dryRun {
				_ = os.RemoveAll(cleanDir)
			}
			reloads.Schedule("postfix")
			reloads.Schedule("dovecot")
			return fmt.Sprintf("removed maildir %s", cleanDir), nil
		}

		if !h.dryRun {
			for _, sub := range []string{
				"Maildir/cur", "Maildir/new", "Maildir/tmp",
				"Maildir/.Sent/cur", "Maildir/.Drafts/cur", "Maildir/.Trash/cur", "Maildir/.Junk/cur",
			} {
				if err := os.MkdirAll(filepath.Join(cleanDir, sub), 0o700); err != nil {
					return "", err
				}
			}
		}

		// Render & compile Dovecot Sieve script (move_junk, autoresponder, custom_mailfilter)
		sieve := RenderSieveScript(src)
		sieveFile := filepath.Join(cleanDir, ".sieve")
		if sieve != "" {
			if !h.dryRun {
				if err := atomicWriteFile(sieveFile, []byte(sieve), 0o600); err != nil {
					return "", err
				}
			}
			_, _ = h.runner.Run(ctx, "sievec", sieveFile)
		} else if !h.dryRun {
			_ = os.Remove(sieveFile)
		}

		_, _ = h.runner.Run(ctx, "chown", "-R", h.VmailUser+":"+h.VmailGroup, cleanDir)
	}

	reloads.Schedule("postfix")
	reloads.Schedule("dovecot")
	return fmt.Sprintf("provisioned mail_user (%s) and scheduled postfix/dovecot reload", job.Action), nil
}

func (h *MailHandler) handleMailDomain(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	src := job.New
	if job.Action == "d" && len(job.Old) > 0 {
		src = job.Old
	}

	domain := strings.ToLower(strings.TrimSpace(strField(src, "domain", "")))
	if domain != "" && !isSafeDomain(domain) {
		return "", fmt.Errorf("mail handler: invalid domain %q", domain)
	}

	if domain != "" {
		selector := strField(src, "dkim_selector", "default")
		if !safeIdentRe.MatchString(selector) {
			selector = "default"
		}
		privKeyPath := filepath.Join(h.DKIMDir, fmt.Sprintf("%s.%s.key", domain, selector))

		if job.Action == "d" || !boolField(src, "dkim", false) {
			if !h.dryRun {
				_ = os.Remove(privKeyPath)
				h.syncRspamdDkimMaps(ctx)
			}
			reloads.Schedule("rspamd")
		} else {
			if !h.dryRun {
				if err := os.MkdirAll(h.DKIMDir, 0o750); err != nil {
					return "", err
				}
			}
			dkimPrivPEM := strings.TrimSpace(strField(src, "dkim_private", ""))
			if dkimPrivPEM != "" {
				if !h.dryRun {
					if err := atomicWriteFile(privKeyPath, []byte(dkimPrivPEM+"\n"), 0o600); err != nil {
						return "", err
					}
				}
			} else {
				if _, err := h.runner.Run(ctx, "rspamadm", "dkim_keygen", "-s", selector, "-d", domain, "-b", "2048", "-k", privKeyPath); err != nil {
					return "", fmt.Errorf("mail handler: rspamadm dkim_keygen failed for %s: %w", domain, err)
				}
			}
			if !h.dryRun {
				_, _ = h.runner.Run(ctx, "chown", "-R", "_rspamd:_rspamd", h.DKIMDir)
				h.syncRspamdDkimMaps(ctx)
			}
			reloads.Schedule("rspamd")
		}
	}

	reloads.Schedule("postfix")
	reloads.Schedule("dovecot")
	return fmt.Sprintf("provisioned mail_domain %s (%s)", domain, job.Action), nil
}

// RenderSieveScript generates a Dovecot Sieve script for junk filtering, vacation autoresponder, and custom rules.
func RenderSieveScript(src map[string]any) string {
	moveJunk := boolField(src, "move_junk", false)
	autoresponder := boolField(src, "autoresponder", false)
	custom := strings.TrimSpace(strField(src, "custom_mailfilter", ""))

	if !moveJunk && !autoresponder && custom == "" {
		return ""
	}

	var reqs []string
	if moveJunk {
		reqs = append(reqs, "\"fileinto\"")
	}
	if autoresponder {
		reqs = append(reqs, "\"vacation\"")
	}

	var b strings.Builder
	b.WriteString("# Managed by RivoCP Go Agent (rivocpd)\n")
	if len(reqs) > 0 {
		fmt.Fprintf(&b, "require [%s];\n\n", strings.Join(reqs, ", "))
	}

	if moveJunk {
		b.WriteString("if header :is \"X-Spam\" \"Yes\" {\n")
		b.WriteString("    fileinto \"Junk\";\n")
		b.WriteString("    stop;\n")
		b.WriteString("}\n\n")
	}

	if autoresponder {
		subject := strings.ReplaceAll(strField(src, "autoresponder_subject", "Out of Office"), "\"", "\\\"")
		text := strings.ReplaceAll(strField(src, "autoresponder_text", "I am currently out of the office."), "\"", "\\\"")
		fmt.Fprintf(&b, "vacation\n    :days 1\n    :subject \"%s\"\n    \"%s\";\n\n", subject, text)
	}

	if custom != "" {
		b.WriteString("# Custom Sieve Filter\n")
		b.WriteString(custom + "\n")
	}

	return b.String()
}

// handleMtaSts provisions RFC 8461 https://mta-sts.<domain>/.well-known/mta-sts.txt
// along with an automatic ACME EC-384 certificate and hardened NGINX vhost.
func (h *MailHandler) handleMtaSts(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	src := job.New
	if job.Action == "d" && len(job.Old) > 0 {
		src = job.Old
	}

	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(strField(src, "domain", "")), "."))
	if domain == "" || !isSafeDomain(domain) {
		return "skipped mta-sts sync (missing domain)", nil
	}

	mode := strings.ToLower(strings.TrimSpace(strField(src, "mta_sts_mode", "testing")))
	if mode != "enforce" && mode != "testing" && mode != "none" {
		mode = "testing"
	}

	stsHost := "mta-sts." + domain
	vhostName := "100-" + stsHost + ".vhost"
	siteDir := filepath.Join(h.MtaStsRoot, domain)
	policyPath := filepath.Join(siteDir, ".well-known", "mta-sts.txt")

	if job.Action == "d" || mode == "none" {
		if !h.dryRun {
			_ = os.Remove(policyPath)
			_ = os.Remove(filepath.Join(h.NginxSitesEnabled, vhostName))
			_ = os.Remove(filepath.Join(h.NginxSitesAvailable, vhostName))
		}
		reloads.Schedule("nginx")
		return fmt.Sprintf("disabled MTA-STS policy & vhost for %s", domain), nil
	}

	mxHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(strField(src, "mail_server_ptr", "mail."+domain)), "."))
	maxAge := intField(src, "mta_sts_max_age", 604800)
	if maxAge < 86400 {
		maxAge = 86400
	}

	policy := fmt.Sprintf("version: STSv1\nmode: %s\nmx: %s\nmax_age: %d\n", mode, mxHost, maxAge)
	certFile := filepath.ToSlash(filepath.Join(siteDir, "ssl", stsHost+".crt"))
	keyFile := filepath.ToSlash(filepath.Join(siteDir, "ssl", stsHost+".key"))

	if !h.dryRun {
		if err := os.MkdirAll(filepath.Join(siteDir, ".well-known"), 0o755); err != nil {
			return "", err
		}
		if err := os.MkdirAll(filepath.Join(siteDir, "ssl"), 0o700); err != nil {
			return "", err
		}
		if err := atomicWriteFile(policyPath, []byte(policy), 0o644); err != nil {
			return "", err
		}
	}

	// On Caddy nodes, provision a native Auto-HTTPS Caddyfile snippet (skipping external acme.sh)
	if strings.EqualFold(strField(src, "web_server_mode", ""), "caddy") {
		caddySts := fmt.Sprintf(`# Managed by RivoCP Go Agent (rivocpd) — MTA-STS for %s
%s {
	root * %s
	header {
		Strict-Transport-Security "max-age=31536000"
		-Server
	}
	handle /.well-known/mta-sts.txt {
		header Content-Type "text/plain; charset=utf-8"
		header Cache-Control "public, max-age=300"
		file_server
	}
	handle {
		respond 404
	}
}
`, domain, stsHost, filepath.ToSlash(siteDir))
		if !h.dryRun {
			if err := writeCaddySnippet(h.CaddySitesAvailable, h.CaddySitesEnabled, "100-mta-sts."+domain+".caddy", caddySts); err != nil {
				return "", err
			}
		}
		reloads.Schedule("caddy")
		return fmt.Sprintf("provisioned MTA-STS (%s) via Caddy Auto-HTTPS for %s", mode, domain), nil
	}

	// Issue/install EC-384 certificate for mta-sts.<domain> via acme.sh
	_, _ = h.runner.Run(ctx, "acme.sh", "--issue", "--server", "letsencrypt", "--keylength", "ec-384", "-w", h.AcmeWebroot, "-d", stsHost)
	_, _ = h.runner.Run(ctx, "acme.sh", "--install-cert", "-d", stsHost, "--ecc", "--fullchain-file", certFile, "--key-file", keyFile)

	rawVhost := fmt.Sprintf(`# Managed by RivoCP Go Agent (rivocpd) — MTA-STS for %s
server {
    listen 80;
    listen [::]:80;
    server_name %s;

    location ^~ /.well-known/acme-challenge/ {
        root %s;
        default_type "text/plain";
        try_files $uri =404;
    }

    location / {
        return 301 https://$host$request_uri;
    }
}

server {
    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;
    server_name %s;
    root %s;

    ssl_certificate %s;
    ssl_certificate_key %s;
    ssl_protocols TLSv1.2 TLSv1.3;
    add_header Strict-Transport-Security "max-age=31536000" always;

    location = /.well-known/mta-sts.txt {
        default_type "text/plain; charset=utf-8";
        add_header Cache-Control "public, max-age=300";
        try_files $uri =404;
    }

    location / {
        return 404;
    }
}
`, domain, stsHost, h.AcmeWebroot, stsHost, filepath.ToSlash(siteDir), certFile, keyFile)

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

	reloads.Schedule("nginx")
	return fmt.Sprintf("provisioned MTA-STS (%s) policy & HTTPS vhost for %s", mode, stsHost), nil
}

// syncRspamdDkimMaps regenerates /etc/rspamd/local.d/dkim_domains.map and dkim_selectors.map
// from all `<domain>.<selector>.key` files present in h.DKIMDir and aligns _rspamd ownership.
func (h *MailHandler) syncRspamdDkimMaps(ctx context.Context) {
	entries, err := os.ReadDir(h.DKIMDir)
	if err != nil {
		return
	}
	if err := os.MkdirAll(h.RspamdDir, 0o755); err != nil {
		return
	}

	var domLines, selLines []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".key") {
			continue
		}
		stem := strings.TrimSuffix(entry.Name(), ".key")
		lastDot := strings.LastIndex(stem, ".")
		if lastDot <= 0 || lastDot >= len(stem)-1 {
			continue
		}
		dom := stem[:lastDot]
		sel := stem[lastDot+1:]
		fullPath := filepath.Join(h.DKIMDir, entry.Name())
		domLines = append(domLines, fmt.Sprintf("%s %s", dom, filepath.ToSlash(fullPath)))
		selLines = append(selLines, fmt.Sprintf("%s %s", dom, sel))
	}

	domMap := filepath.Join(h.RspamdDir, "dkim_domains.map")
	selMap := filepath.Join(h.RspamdDir, "dkim_selectors.map")
	domBody := strings.Join(domLines, "\n")
	if domBody != "" {
		domBody += "\n"
	}
	selBody := strings.Join(selLines, "\n")
	if selBody != "" {
		selBody += "\n"
	}
	_ = atomicWriteFile(domMap, []byte(domBody), 0o644)
	_ = atomicWriteFile(selMap, []byte(selBody), 0o644)
	_, _ = h.runner.Run(ctx, "chown", "_rspamd:_rspamd", domMap, selMap)
}
