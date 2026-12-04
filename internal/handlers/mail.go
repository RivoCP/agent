package handlers

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
)

// MailHandler provisions Maildir structures, vmail ownership, Dovecot Sieve filter/autoresponder
// scripts, and Rspamd DKIM keys for mail_domain, mail_user, and mail_forwarding tables.
type MailHandler struct {
	runner      *execsafe.Runner
	dryRun      bool
	VmailPrefix string
	VmailUser   string
	VmailGroup  string
	DKIMDir     string
	RspamdDir   string
}

func NewMailHandler(runner *execsafe.Runner, dryRun bool) *MailHandler {
	return &MailHandler{
		runner:      runner,
		dryRun:      dryRun,
		VmailPrefix: "/var/vmail",
		VmailUser:   "vmail",
		VmailGroup:  "vmail",
		DKIMDir:     "/var/lib/rspamd/dkim",
		RspamdDir:   "/etc/rspamd/local.d",
	}
}

func (h *MailHandler) Tables() []string {
	return []string{"mail_domain", "mail_user", "mail_forwarding", "mail_user_filter"}
}

func (h *MailHandler) Handle(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	switch job.DBTable {
	case "mail_user", "mail_user_filter":
		return h.handleMailUser(ctx, job, reloads)
	case "mail_domain":
		return h.handleMailDomain(ctx, job, reloads)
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
			}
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
