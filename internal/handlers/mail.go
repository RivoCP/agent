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

type MailHandler struct {
	runner      *execsafe.Runner
	dryRun      bool
	VmailPrefix string
}

func NewMailHandler(runner *execsafe.Runner, dryRun bool) *MailHandler {
	return &MailHandler{
		runner:      runner,
		dryRun:      dryRun,
		VmailPrefix: "/var/vmail",
	}
}

func (h *MailHandler) Tables() []string {
	return []string{"mail_domain", "mail_user", "mail_forwarding"}
}

func (h *MailHandler) Handle(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	if job.DBTable == "mail_user" && job.Action != "d" {
		maildir := strField(job.New, "maildir", "")
		if maildir != "" && strings.HasPrefix(maildir, h.VmailPrefix+"/") && !strings.Contains(maildir, "..") && !h.dryRun {
			for _, sub := range []string{"Maildir/cur", "Maildir/new", "Maildir/tmp"} {
				if err := os.MkdirAll(filepath.Join(maildir, sub), 0o700); err != nil {
					return "", err
				}
			}
		}
	}

	reloads.Schedule("postfix")
	reloads.Schedule("dovecot")
	return fmt.Sprintf("processed %s (%s) and scheduled postfix/dovecot reload", job.DBTable, job.Action), nil
}
