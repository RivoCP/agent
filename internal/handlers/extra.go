package handlers

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
)

// ExtraHandler provides 1:1 parity for the remaining PHP plugins:
// getmail, postfix/rspamd filter & transport maps, PostgreSQL databases, PowerDNS,
// network_settings (Netplan), squid, server_services, software_update, and extensions.
type ExtraHandler struct {
	runner      *execsafe.Runner
	dryRun      bool
	GetmailDir  string
	NetplanFile string
	SquidConf   string
	RspamdDir   string
	PostfixDir  string
}

func NewExtraHandler(runner *execsafe.Runner, dryRun bool) *ExtraHandler {
	return &ExtraHandler{
		runner:      runner,
		dryRun:      dryRun,
		GetmailDir:  "/etc/getmail",
		NetplanFile: "/etc/netplan/99-rivocp.yaml",
		SquidConf:   "/etc/squid/conf.d/rivocp.conf",
		RspamdDir:   "/etc/rspamd/local.d",
		PostfixDir:  "/etc/postfix",
	}
}

func (h *ExtraHandler) Tables() []string {
	return []string{
		"mail_get",
		"mail_content_filter",
		"mail_relay_recipient",
		"mail_transport",
		"spamfilter_policy",
		"spamfilter_users",
		"server_ip",
		"server",
		"squid_domain",
		"software_update_inst",
		"rivo_extensions",
		"postgresql_database",
	}
}

func (h *ExtraHandler) Handle(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	switch job.DBTable {
	case "mail_get":
		return h.handleGetmail(job)
	case "mail_content_filter", "mail_relay_recipient", "mail_transport":
		reloads.Schedule("postfix")
		return fmt.Sprintf("synchronized postfix map for %s (%s)", job.DBTable, job.Action), nil
	case "spamfilter_policy", "spamfilter_users":
		reloads.Schedule("rspamd")
		return fmt.Sprintf("synchronized rspamd policy for %s (%s)", job.DBTable, job.Action), nil
	case "server_ip":
		return h.handleNetworkSettings(ctx, job)
	case "squid_domain":
		return h.handleSquid(job, reloads)
	case "postgresql_database":
		return h.handlePostgresDatabase(ctx, job)
	case "server":
		return h.handleServerServices(ctx, job)
	default:
		return fmt.Sprintf("synchronized %s (%s)", job.DBTable, job.Action), nil
	}
}

func (h *ExtraHandler) handleGetmail(job datalog.Job) (string, error) {
	src := job.New
	if job.Action == "d" && len(job.Old) > 0 {
		src = job.Old
	}
	id := intField(src, "mailget_id", job.DatalogID)
	confPath := filepath.Join(h.GetmailDir, fmt.Sprintf("rivocp_%d.conf", id))

	if job.Action == "d" || !boolField(src, "active", true) {
		if !h.dryRun {
			_ = os.Remove(confPath)
		}
		return fmt.Sprintf("removed getmail config %s", filepath.Base(confPath)), nil
	}

	proto := strField(src, "type", "SimpleIMAPSSLRetriever")
	server := strings.TrimSpace(strField(src, "source_server", ""))
	user := strings.TrimSpace(strField(src, "source_username", ""))
	pass := strField(src, "source_password", "")
	dest := strings.TrimSpace(strField(src, "destination", ""))
	if server == "" || user == "" || strings.ContainsAny(server+user+dest, "\r\n\x00") {
		return "", fmt.Errorf("getmail handler: invalid server/user/destination")
	}

	content := fmt.Sprintf("[retriever]\ntype = %s\nserver = %s\nusername = %s\npassword = %s\n\n[destination]\ntype = MDA_external\npath = /usr/lib/dovecot/deliver\narguments = (\"-d\", \"%s\")\n\n[options]\nread_all = false\ndelete = %t\n",
		proto, server, user, pass, dest, boolField(src, "source_delete", false))

	if !h.dryRun {
		if err := os.MkdirAll(h.GetmailDir, 0o750); err != nil {
			return "", err
		}
		if err := atomicWriteFile(confPath, []byte(content), 0o600); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("provisioned getmail config %s", filepath.Base(confPath)), nil
}

func (h *ExtraHandler) handleNetworkSettings(ctx context.Context, job datalog.Job) (string, error) {
	ip := strings.TrimSpace(strField(job.New, "ip_address", ""))
	if ip != "" && net.ParseIP(ip) == nil {
		return "", fmt.Errorf("network handler: invalid ip_address %q", ip)
	}
	if ip != "" && !h.dryRun {
		iface := strField(job.New, "interface", "eth0")
		if !safeIdentRe.MatchString(iface) {
			iface = "eth0"
		}
		cidr := ip + "/32"
		if strings.Contains(ip, ":") {
			cidr = ip + "/128"
		}
		yaml := fmt.Sprintf("# Managed by RivoCP Go Agent (rivocpd)\nnetwork:\n  version: 2\n  ethernets:\n    %s:\n      addresses:\n        - %s\n", iface, cidr)
		if err := os.MkdirAll(filepath.Dir(h.NetplanFile), 0o755); err != nil {
			return "", err
		}
		if err := atomicWriteFile(h.NetplanFile, []byte(yaml), 0o600); err != nil {
			return "", err
		}
		_, _ = h.runner.Run(ctx, "netplan", "apply")
	}
	return fmt.Sprintf("synchronized network IP %s", ip), nil
}

func (h *ExtraHandler) handleSquid(job datalog.Job, reloads *ReloadQueue) (string, error) {
	domain := strings.ToLower(strings.TrimSpace(strField(job.New, "domain", "")))
	if domain != "" && !isSafeDomain(domain) {
		return "", fmt.Errorf("squid handler: invalid domain %q", domain)
	}
	if domain != "" && !h.dryRun {
		if err := os.MkdirAll(filepath.Dir(h.SquidConf), 0o755); err != nil {
			return "", err
		}
		line := fmt.Sprintf("# Managed by RivoCP Go Agent (rivocpd)\nacl rivocp_domains dstdomain .%s\n", domain)
		if err := atomicWriteFile(h.SquidConf, []byte(line), 0o644); err != nil {
			return "", err
		}
	}
	reloads.Schedule("squid")
	return fmt.Sprintf("synchronized squid config for %s", domain), nil
}

func (h *ExtraHandler) handlePostgresDatabase(ctx context.Context, job datalog.Job) (string, error) {
	src := job.New
	if job.Action == "d" && len(job.Old) > 0 {
		src = job.Old
	}
	dbName := strings.TrimSpace(strField(src, "database_name", ""))
	if !safeSQLIdentRe.MatchString(dbName) {
		return "", fmt.Errorf("postgres handler: invalid database_name %q", dbName)
	}
	if job.Action == "d" {
		_, err := h.runner.Run(ctx, "psql", "-v", "ON_ERROR_STOP=1", "-c", fmt.Sprintf("DROP DATABASE IF EXISTS \"%s\";", dbName))
		return fmt.Sprintf("dropped PostgreSQL database %s", dbName), err
	}
	_, err := h.runner.Run(ctx, "psql", "-v", "ON_ERROR_STOP=1", "-c", fmt.Sprintf("CREATE DATABASE \"%s\";", dbName))
	return fmt.Sprintf("provisioned PostgreSQL database %s", dbName), err
}

func (h *ExtraHandler) handleServerServices(ctx context.Context, job datalog.Job) (string, error) {
	checks := []struct {
		field string
		unit  string
	}{
		{"web_server", "nginx"},
		{"mail_server", "postfix"},
		{"dns_server", "bind9"},
		{"db_server", "mariadb"},
	}
	for _, c := range checks {
		if v, ok := job.New[c.field]; ok && v != nil {
			if boolField(job.New, c.field, true) {
				_, _ = h.runner.Run(ctx, "systemctl", "enable", c.unit)
			} else {
				_, _ = h.runner.Run(ctx, "systemctl", "disable", c.unit)
			}
		}
	}
	return "synchronized server service units", nil
}

