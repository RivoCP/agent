package handlers

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
)

func TestDNSHandlerFullZoneDNSSECAndNamedConf(t *testing.T) {
	runner := execsafe.NewRunner(true)
	root := t.TempDir()
	h := NewDNSHandler(runner, false)
	h.ZonesDir = filepath.Join(root, "bind")
	h.NamedConfLocal = filepath.Join(root, "bind", "named.conf.local")
	h.DNSSECKeyDir = filepath.Join(root, "bind", "keys")

	reloads := NewReloadQueue()
	msg, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "dns_soa",
		Action:  "i",
		New: map[string]any{
			"origin":        "drloki.fun.",
			"ns":            "ns1.drloki.fun.",
			"mbox":          "hostmaster@drloki.fun",
			"serial":        "2026120401",
			"dnssec_wanted": "y",
			"xfer":          "10.0.0.2, 10.0.0.3",
			"records": []any{
				map[string]any{"name": "@", "type": "A", "data": "51.77.78.51", "ttl": 3600},
				map[string]any{"name": "@", "type": "AAAA", "data": "2001:db8::1", "ttl": 3600},
				map[string]any{"name": "www", "type": "CNAME", "data": "drloki.fun.", "ttl": 3600},
				map[string]any{"name": "@", "type": "MX", "data": "mail.drloki.fun.", "aux": 10, "ttl": 3600},
				map[string]any{"name": "@", "type": "TXT", "data": "v=spf1 mx -all", "ttl": 3600},
				map[string]any{"name": "@", "type": "CAA", "data": `0 issue "letsencrypt.org"`, "ttl": 3600},
			},
		},
	}, reloads)
	if err != nil {
		t.Fatalf("DNSHandler failed: %v", err)
	}
	if !strings.Contains(msg, "6 records") || !strings.Contains(msg, "dnssec=true") {
		t.Fatalf("unexpected message: %s", msg)
	}

	zoneRaw, err := os.ReadFile(filepath.Join(h.ZonesDir, "pri.drloki.fun"))
	if err != nil {
		t.Fatalf("expected zone file written: %v", err)
	}
	zoneStr := string(zoneRaw)
	for _, want := range []string{
		"@ IN SOA ns1.drloki.fun. hostmaster.drloki.fun.",
		"@ 3600 IN A 51.77.78.51",
		"@ 3600 IN AAAA 2001:db8::1",
		"www 3600 IN CNAME drloki.fun.",
		"@ 3600 IN MX 10 mail.drloki.fun.",
		`@ 3600 IN TXT "v=spf1 mx -all"`,
		`@ 3600 IN CAA 0 issue "letsencrypt.org"`,
	} {
		if !strings.Contains(zoneStr, want) {
			t.Fatalf("zone missing %q:\n%s", want, zoneStr)
		}
	}

	namedRaw, err := os.ReadFile(h.NamedConfLocal)
	if err != nil {
		t.Fatalf("expected named.conf.local written: %v", err)
	}
	if !strings.Contains(string(namedRaw), `zone "drloki.fun"`) || !strings.Contains(string(namedRaw), "pri.drloki.fun.signed") {
		t.Fatalf("unexpected named.conf.local:\n%s", string(namedRaw))
	}

	if !hasRecordedCmd(runner.Recorded, "named-checkzone", "drloki.fun") ||
		!hasRecordedCmd(runner.Recorded, "dnssec-keygen", "KSK") ||
		!hasRecordedCmd(runner.Recorded, "dnssec-signzone", "drloki.fun") ||
		!hasRecordedCmd(runner.Recorded, "named-checkconf", "named.conf.local") {
		t.Fatalf("missing expected DNS/DNSSEC commands: %+v", runner.Recorded)
	}

	// Delete zone
	if _, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "dns_soa",
		Action:  "d",
		Old:     map[string]any{"origin": "drloki.fun."},
	}, reloads); err != nil {
		t.Fatalf("DNS delete failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(h.ZonesDir, "pri.drloki.fun")); !os.IsNotExist(err) {
		t.Fatalf("expected zone file removed on delete")
	}
	namedAfter, _ := os.ReadFile(h.NamedConfLocal)
	if strings.Contains(string(namedAfter), `zone "drloki.fun"`) {
		t.Fatalf("expected zone removed from named.conf.local:\n%s", string(namedAfter))
	}
}

func TestMailHandlerMaildirSieveAndDKIM(t *testing.T) {
	runner := execsafe.NewRunner(true)
	root := t.TempDir()
	h := NewMailHandler(runner, false)
	h.VmailPrefix = filepath.Join(root, "vmail")
	h.DKIMDir = filepath.Join(root, "rspamd", "dkim")

	maildir := filepath.Join(h.VmailPrefix, "drloki.fun", "info")
	reloads := NewReloadQueue()

	// 1. Provision mail_user with move_junk + autoresponder
	if _, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "mail_user",
		Action:  "i",
		New: map[string]any{
			"maildir":               maildir,
			"move_junk":             "y",
			"autoresponder":         "y",
			"autoresponder_subject": "Urlaub",
			"autoresponder_text":    "Bin ab Montag zurück.",
		},
	}, reloads); err != nil {
		t.Fatalf("mail_user failed: %v", err)
	}

	for _, sub := range []string{"Maildir/cur", "Maildir/new", "Maildir/tmp", "Maildir/.Junk/cur"} {
		if _, err := os.Stat(filepath.Join(maildir, sub)); err != nil {
			t.Fatalf("expected %s to exist: %v", sub, err)
		}
	}

	sieveRaw, err := os.ReadFile(filepath.Join(maildir, ".sieve"))
	if err != nil {
		t.Fatalf("expected .sieve written: %v", err)
	}
	if !strings.Contains(string(sieveRaw), `fileinto "Junk";`) || !strings.Contains(string(sieveRaw), `:subject "Urlaub"`) {
		t.Fatalf("unexpected .sieve:\n%s", string(sieveRaw))
	}
	if !hasRecordedCmd(runner.Recorded, "sievec", ".sieve") || !hasRecordedCmd(runner.Recorded, "chown", "vmail:vmail") {
		t.Fatalf("expected sievec and chown vmail:vmail commands")
	}

	// 2. Provision mail_domain with DKIM keygen
	if _, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "mail_domain",
		Action:  "i",
		New: map[string]any{
			"domain":        "drloki.fun",
			"dkim":          "y",
			"dkim_selector": "default",
		},
	}, reloads); err != nil {
		t.Fatalf("mail_domain failed: %v", err)
	}
	if !hasRecordedCmd(runner.Recorded, "rspamadm", "dkim_keygen") {
		t.Fatalf("expected rspamadm dkim_keygen recorded")
	}

	got := strings.Join(reloads.List(), ",")
	if got != "dovecot,postfix,rspamd" {
		t.Fatalf("expected dovecot,postfix,rspamd reloads, got %s", got)
	}

	// 3. Traversal blocked
	if _, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "mail_user",
		Action:  "i",
		New:     map[string]any{"maildir": "/etc/passwd"},
	}, reloads); err == nil {
		t.Fatalf("expected maildir traversal to be blocked")
	}
}

func TestMailHandlerMtaStsZeroConfigProvisionAndDisable(t *testing.T) {
	runner := execsafe.NewRunner(true)
	root := t.TempDir()
	h := NewMailHandler(runner, false)
	h.MtaStsRoot = filepath.Join(root, "mta-sts")
	h.NginxSitesAvailable = filepath.Join(root, "nginx", "sites-available")
	h.NginxSitesEnabled = filepath.Join(root, "nginx", "sites-enabled")

	reloads := NewReloadQueue()
	msg, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_mail_domain_security",
		Action:  "i",
		New: map[string]any{
			"domain":          "drloki.fun",
			"mta_sts_mode":    "enforce",
			"mta_sts_max_age": 604800,
			"mail_server_ptr": "mail.drloki.fun",
		},
	}, reloads)
	if err != nil {
		t.Fatalf("MTA-STS provision failed: %v", err)
	}
	if !strings.Contains(msg, "mta-sts.drloki.fun") {
		t.Fatalf("unexpected message: %s", msg)
	}

	policy, err := os.ReadFile(filepath.Join(h.MtaStsRoot, "drloki.fun", ".well-known", "mta-sts.txt"))
	if err != nil || !strings.Contains(string(policy), "mode: enforce") || !strings.Contains(string(policy), "mx: mail.drloki.fun") {
		t.Fatalf("unexpected mta-sts.txt: err=%v content=%q", err, string(policy))
	}

	vhost, err := os.ReadFile(filepath.Join(h.NginxSitesEnabled, "100-mta-sts.drloki.fun.vhost"))
	if err != nil || !strings.Contains(string(vhost), "server_name mta-sts.drloki.fun;") || !strings.Contains(string(vhost), "/.well-known/mta-sts.txt") {
		t.Fatalf("unexpected MTA-STS vhost: err=%v content=%q", err, string(vhost))
	}
	if !hasRecordedCmd(runner.Recorded, "acme.sh", "mta-sts.drloki.fun") {
		t.Fatalf("expected acme.sh recorded for mta-sts.drloki.fun")
	}

	// Disable with mode=none removes policy & vhost
	if _, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_mail_domain_security",
		Action:  "u",
		New:     map[string]any{"domain": "drloki.fun", "mta_sts_mode": "none"},
	}, reloads); err != nil {
		t.Fatalf("MTA-STS disable failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(h.NginxSitesEnabled, "100-mta-sts.drloki.fun.vhost")); !os.IsNotExist(err) {
		t.Fatalf("expected MTA-STS vhost removed when mode=none")
	}
}
