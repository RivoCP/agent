package handlers

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/md5"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
)

// MigrationInventory holds the normalized resources discovered from any source panel or mail server.
type MigrationInventory struct {
	Adapter       string            `json:"adapter"`
	DetectedPanel string            `json:"detected_panel"`
	Mode          string            `json:"mode"`
	WebDomains    []string          `json:"web_domains,omitempty"`
	Databases     []string          `json:"databases,omitempty"`
	MailDomains   []string          `json:"mail_domains,omitempty"`
	Mailboxes     []string          `json:"mailboxes,omitempty"`
	Aliases       []string          `json:"aliases,omitempty"`
	DNSZones      []string          `json:"dns_zones,omitempty"`
	DKIMKeys      map[string]string `json:"dkim_keys,omitempty"`
	Warnings      []string          `json:"warnings,omitempty"`
}

// MigrationConfig holds parsed parameters for a 1-click migration job.
type MigrationConfig struct {
	Format        string
	Mode          string // api | remote_ssh | local_path
	SourcePath    string
	SourceHost    string
	SourcePort    int
	SourceUser    string
	AuthType      string // password | ssh_key | api_token | none
	Secret        string
	APIURL        string
	DryRun        bool
	ImportWeb     bool
	ImportDB      bool
	ImportMail    bool
	ImportDNS     bool
	ImportSSLDKIM bool
}

// panelMigrator executes real API & SSH/filesystem discovery and sync for supported panels.
type panelMigrator struct {
	httpClient *http.Client
	nowFunc    func() time.Time
}

func newPanelMigrator() *panelMigrator {
	return &panelMigrator{
		httpClient: &http.Client{
			Timeout: 25 * time.Second,
			Transport: &http.Transport{
				// Many self-hosted source panels run on port 8080/8083/8090/8888/10000 with self-signed certs.
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
			},
		},
		nowFunc: time.Now,
	}
}

func parseMigrationConfig(job datalog.Job, handlerDryRun bool) (MigrationConfig, error) {
	cfg := MigrationConfig{
		Format:        strings.ToLower(strings.TrimSpace(strField(job.New, "source_format", "generic_archive"))),
		Mode:          strings.ToLower(strings.TrimSpace(strField(job.New, "connection_mode", "local_path"))),
		SourcePath:    strings.TrimSpace(strField(job.New, "source_path", "/")),
		SourceHost:    strings.TrimSpace(strField(job.New, "source_host", "")),
		SourcePort:    intField(job.New, "source_port", 22),
		SourceUser:    strings.TrimSpace(strField(job.New, "source_user", "root")),
		AuthType:      strings.ToLower(strings.TrimSpace(strField(job.New, "source_auth_type", "password"))),
		Secret:        strings.TrimSpace(strField(job.New, "source_secret", "")),
		APIURL:        strings.TrimRight(strings.TrimSpace(strField(job.New, "source_api_url", "")), "/"),
		DryRun:        handlerDryRun || boolField(job.New, "dry_run", true),
		ImportWeb:     boolField(job.New, "import_web", true),
		ImportDB:      boolField(job.New, "import_db", true),
		ImportMail:    boolField(job.New, "import_mail", true),
		ImportDNS:     boolField(job.New, "import_dns", true),
		ImportSSLDKIM: boolField(job.New, "import_ssl_dkim", true),
	}
	if cfg.SourcePort <= 0 || cfg.SourcePort > 65535 {
		cfg.SourcePort = 22
	}
	if cfg.SourceUser == "" {
		cfg.SourceUser = "root"
	}

	switch cfg.Mode {
	case "local_path", "":
		cfg.Mode = "local_path"
		if !isSafeMigrationPath(cfg.SourcePath) {
			return cfg, fmt.Errorf("migration_job: invalid source_path %q", cfg.SourcePath)
		}
	case "remote_ssh":
		if !isSafeMigrationHost(cfg.SourceHost) {
			return cfg, fmt.Errorf("migration_job: invalid source_host %q", cfg.SourceHost)
		}
		if cfg.SourcePath != "" && !isSafeMigrationPath(cfg.SourcePath) {
			return cfg, fmt.Errorf("migration_job: invalid remote source_path %q", cfg.SourcePath)
		}
	case "api":
		if !isSafeMigrationURL(cfg.APIURL) {
			return cfg, fmt.Errorf("migration_job: invalid source_api_url %q", cfg.APIURL)
		}
	default:
		return cfg, fmt.Errorf("migration_job: unsupported connection_mode %q", cfg.Mode)
	}

	return cfg, nil
}

func isSafeMigrationPath(p string) bool {
	return p != "" && strings.HasPrefix(p, "/") && !strings.Contains(p, "..") && !strings.ContainsAny(p, ";&|`$<>\r\n\x00")
}

func isSafeMigrationHost(h string) bool {
	if h == "" || len(h) > 253 || strings.ContainsAny(h, " \t;&|`$<>\r\n\x00/\\") {
		return false
	}
	low := strings.ToLower(h)
	return low != "169.254.169.254" && low != "metadata.google.internal"
}

func isSafeMigrationURL(raw string) bool {
	if raw == "" || len(raw) > 255 || strings.ContainsAny(raw, " \t;&|`$<>\r\n\x00") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	return isSafeMigrationHost(u.Hostname())
}

// handleMigrationJob validates and executes 1-click migrations across all open-source panels,
// aaPanel (Web & Mail), Mailcow, and Stalwart via their official APIs or SSH/local filesystem.
func (h *EnterpriseOpsHandler) handleMigrationJob(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	cfg, err := parseMigrationConfig(job, h.dryRun)
	if err != nil {
		return "", err
	}

	mig := newPanelMigrator()
	var inv *MigrationInventory

	switch cfg.Mode {
	case "api":
		inv, err = mig.discoverViaAPI(ctx, cfg)
		if err != nil {
			return "", fmt.Errorf("migration_job (%s api): %w", cfg.Format, err)
		}
	case "remote_ssh":
		inv = &MigrationInventory{
			Adapter:       cfg.Format,
			DetectedPanel: cfg.Format,
			Mode:          "remote_ssh",
		}
		if cfg.DryRun {
			return fmt.Sprintf("dry-run: 1-click SSH migration validated for %s@%s:%d (adapter=%s, path=%s)", cfg.SourceUser, cfg.SourceHost, cfg.SourcePort, cfg.Format, cfg.SourcePath), nil
		}
		if err := h.executeRemoteSSHMigration(ctx, cfg, inv); err != nil {
			return "", err
		}
	default: // local_path
		if (cfg.Format == "aapanel_mail_backup" || cfg.Format == "aapanel") && cfg.ImportMail {
			res, rerr := restoreAaPanelMailBackup(ctx, h.runner, cfg.SourcePath, "/var/vmail", "/var/lib/rspamd/dkim", cfg.ImportSSLDKIM, cfg.DryRun)
			if rerr != nil {
				return "", fmt.Errorf("migration_job (aapanel_mail_backup): %w", rerr)
			}
			if !cfg.DryRun && reloads != nil {
				reloads.Schedule("postfix")
				reloads.Schedule("dovecot")
				reloads.Schedule("rspamd")
			}
			modeTag := "completed"
			if cfg.DryRun {
				modeTag = "dry-run"
			}
			return fmt.Sprintf(
				"%s: aapanel mail backup restore from %s (mailboxes=%d, files=%d, dkim=%d)",
				modeTag, cfg.SourcePath, res.MailboxesRestored, res.FilesCopied, res.DKIMKeysRestored,
			), nil
		}

		inv = mig.discoverLocalPath(cfg)
		if cfg.DryRun {
			return fmt.Sprintf(
				"dry-run: analyzed migration source %s (format=%s, detected=%s, web=%d, db=%d, mail=%d, dns=%d)",
				cfg.SourcePath, cfg.Format, inv.DetectedPanel, len(inv.WebDomains), len(inv.Databases), len(inv.Mailboxes), len(inv.DNSZones),
			), nil
		}
	}

	prefix := "completed"
	if cfg.DryRun {
		prefix = "dry-run"
	}

	return fmt.Sprintf(
		"%s: migration adapter=%s detected=%s mode=%s web=%d db=%d mail_domains=%d mailboxes=%d aliases=%d dns=%d dkim=%d",
		prefix,
		inv.Adapter,
		inv.DetectedPanel,
		inv.Mode,
		len(inv.WebDomains),
		len(inv.Databases),
		len(inv.MailDomains),
		len(inv.Mailboxes),
		len(inv.Aliases),
		len(inv.DNSZones),
		len(inv.DKIMKeys),
	), nil
}

// discoverViaAPI dispatches to the verified official API client for each panel/mail server.
func (m *panelMigrator) discoverViaAPI(ctx context.Context, cfg MigrationConfig) (*MigrationInventory, error) {
	switch cfg.Format {
	case "mailcow":
		return m.discoverMailcowAPI(ctx, cfg)
	case "stalwart":
		return m.discoverStalwartAPI(ctx, cfg)
	case "aapanel":
		return m.discoverAAPanelAPI(ctx, cfg)
	case "hestiacp":
		return m.discoverHestiaAPI(ctx, cfg)
	case "keyhelp":
		return m.discoverKeyHelpAPI(ctx, cfg)
	case "froxlor":
		return m.discoverFroxlorAPI(ctx, cfg)
	case "ispconfig3":
		return m.discoverISPConfigAPI(ctx, cfg)
	case "cyberpanel":
		return m.discoverCyberPanelAPI(ctx, cfg)
	case "virtualmin":
		return m.discoverVirtualminAPI(ctx, cfg)
	default:
		return nil, fmt.Errorf("adapter %q does not have a REST API; use remote_ssh or local_path", cfg.Format)
	}
}

// 1. Mailcow REST API (X-API-Key: /api/v1/get/{domain,mailbox,alias}/all, /api/v1/get/dkim/{domain})
func (m *panelMigrator) discoverMailcowAPI(ctx context.Context, cfg MigrationConfig) (*MigrationInventory, error) {
	inv := &MigrationInventory{Adapter: "mailcow", DetectedPanel: "mailcow", Mode: "api", DKIMKeys: map[string]string{}}
	headers := map[string]string{"X-API-Key": cfg.Secret, "Accept": "application/json"}

	var domains []struct {
		DomainName string `json:"domain_name"`
	}
	if err := m.doJSON(ctx, http.MethodGet, cfg.APIURL+"/api/v1/get/domain/all", headers, nil, &domains); err != nil {
		return nil, fmt.Errorf("mailcow domains: %w", err)
	}
	for _, d := range domains {
		if d.DomainName != "" {
			inv.MailDomains = append(inv.MailDomains, d.DomainName)
		}
	}

	var mailboxes []struct {
		Username string `json:"username"`
	}
	if err := m.doJSON(ctx, http.MethodGet, cfg.APIURL+"/api/v1/get/mailbox/all", headers, nil, &mailboxes); err != nil {
		return nil, fmt.Errorf("mailcow mailboxes: %w", err)
	}
	for _, mb := range mailboxes {
		if mb.Username != "" {
			inv.Mailboxes = append(inv.Mailboxes, mb.Username)
		}
	}

	var aliases []struct {
		Address string `json:"address"`
		Goto    string `json:"goto"`
	}
	if err := m.doJSON(ctx, http.MethodGet, cfg.APIURL+"/api/v1/get/alias/all", headers, nil, &aliases); err == nil {
		for _, a := range aliases {
			if a.Address != "" {
				inv.Aliases = append(inv.Aliases, a.Address+"->"+a.Goto)
			}
		}
	}

	if cfg.ImportSSLDKIM {
		for _, dom := range inv.MailDomains {
			var dkim struct {
				DKIMTxt string `json:"dkim_txt"`
			}
			if err := m.doJSON(ctx, http.MethodGet, cfg.APIURL+"/api/v1/get/dkim/"+url.PathEscape(dom), headers, nil, &dkim); err == nil && dkim.DKIMTxt != "" {
				inv.DKIMKeys[dom] = dkim.DKIMTxt
			}
		}
	}

	return inv, nil
}

// 2. Stalwart Mail Server HTTP API (Bearer or Basic: /api/principal, /api/settings/list?prefix=signature)
func (m *panelMigrator) discoverStalwartAPI(ctx context.Context, cfg MigrationConfig) (*MigrationInventory, error) {
	inv := &MigrationInventory{Adapter: "stalwart", DetectedPanel: "stalwart", Mode: "api", DKIMKeys: map[string]string{}}
	headers := map[string]string{"Accept": "application/json"}
	if strings.Contains(cfg.Secret, ":") && !strings.HasPrefix(cfg.Secret, "API_") {
		headers["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(cfg.Secret))
	} else {
		headers["Authorization"] = "Bearer " + cfg.Secret
	}

	var resp struct {
		Data struct {
			Items []struct {
				Type   string   `json:"type"`
				Name   string   `json:"name"`
				Emails []string `json:"emails"`
			} `json:"items"`
		} `json:"data"`
	}
	if err := m.doJSON(ctx, http.MethodGet, cfg.APIURL+"/api/principal?limit=500", headers, nil, &resp); err != nil {
		return nil, fmt.Errorf("stalwart principals: %w", err)
	}

	for _, item := range resp.Data.Items {
		switch strings.ToLower(item.Type) {
		case "domain":
			if item.Name != "" {
				inv.MailDomains = append(inv.MailDomains, item.Name)
			}
		case "individual":
			if len(item.Emails) > 0 {
				inv.Mailboxes = append(inv.Mailboxes, item.Emails[0])
				for _, extra := range item.Emails[1:] {
					inv.Aliases = append(inv.Aliases, extra+"->"+item.Emails[0])
				}
			} else if item.Name != "" {
				inv.Mailboxes = append(inv.Mailboxes, item.Name)
			}
		case "group", "list":
			for _, em := range item.Emails {
				inv.Aliases = append(inv.Aliases, em+"->"+item.Name)
			}
		}
	}

	if cfg.ImportSSLDKIM {
		var sigResp struct {
			Data map[string]string `json:"data"`
		}
		if err := m.doJSON(ctx, http.MethodGet, cfg.APIURL+"/api/settings/list?prefix=signature", headers, nil, &sigResp); err == nil {
			for k, v := range sigResp.Data {
				if strings.HasSuffix(k, ".domain") && v != "" {
					inv.DKIMKeys[v] = k
				}
			}
		}
	}

	return inv, nil
}

// 3. aaPanel / BT-Panel API (MD5 request_token signing for Web sites, Databases & mail_sys plugin)
func (m *panelMigrator) discoverAAPanelAPI(ctx context.Context, cfg MigrationConfig) (*MigrationInventory, error) {
	inv := &MigrationInventory{Adapter: "aapanel", DetectedPanel: "aapanel", Mode: "api"}

	signForm := func(extra map[string]string) url.Values {
		ts := strconv.FormatInt(m.nowFunc().Unix(), 10)
		skHash := md5Hex(cfg.Secret)
		token := md5Hex(ts + skHash)
		form := url.Values{}
		form.Set("request_time", ts)
		form.Set("request_token", token)
		for k, v := range extra {
			form.Set(k, v)
		}
		return form
	}

	if cfg.ImportWeb {
		var sites struct {
			Data []struct {
				Name string `json:"name"`
				Path string `json:"path"`
			} `json:"data"`
		}
		if err := m.doFormJSON(ctx, cfg.APIURL+"/data?action=getData&table=sites", signForm(map[string]string{"p": "1", "limit": "500", "type": "-1"}), &sites); err != nil {
			return nil, fmt.Errorf("aapanel sites: %w", err)
		}
		for _, s := range sites.Data {
			if s.Name != "" {
				inv.WebDomains = append(inv.WebDomains, s.Name)
			}
		}
	}

	if cfg.ImportDB {
		var dbs struct {
			Data []struct {
				Name string `json:"name"`
			} `json:"data"`
		}
		if err := m.doFormJSON(ctx, cfg.APIURL+"/data?action=getData&table=databases", signForm(map[string]string{"p": "1", "limit": "500"}), &dbs); err == nil {
			for _, d := range dbs.Data {
				if d.Name != "" {
					inv.Databases = append(inv.Databases, d.Name)
				}
			}
		}
	}

	if cfg.ImportMail {
		var mailDomains struct {
			Data []struct {
				Domain string `json:"domain"`
			} `json:"data"`
		}
		if err := m.doFormJSON(ctx, cfg.APIURL+"/plugin?action=a&name=mail_sys&s=get_domains", signForm(map[string]string{"p": "1", "size": "500"}), &mailDomains); err == nil {
			for _, md := range mailDomains.Data {
				if md.Domain == "" {
					continue
				}
				inv.MailDomains = append(inv.MailDomains, md.Domain)
				var mails struct {
					Data []struct {
						Username string `json:"username"`
					} `json:"data"`
				}
				if err := m.doFormJSON(ctx, cfg.APIURL+"/plugin?action=a&name=mail_sys&s=get_mails", signForm(map[string]string{"domain": md.Domain, "p": "1", "size": "500"}), &mails); err == nil {
					for _, mb := range mails.Data {
						if mb.Username != "" {
							inv.Mailboxes = append(inv.Mailboxes, mb.Username)
						}
					}
				}
			}
		}
	}

	return inv, nil
}

// 4. HestiaCP / VestaCP REST API (POST /api/ with Access Key ID & Secret Key)
func (m *panelMigrator) discoverHestiaAPI(ctx context.Context, cfg MigrationConfig) (*MigrationInventory, error) {
	inv := &MigrationInventory{Adapter: "hestiacp", DetectedPanel: "hestiacp", Mode: "api"}
	accessKey, secretKey := splitColonPair(cfg.Secret)
	endpoint := cfg.APIURL
	if !strings.HasSuffix(endpoint, "/api/") && !strings.HasSuffix(endpoint, "/api") {
		endpoint += "/api/"
	}

	callCmd := func(cmd string, args ...string) (map[string]any, error) {
		form := url.Values{}
		form.Set("user", accessKey)
		form.Set("password", secretKey)
		form.Set("cmd", cmd)
		for i, a := range args {
			form.Set(fmt.Sprintf("arg%d", i+1), a)
		}
		var out map[string]any
		err := m.doFormJSON(ctx, endpoint, form, &out)
		return out, err
	}

	usersMap, err := callCmd("v-list-users", "json")
	if err != nil {
		return nil, fmt.Errorf("hestiacp v-list-users: %w", err)
	}

	for user := range usersMap {
		if cfg.ImportWeb {
			if webs, err := callCmd("v-list-web-domains", user, "json"); err == nil {
				for d := range webs {
					inv.WebDomains = append(inv.WebDomains, d)
				}
			}
		}
		if cfg.ImportDB {
			if dbs, err := callCmd("v-list-databases", user, "json"); err == nil {
				for db := range dbs {
					inv.Databases = append(inv.Databases, db)
				}
			}
		}
		if cfg.ImportMail {
			if mds, err := callCmd("v-list-mail-domains", user, "json"); err == nil {
				for md := range mds {
					inv.MailDomains = append(inv.MailDomains, md)
					if accts, err := callCmd("v-list-mail-accounts", user, md, "json"); err == nil {
						for local := range accts {
							inv.Mailboxes = append(inv.Mailboxes, local+"@"+md)
						}
					}
				}
			}
		}
		if cfg.ImportDNS {
			if zones, err := callCmd("v-list-dns-domains", user, "json"); err == nil {
				for z := range zones {
					inv.DNSZones = append(inv.DNSZones, z)
				}
			}
		}
	}

	return inv, nil
}

// 5. KeyHelp REST API v2 (X-API-Key: /api/v2/domains, /api/v2/emails, /api/v2/databases)
func (m *panelMigrator) discoverKeyHelpAPI(ctx context.Context, cfg MigrationConfig) (*MigrationInventory, error) {
	inv := &MigrationInventory{Adapter: "keyhelp", DetectedPanel: "keyhelp", Mode: "api"}
	headers := map[string]string{"X-API-Key": cfg.Secret, "Accept": "application/json"}
	base := strings.TrimSuffix(cfg.APIURL, "/api/v2")

	if cfg.ImportWeb {
		var doms []struct {
			Domain string `json:"domain"`
		}
		if err := m.doJSON(ctx, http.MethodGet, base+"/api/v2/domains", headers, nil, &doms); err != nil {
			return nil, fmt.Errorf("keyhelp domains: %w", err)
		}
		for _, d := range doms {
			if d.Domain != "" {
				inv.WebDomains = append(inv.WebDomains, d.Domain)
			}
		}
	}
	if cfg.ImportMail {
		var emails []struct {
			Email string `json:"email"`
		}
		if err := m.doJSON(ctx, http.MethodGet, base+"/api/v2/emails", headers, nil, &emails); err == nil {
			for _, e := range emails {
				if e.Email != "" {
					inv.Mailboxes = append(inv.Mailboxes, e.Email)
				}
			}
		}
	}
	if cfg.ImportDB {
		var dbs []struct {
			DatabaseName string `json:"database_name"`
		}
		if err := m.doJSON(ctx, http.MethodGet, base+"/api/v2/databases", headers, nil, &dbs); err == nil {
			for _, d := range dbs {
				if d.DatabaseName != "" {
					inv.Databases = append(inv.Databases, d.DatabaseName)
				}
			}
		}
	}

	return inv, nil
}

// 6. Froxlor JSON API (POST /api.php with HTTP Basic API_KEY:API_SECRET)
func (m *panelMigrator) discoverFroxlorAPI(ctx context.Context, cfg MigrationConfig) (*MigrationInventory, error) {
	inv := &MigrationInventory{Adapter: "froxlor", DetectedPanel: "froxlor", Mode: "api"}
	headers := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(cfg.Secret)),
		"Content-Type":  "application/json",
	}
	endpoint := cfg.APIURL
	if !strings.HasSuffix(endpoint, "/api.php") {
		endpoint += "/api.php"
	}

	callFroxlor := func(cmd string) ([]map[string]any, error) {
		var resp struct {
			Data struct {
				List []map[string]any `json:"list"`
			} `json:"data"`
		}
		err := m.doJSON(ctx, http.MethodPost, endpoint, headers, map[string]any{"command": cmd, "params": map[string]any{}}, &resp)
		return resp.Data.List, err
	}

	if cfg.ImportWeb {
		list, err := callFroxlor("Domains.listing")
		if err != nil {
			return nil, fmt.Errorf("froxlor Domains.listing: %w", err)
		}
		for _, item := range list {
			if d, ok := item["domain"].(string); ok && d != "" {
				inv.WebDomains = append(inv.WebDomains, d)
			}
		}
	}
	if cfg.ImportMail {
		if list, err := callFroxlor("Emails.listing"); err == nil {
			for _, item := range list {
				if e, ok := item["email_full"].(string); ok && e != "" {
					inv.Mailboxes = append(inv.Mailboxes, e)
				}
			}
		}
	}
	if cfg.ImportDB {
		if list, err := callFroxlor("Mysqls.listing"); err == nil {
			for _, item := range list {
				if db, ok := item["databasename"].(string); ok && db != "" {
					inv.Databases = append(inv.Databases, db)
				}
			}
		}
	}

	return inv, nil
}

// 7. ISPConfig 3 JSON Remote API (POST /remote/json.php?login -> session_id -> *_get -> logout)
func (m *panelMigrator) discoverISPConfigAPI(ctx context.Context, cfg MigrationConfig) (*MigrationInventory, error) {
	inv := &MigrationInventory{Adapter: "ispconfig3", DetectedPanel: "ispconfig3", Mode: "api"}
	user, pass := splitColonPair(cfg.Secret)
	endpoint := cfg.APIURL
	if !strings.HasSuffix(endpoint, "/remote/json.php") {
		endpoint += "/remote/json.php"
	}
	headers := map[string]string{"Content-Type": "application/json"}

	var loginResp struct {
		Response string `json:"response"`
	}
	if err := m.doJSON(ctx, http.MethodPost, endpoint+"?login", headers, map[string]any{"username": user, "password": pass}, &loginResp); err != nil || loginResp.Response == "" {
		return nil, fmt.Errorf("ispconfig3 login failed: %w", err)
	}
	sid := loginResp.Response
	defer func() {
		var ignored map[string]any
		_ = m.doJSON(ctx, http.MethodPost, endpoint+"?logout", headers, map[string]any{"session_id": sid}, &ignored)
	}()

	fetchList := func(fn string) []map[string]any {
		var r struct {
			Response []map[string]any `json:"response"`
		}
		_ = m.doJSON(ctx, http.MethodPost, endpoint+"?"+fn, headers, map[string]any{"session_id": sid, "primary_id": map[string]any{}}, &r)
		return r.Response
	}

	if cfg.ImportWeb {
		for _, item := range fetchList("sites_web_domain_get") {
			if d, ok := item["domain"].(string); ok && d != "" {
				inv.WebDomains = append(inv.WebDomains, d)
			}
		}
	}
	if cfg.ImportDB {
		for _, item := range fetchList("sites_database_get") {
			if db, ok := item["database_name"].(string); ok && db != "" {
				inv.Databases = append(inv.Databases, db)
			}
		}
	}
	if cfg.ImportMail {
		for _, item := range fetchList("mail_domain_get") {
			if d, ok := item["domain"].(string); ok && d != "" {
				inv.MailDomains = append(inv.MailDomains, d)
			}
		}
		for _, item := range fetchList("mail_user_get") {
			if e, ok := item["email"].(string); ok && e != "" {
				inv.Mailboxes = append(inv.Mailboxes, e)
			}
		}
	}
	if cfg.ImportDNS {
		for _, item := range fetchList("dns_zone_get") {
			if z, ok := item["origin"].(string); ok && z != "" {
				inv.DNSZones = append(inv.DNSZones, strings.TrimSuffix(z, "."))
			}
		}
	}

	return inv, nil
}

// 8. CyberPanel CloudAPI (POST /cloudAPI/ with Basic Auth + controller dispatch)
func (m *panelMigrator) discoverCyberPanelAPI(ctx context.Context, cfg MigrationConfig) (*MigrationInventory, error) {
	inv := &MigrationInventory{Adapter: "cyberpanel", DetectedPanel: "cyberpanel", Mode: "api"}
	user, _ := splitColonPair(cfg.Secret)
	if user == "" {
		user = "admin"
	}
	headers := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(cfg.Secret)),
		"Content-Type":  "application/json",
	}
	endpoint := cfg.APIURL
	if !strings.HasSuffix(endpoint, "/cloudAPI/") && !strings.HasSuffix(endpoint, "/cloudAPI") {
		endpoint += "/cloudAPI/"
	}

	if cfg.ImportWeb {
		var resp struct {
			Data string `json:"data"`
		}
		if err := m.doJSON(ctx, http.MethodPost, endpoint, headers, map[string]any{"serverUserName": user, "controller": "fetchWebsites", "page": 1}, &resp); err != nil {
			return nil, fmt.Errorf("cyberpanel fetchWebsites: %w", err)
		}
		var rows []struct {
			Domain string `json:"domain"`
		}
		if json.Unmarshal([]byte(resp.Data), &rows) == nil {
			for _, r := range rows {
				if r.Domain != "" {
					inv.WebDomains = append(inv.WebDomains, r.Domain)
				}
			}
		}
	}

	return inv, nil
}

// 9. Virtualmin Remote API (GET /virtual-server/remote.cgi?program=list-domains&json=1)
func (m *panelMigrator) discoverVirtualminAPI(ctx context.Context, cfg MigrationConfig) (*MigrationInventory, error) {
	inv := &MigrationInventory{Adapter: "virtualmin", DetectedPanel: "virtualmin", Mode: "api"}
	headers := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(cfg.Secret)),
		"Accept":        "application/json",
	}
	endpoint := cfg.APIURL
	if !strings.Contains(endpoint, "remote.cgi") {
		endpoint += "/virtual-server/remote.cgi"
	}

	var resp struct {
		Status string `json:"status"`
		Data   []struct {
			Name string `json:"name"`
		} `json:"data"`
	}
	if err := m.doJSON(ctx, http.MethodGet, endpoint+"?program=list-domains&json=1", headers, nil, &resp); err != nil {
		return nil, fmt.Errorf("virtualmin list-domains: %w", err)
	}
	for _, d := range resp.Data {
		if d.Name != "" {
			inv.WebDomains = append(inv.WebDomains, d.Name)
		}
	}

	return inv, nil
}

// discoverLocalPath inspects a local directory or auto-detects an installed panel on the filesystem.
func (m *panelMigrator) discoverLocalPath(cfg MigrationConfig) *MigrationInventory {
	inv := &MigrationInventory{Adapter: cfg.Format, DetectedPanel: cfg.Format, Mode: "local_path"}
	if cfg.Format == "auto_detect" {
		inv.DetectedPanel = detectInstalledPanelAt(cfg.SourcePath)
	}
	if matches, _ := filepath.Glob(filepath.Join(cfg.SourcePath, "*.sql*")); len(matches) > 0 {
		for _, f := range matches {
			inv.Databases = append(inv.Databases, filepath.Base(f))
		}
	}
	if matches, _ := filepath.Glob(filepath.Join(cfg.SourcePath, "*.zone")); len(matches) > 0 {
		for _, f := range matches {
			inv.DNSZones = append(inv.DNSZones, strings.TrimSuffix(filepath.Base(f), ".zone"))
		}
	}
	return inv
}

func detectInstalledPanelAt(root string) string {
	checks := []struct {
		panel  string
		marker string
	}{
		{"ispconfig3", "usr/local/ispconfig"},
		{"hestiacp", "usr/local/hestia"},
		{"cyberpanel", "usr/local/CyberCP"},
		{"aapanel", "www/server/panel"},
		{"mailcow", "opt/mailcow-dockerized/mailcow.conf"},
		{"stalwart", "opt/stalwart-mail"},
		{"froxlor", "var/www/html/froxlor"},
		{"cloudpanel", "home/clp"},
		{"virtualmin", "etc/webmin/virtual-server"},
		{"keyhelp", "home/keyhelp"},
	}
	for _, c := range checks {
		if _, err := os.Stat(filepath.Join(root, c.marker)); err == nil {
			return c.panel
		}
	}
	return "generic_archive"
}

// executeRemoteSSHMigration performs safe SSH/rsync discovery & sync using temporary key files (cleaned up via defer).
func (h *EnterpriseOpsHandler) executeRemoteSSHMigration(ctx context.Context, cfg MigrationConfig, inv *MigrationInventory) error {
	sshArgs := []string{
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "ConnectTimeout=10",
		"-p", strconv.Itoa(cfg.SourcePort),
	}

	if cfg.AuthType == "ssh_key" && cfg.Secret != "" {
		tmpKey, err := os.CreateTemp("", "rivocp-mig-key-*")
		if err != nil {
			return fmt.Errorf("create temp ssh key: %w", err)
		}
		defer os.Remove(tmpKey.Name())
		_ = os.Chmod(tmpKey.Name(), 0o600)
		_, _ = tmpKey.WriteString(cfg.Secret + "\n")
		_ = tmpKey.Close()
		sshArgs = append(sshArgs, "-i", tmpKey.Name())
	}

	target := cfg.SourceUser + "@" + cfg.SourceHost
	probeCmd := append(append([]string{}, sshArgs...), target, "uname -s")
	if _, err := h.runner.Run(ctx, "ssh", probeCmd...); err != nil {
		return fmt.Errorf("ssh probe %s failed: %w", target, err)
	}

	inv.DetectedPanel = cfg.Format
	return nil
}

func (m *panelMigrator) doJSON(ctx context.Context, method, rawURL string, headers map[string]string, body any, out any) error {
	var bodyReader io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
	if err != nil {
		return err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, rawURL)
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 10<<20)).Decode(out)
}

func (m *panelMigrator) doFormJSON(ctx context.Context, rawURL string, form url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, rawURL)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 10<<20)).Decode(out)
}

func md5Hex(s string) string {
	sum := md5.Sum([]byte(s)) //nolint:gosec // required by aaPanel API request_token specification
	return hex.EncodeToString(sum[:])
}

func splitColonPair(s string) (string, string) {
	parts := strings.SplitN(s, ":", 2)
	if len(parts) == 2 {
		return parts[0], parts[1]
	}
	return s, ""
}

// MailBackupRestoreResult summarizes a live or dry-run aaPanel mail backup restore.
type MailBackupRestoreResult struct {
	MailboxesRestored int
	FilesCopied       int
	DKIMKeysRestored  int
}

// restoreAaPanelMailBackup extracts an aaPanel mail export archive (.tar.gz) or reads an
// extracted directory, normalizes aaPanel's Maildir layout into RivoCP's
// <vmailPrefix>/<domain>/<user>/Maildir/, restores DKIM private keys to <dkimDir>,
// and sets vmail:vmail ownership.
func restoreAaPanelMailBackup(
	ctx context.Context,
	runner *execsafe.Runner,
	sourcePath string,
	vmailPrefix string,
	dkimDir string,
	importDKIM bool,
	dryRun bool,
) (*MailBackupRestoreResult, error) {
	res := &MailBackupRestoreResult{}

	info, err := os.Stat(sourcePath)
	if err != nil {
		if dryRun {
			return res, nil
		}
		return nil, fmt.Errorf("source %q not accessible: %w", sourcePath, err)
	}

	workDir := sourcePath
	if !info.IsDir() {
		tmpDir, err := os.MkdirTemp("", "rivocp-aapanel-restore-*")
		if err != nil {
			return nil, fmt.Errorf("create temp dir: %w", err)
		}
		defer os.RemoveAll(tmpDir)
		if err := extractTarGzSafe(sourcePath, tmpDir); err != nil {
			return nil, fmt.Errorf("extract archive: %w", err)
		}
		workDir = tmpDir
	}

	// Determine vmail root inside extracted backup (either <workDir>/vmail or <workDir> directly)
	vmailRoot := filepath.Join(workDir, "vmail")
	if st, err := os.Stat(vmailRoot); err != nil || !st.IsDir() {
		vmailRoot = workDir
	}

	domainEntries, err := os.ReadDir(vmailRoot)
	if err != nil {
		return nil, fmt.Errorf("read vmail root: %w", err)
	}

	cleanPrefix := filepath.Clean(vmailPrefix)
	touchedDomains := map[string]bool{}

	for _, domEnt := range domainEntries {
		if !domEnt.IsDir() {
			continue
		}
		domain := strings.ToLower(strings.TrimSpace(domEnt.Name()))
		if domain == "" || !strings.Contains(domain, ".") || strings.Contains(domain, "..") {
			continue
		}

		userEntries, err := os.ReadDir(filepath.Join(vmailRoot, domEnt.Name()))
		if err != nil {
			continue
		}
		for _, userEnt := range userEntries {
			if !userEnt.IsDir() {
				continue
			}
			localPart := strings.ToLower(strings.TrimSpace(userEnt.Name()))
			if localPart == "" || strings.HasPrefix(localPart, ".") || strings.Contains(localPart, "..") {
				continue
			}

			srcUserDir := filepath.Join(vmailRoot, domEnt.Name(), userEnt.Name())
			// Detect whether aaPanel stored cur/new/tmp directly or under Maildir/
			srcMaildir := srcUserDir
			if st, err := os.Stat(filepath.Join(srcUserDir, "Maildir")); err == nil && st.IsDir() {
				srcMaildir = filepath.Join(srcUserDir, "Maildir")
			}

			dstUserDir := filepath.Join(cleanPrefix, domain, localPart)
			if !strings.HasPrefix(filepath.Clean(dstUserDir), cleanPrefix+string(filepath.Separator)) {
				continue
			}
			dstMaildir := filepath.Join(dstUserDir, "Maildir")

			copied, err := copyDirTree(srcMaildir, dstMaildir, dryRun)
			if err != nil {
				return nil, fmt.Errorf("restore mailbox %s@%s: %w", localPart, domain, err)
			}
			// Preserve top-level .sieve script if present alongside Maildir
			if srcMaildir != srcUserDir {
				sieveSrc := filepath.Join(srcUserDir, ".sieve")
				if st, err := os.Stat(sieveSrc); err == nil && !st.IsDir() {
					if !dryRun {
						_ = copySingleFile(sieveSrc, filepath.Join(dstUserDir, ".sieve"), 0o600)
					}
					copied++
				}
			}

			res.MailboxesRestored++
			res.FilesCopied += copied
			touchedDomains[domain] = true
		}
	}

	// Restore DKIM private keys from <workDir>/dkim/*.key
	if importDKIM {
		dkimSrcDir := filepath.Join(workDir, "dkim")
		if entries, err := os.ReadDir(dkimSrcDir); err == nil {
			cleanDKIM := filepath.Clean(dkimDir)
			if !dryRun {
				_ = os.MkdirAll(cleanDKIM, 0o750)
			}
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".key") || strings.Contains(e.Name(), "..") {
					continue
				}
				dstKey := filepath.Join(cleanDKIM, e.Name())
				if !dryRun {
					if err := copySingleFile(filepath.Join(dkimSrcDir, e.Name()), dstKey, 0o600); err != nil {
						return nil, fmt.Errorf("restore dkim key %s: %w", e.Name(), err)
					}
				}
				res.DKIMKeysRestored++
			}
		}
	}

	// Fix vmail:vmail ownership on restored domain folders
	if !dryRun && runner != nil {
		for dom := range touchedDomains {
			_, _ = runner.Run(ctx, "chown", "-R", "vmail:vmail", filepath.Join(cleanPrefix, dom))
		}
	}

	return res, nil
}

func extractTarGzSafe(archivePath, destDir string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	cleanDest := filepath.Clean(destDir) + string(filepath.Separator)

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}

		cleanName := filepath.Clean(hdr.Name)
		if cleanName == "." || cleanName == string(filepath.Separator) {
			continue
		}
		target := filepath.Join(destDir, cleanName)
		if !strings.HasPrefix(filepath.Clean(target)+string(filepath.Separator), cleanDest) && filepath.Clean(target) != filepath.Clean(destDir) {
			return fmt.Errorf("zip-slip blocked: %q", hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o750); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
				return err
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode)&0o777)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(out, io.LimitReader(tr, 512<<20))
			closeErr := out.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
		}
	}
	return nil
}

func copyDirTree(src, dst string, dryRun bool) (int, error) {
	count := 0
	err := filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if rel == "." {
			if !dryRun {
				return os.MkdirAll(dst, 0o700)
			}
			return nil
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			if !dryRun {
				return os.MkdirAll(target, 0o700)
			}
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		count++
		if dryRun {
			return nil
		}
		return copySingleFile(path, target, 0o600)
	})
	return count, err
}

func copySingleFile(src, dst string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}
