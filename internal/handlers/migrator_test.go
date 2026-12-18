package handlers

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
)

func TestMigratorVerifiedPanelAPIs(t *testing.T) {
	ctx := context.Background()

	// 1. Mailcow REST API (/api/v1/get/{domain,mailbox,alias}/all + /api/v1/get/dkim/{domain})
	t.Run("mailcow_api", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-API-Key") != "MC-SECRET-KEY" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			switch r.URL.Path {
			case "/api/v1/get/domain/all":
				_, _ = w.Write([]byte(`[{"domain_name":"example.org"}]`))
			case "/api/v1/get/mailbox/all":
				_, _ = w.Write([]byte(`[{"username":"alice@example.org"},{"username":"bob@example.org"}]`))
			case "/api/v1/get/alias/all":
				_, _ = w.Write([]byte(`[{"address":"info@example.org","goto":"alice@example.org"}]`))
			case "/api/v1/get/dkim/example.org":
				_, _ = w.Write([]byte(`{"dkim_txt":"v=DKIM1;k=rsa;p=MIIBIjAN"}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		mig := newPanelMigrator()
		inv, err := mig.discoverViaAPI(ctx, MigrationConfig{
			Format: "mailcow", Mode: "api", APIURL: srv.URL, Secret: "MC-SECRET-KEY",
			ImportMail: true, ImportSSLDKIM: true,
		})
		if err != nil {
			t.Fatalf("mailcow api failed: %v", err)
		}
		if len(inv.MailDomains) != 1 || len(inv.Mailboxes) != 2 || len(inv.Aliases) != 1 || inv.DKIMKeys["example.org"] == "" {
			t.Fatalf("unexpected mailcow inventory: %+v", inv)
		}
	})

	// 2. Stalwart Mail Server HTTP API (/api/principal + /api/settings/list?prefix=signature)
	t.Run("stalwart_api", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer API_stalwart_token" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			switch r.URL.Path {
			case "/api/principal":
				_, _ = w.Write([]byte(`{"data":{"items":[
					{"type":"domain","name":"stalwart.test"},
					{"type":"individual","name":"alice","emails":["alice@stalwart.test","sales@stalwart.test"]},
					{"type":"group","name":"team","emails":["team@stalwart.test"]}
				]}}`))
			case "/api/settings/list":
				_, _ = w.Write([]byte(`{"data":{"signature.rsa.domain":"stalwart.test"}}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		mig := newPanelMigrator()
		inv, err := mig.discoverViaAPI(ctx, MigrationConfig{
			Format: "stalwart", Mode: "api", APIURL: srv.URL, Secret: "API_stalwart_token",
			ImportMail: true, ImportSSLDKIM: true,
		})
		if err != nil {
			t.Fatalf("stalwart api failed: %v", err)
		}
		if len(inv.MailDomains) != 1 || len(inv.Mailboxes) != 1 || len(inv.Aliases) != 2 || inv.DKIMKeys["stalwart.test"] == "" {
			t.Fatalf("unexpected stalwart inventory: %+v", inv)
		}
	})

	// 3. aaPanel / BT-Panel API (Web sites, Databases & mail_sys plugin with MD5 request_token verification)
	t.Run("aapanel_web_and_mail_api", func(t *testing.T) {
		fixedNow := time.Unix(1735689600, 0)
		expectedToken := md5Hex("1735689600" + md5Hex("AA_SECRET_SK"))

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			if r.FormValue("request_time") != "1735689600" || r.FormValue("request_token") != expectedToken {
				http.Error(w, "invalid aaPanel request_token", http.StatusForbidden)
				return
			}
			switch {
			case r.URL.Path == "/data" && r.URL.Query().Get("table") == "sites":
				_, _ = w.Write([]byte(`{"data":[{"name":"shop.example.org","path":"/www/wwwroot/shop.example.org"}]}`))
			case r.URL.Path == "/data" && r.URL.Query().Get("table") == "databases":
				_, _ = w.Write([]byte(`{"data":[{"name":"shop_db"}]}`))
			case r.URL.Path == "/plugin" && r.URL.Query().Get("name") == "mail_sys" && r.URL.Query().Get("s") == "get_domains":
				_, _ = w.Write([]byte(`{"data":[{"domain":"shop.example.org"}]}`))
			case r.URL.Path == "/plugin" && r.URL.Query().Get("name") == "mail_sys" && r.URL.Query().Get("s") == "get_mails":
				_, _ = w.Write([]byte(`{"data":[{"username":"support@shop.example.org"}]}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		mig := newPanelMigrator()
		mig.nowFunc = func() time.Time { return fixedNow }
		inv, err := mig.discoverViaAPI(ctx, MigrationConfig{
			Format: "aapanel", Mode: "api", APIURL: srv.URL, Secret: "AA_SECRET_SK",
			ImportWeb: true, ImportDB: true, ImportMail: true,
		})
		if err != nil {
			t.Fatalf("aapanel api failed: %v", err)
		}
		if len(inv.WebDomains) != 1 || len(inv.Databases) != 1 || len(inv.MailDomains) != 1 || len(inv.Mailboxes) != 1 {
			t.Fatalf("unexpected aapanel inventory: %+v", inv)
		}
	})

	// 4. HestiaCP REST API
	t.Run("hestiacp_api", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			if r.FormValue("user") != "AK123" || r.FormValue("password") != "SK456" {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			switch r.FormValue("cmd") {
			case "v-list-users":
				_, _ = w.Write([]byte(`{"alice":{}}`))
			case "v-list-web-domains":
				_, _ = w.Write([]byte(`{"hestia.test":{}}`))
			case "v-list-databases":
				_, _ = w.Write([]byte(`{"alice_wp":{}}`))
			case "v-list-mail-domains":
				_, _ = w.Write([]byte(`{"hestia.test":{}}`))
			case "v-list-mail-accounts":
				_, _ = w.Write([]byte(`{"info":{}}`))
			case "v-list-dns-domains":
				_, _ = w.Write([]byte(`{"hestia.test":{}}`))
			}
		}))
		defer srv.Close()

		mig := newPanelMigrator()
		inv, err := mig.discoverViaAPI(ctx, MigrationConfig{
			Format: "hestiacp", Mode: "api", APIURL: srv.URL, Secret: "AK123:SK456",
			ImportWeb: true, ImportDB: true, ImportMail: true, ImportDNS: true,
		})
		if err != nil {
			t.Fatalf("hestiacp api failed: %v", err)
		}
		if len(inv.WebDomains) != 1 || len(inv.Databases) != 1 || len(inv.Mailboxes) != 1 || len(inv.DNSZones) != 1 {
			t.Fatalf("unexpected hestiacp inventory: %+v", inv)
		}
	})

	// 5. KeyHelp API v2
	t.Run("keyhelp_api", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-API-Key") != "KH-KEY" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			switch r.URL.Path {
			case "/api/v2/domains":
				_, _ = w.Write([]byte(`[{"domain":"kh.example.org"}]`))
			case "/api/v2/emails":
				_, _ = w.Write([]byte(`[{"email":"admin@kh.example.org"}]`))
			case "/api/v2/databases":
				_, _ = w.Write([]byte(`[{"database_name":"kh_db1"}]`))
			}
		}))
		defer srv.Close()

		mig := newPanelMigrator()
		inv, err := mig.discoverViaAPI(ctx, MigrationConfig{
			Format: "keyhelp", Mode: "api", APIURL: srv.URL, Secret: "KH-KEY",
			ImportWeb: true, ImportDB: true, ImportMail: true,
		})
		if err != nil {
			t.Fatalf("keyhelp api failed: %v", err)
		}
		if len(inv.WebDomains) != 1 || len(inv.Mailboxes) != 1 || len(inv.Databases) != 1 {
			t.Fatalf("unexpected keyhelp inventory: %+v", inv)
		}
	})

	// 6. Froxlor JSON API (/api.php)
	t.Run("froxlor_api", func(t *testing.T) {
		expectedAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("fkey:fsec"))
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != expectedAuth {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			var req struct {
				Command string `json:"command"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			switch req.Command {
			case "Domains.listing":
				_, _ = w.Write([]byte(`{"data":{"list":[{"domain":"frox.test"}]}}`))
			case "Emails.listing":
				_, _ = w.Write([]byte(`{"data":{"list":[{"email_full":"hi@frox.test"}]}}`))
			case "Mysqls.listing":
				_, _ = w.Write([]byte(`{"data":{"list":[{"databasename":"frox_db"}]}}`))
			}
		}))
		defer srv.Close()

		mig := newPanelMigrator()
		inv, err := mig.discoverViaAPI(ctx, MigrationConfig{
			Format: "froxlor", Mode: "api", APIURL: srv.URL, Secret: "fkey:fsec",
			ImportWeb: true, ImportDB: true, ImportMail: true,
		})
		if err != nil {
			t.Fatalf("froxlor api failed: %v", err)
		}
		if len(inv.WebDomains) != 1 || len(inv.Mailboxes) != 1 || len(inv.Databases) != 1 {
			t.Fatalf("unexpected froxlor inventory: %+v", inv)
		}
	})

	// 7. ISPConfig 3 JSON Remote API
	t.Run("ispconfig3_api", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.RawQuery {
			case "login":
				_, _ = w.Write([]byte(`{"response":"sess-xyz"}`))
			case "sites_web_domain_get":
				_, _ = w.Write([]byte(`{"response":[{"domain":"ispc.test"}]}`))
			case "sites_database_get":
				_, _ = w.Write([]byte(`{"response":[{"database_name":"c1_app"}]}`))
			case "mail_domain_get":
				_, _ = w.Write([]byte(`{"response":[{"domain":"ispc.test"}]}`))
			case "mail_user_get":
				_, _ = w.Write([]byte(`{"response":[{"email":"post@ispc.test"}]}`))
			case "dns_zone_get":
				_, _ = w.Write([]byte(`{"response":[{"origin":"ispc.test."}]}`))
			case "logout":
				_, _ = w.Write([]byte(`{"response":true}`))
			}
		}))
		defer srv.Close()

		mig := newPanelMigrator()
		inv, err := mig.discoverViaAPI(ctx, MigrationConfig{
			Format: "ispconfig3", Mode: "api", APIURL: srv.URL, Secret: "remuser:rempass",
			ImportWeb: true, ImportDB: true, ImportMail: true, ImportDNS: true,
		})
		if err != nil {
			t.Fatalf("ispconfig3 api failed: %v", err)
		}
		if len(inv.WebDomains) != 1 || len(inv.Databases) != 1 || len(inv.Mailboxes) != 1 || len(inv.DNSZones) != 1 {
			t.Fatalf("unexpected ispconfig3 inventory: %+v", inv)
		}
	})

	// 8. CyberPanel CloudAPI & 9. Virtualmin remote.cgi
	t.Run("cyberpanel_and_virtualmin_api", func(t *testing.T) {
		cpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"data":"[{\"domain\":\"cp.test\"}]"}`))
		}))
		defer cpSrv.Close()

		vmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("program") != "list-domains" || r.URL.Query().Get("json") != "1" {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(`{"status":"success","data":[{"name":"vm.test"}]}`))
		}))
		defer vmSrv.Close()

		mig := newPanelMigrator()
		cpInv, err := mig.discoverViaAPI(ctx, MigrationConfig{Format: "cyberpanel", Mode: "api", APIURL: cpSrv.URL, Secret: "admin:pass", ImportWeb: true})
		if err != nil || len(cpInv.WebDomains) != 1 {
			t.Fatalf("cyberpanel api failed: err=%v inv=%+v", err, cpInv)
		}
		vmInv, err := mig.discoverViaAPI(ctx, MigrationConfig{Format: "virtualmin", Mode: "api", APIURL: vmSrv.URL, Secret: "root:pass", ImportWeb: true})
		if err != nil || len(vmInv.WebDomains) != 1 {
			t.Fatalf("virtualmin api failed: err=%v inv=%+v", err, vmInv)
		}
	})
}

func TestMigratorAutoDetectAndSecurityGuards(t *testing.T) {
	tmp := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tmp, "www", "server", "panel"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := detectInstalledPanelAt(tmp); got != "aapanel" {
		t.Fatalf("expected auto-detect aapanel, got %q", got)
	}

	h := NewEnterpriseOpsHandler(execsafe.NewRunner(true), true)
	reloads := NewReloadQueue()

	// SSRF cloud metadata URL must be rejected
	_, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_migration_jobs",
		Action:  "i",
		New: map[string]any{
			"source_format":   "mailcow",
			"connection_mode": "api",
			"source_api_url":  "http://169.254.169.254/latest/meta-data",
		},
	}, reloads)
	if err == nil || !strings.Contains(err.Error(), "invalid source_api_url") {
		t.Fatalf("expected SSRF metadata URL to be rejected, got: %v", err)
	}

	// Valid SSH dry-run
	out, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_migration_jobs",
		Action:  "i",
		New: map[string]any{
			"source_format":   "cloudpanel",
			"connection_mode": "remote_ssh",
			"source_host":     "old.example.org",
			"source_port":     22,
			"source_user":     "root",
			"source_path":     "/home/clp",
			"dry_run":         "y",
		},
	}, reloads)
	if err != nil || !strings.Contains(out, "dry-run: 1-click SSH migration validated") {
		t.Fatalf("expected SSH dry-run to pass, got err=%v out=%q", err, out)
	}
}

func TestRestoreAaPanelMailBackupArchiveEndToEnd(t *testing.T) {
	tmp := t.TempDir()
	archivePath := filepath.Join(tmp, "aapanel-mail-export.tar.gz")

	// Build a realistic aaPanel mail export .tar.gz with direct cur/new/tmp layout + DKIM key
	f, err := os.Create(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	gzw := gzip.NewWriter(f)
	tw := tar.NewWriter(gzw)

	files := map[string]string{
		"manifest.json":                          `{"domains":[{"domain":"example.org"}],"mailboxes":[{"email":"alice@example.org"}]}`,
		"vmail/example.org/alice/cur/1700.eml":   "Subject: Hello from aaPanel\r\n\r\nBody",
		"vmail/example.org/alice/.Sent/cur/s1":   "Subject: Sent mail\r\n\r\nSent",
		"dkim/example.org.default.key":           "-----BEGIN RSA PRIVATE KEY-----\nTEST\n-----END RSA PRIVATE KEY-----\n",
	}
	for name, content := range files {
		hdr := &tar.Header{Name: name, Mode: 0o600, Size: int64(len(content))}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	_ = tw.Close()
	_ = gzw.Close()
	_ = f.Close()

	vmailDest := filepath.Join(tmp, "vmail_dest")
	dkimDest := filepath.Join(tmp, "dkim_dest")

	res, err := restoreAaPanelMailBackup(context.Background(), execsafe.NewRunner(true), archivePath, vmailDest, dkimDest, true, false)
	if err != nil {
		t.Fatalf("restoreAaPanelMailBackup failed: %v", err)
	}
	if res.MailboxesRestored != 1 || res.FilesCopied != 2 || res.DKIMKeysRestored != 1 {
		t.Fatalf("unexpected restore counts: %+v", res)
	}

	// Verify aaPanel direct cur/ was normalized into RivoCP's Maildir/cur/
	msg, err := os.ReadFile(filepath.Join(vmailDest, "example.org", "alice", "Maildir", "cur", "1700.eml"))
	if err != nil || !strings.Contains(string(msg), "Hello from aaPanel") {
		t.Fatalf("expected restored message in Maildir/cur, err=%v got=%q", err, string(msg))
	}
	sent, err := os.ReadFile(filepath.Join(vmailDest, "example.org", "alice", "Maildir", ".Sent", "cur", "s1"))
	if err != nil || !strings.Contains(string(sent), "Sent mail") {
		t.Fatalf("expected restored sent message in Maildir/.Sent/cur, err=%v", err)
	}
	dkim, err := os.ReadFile(filepath.Join(dkimDest, "example.org.default.key"))
	if err != nil || !strings.Contains(string(dkim), "RSA PRIVATE KEY") {
		t.Fatalf("expected restored DKIM key, err=%v", err)
	}
}
