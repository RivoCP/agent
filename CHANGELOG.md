# Changelog

All notable changes to **RivoCP Agent (`rivocpd`)** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased]

### Added
- **Full DNS (All RR Types, `named.conf.local`, DNSSEC) & Mail (Maildir, Sieve, Rspamd/DKIM) Provisioning (`internal/handlers/dns.go`, `mail.go`, `dns_mail_test.go`):**
  - **DNS (`dns_soa`, `dns_rr`):** Renders complete BIND9 zones with `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `SRV`, `CAA`, `PTR`, `TLSA`, `ALIAS`, manages `named.conf.local` zone blocks atomically, supports ECDSAP256SHA256 DNSSEC (`dnssec-keygen` + `dnssec-signzone`), and validates via `named-checkzone` & `named-checkconf` prior to `rndc reload`.
  - **Mail (`mail_domain`, `mail_user`, `mail_forwarding`, `mail_user_filter`):** Provisions full `Maildir` + `.Sent`/`.Drafts`/`.Trash`/`.Junk` folders with `chown vmail:vmail` and chroot path-traversal checks, generates & compiles Dovecot Sieve filter/autoresponder scripts (`sievec`), and provisions Rspamd DKIM keys (uploaded PEM or `rspamadm dkim_keygen`) with `rspamd`/`postfix`/`dovecot` reloads.
- **Full System, Database, Cron, Shell/SSH & Firewall Provisioning (`internal/handlers/system.go`, `database.go`, `system_test.go`):**
  - **Firewall (`firewall`):** Full UFW TCP & UDP port/range sync (`^[0-9]{1,5}(:[0-9]{1,5})?$`), enable/disable/reload, and strict injection rejection.
  - **Cron (`cron`):** Atomic `/etc/cron.d/rivocp_<id>` writes (`0644`) with schedule expression validation, URL cron (`curl`) support, and clean removal on delete/deactivate.
  - **Shell/SSH (`shell_user`) & FTP (`ftp_user`):** Linux user creation/locking/deletion, optional Jailkit (`jk_jailuser`), validated `~/.ssh/authorized_keys` (`0600`), path-traversal protection, and `pure-ftpd-mysql` reload.
  - **MariaDB / MySQL (`web_database`, `web_database_user`):** Zero-dependency local `mariadb` CLI provisioning with strict SQL identifier validation (`^[a-zA-Z0-9_]{1,64}$`), `CREATE/DROP DATABASE`, `GRANT ALL`, remote IP allowlists, and native `*HEXHASH` password hash support.
- **Full Production Web Provisioning Handler (`internal/handlers/web.go`, `web_templates.go`, `registry.go`, `execsafe.go`):**
  - Supports all 3 webserver architectures (`nginx`, `apache2`, and `hybrid` NGINX HTTP/2+3 QUIC reverse proxy → Apache2 backend) with pretty-formatted atomic `sites-available` + `sites-enabled` vhost provisioning, subdomains (`www`, `*`, `none`), alias domains, redirects (`R`, `R=301`, `proxy`), HSTS, dotfile protection, `.well-known/acme-challenge`, and custom NGINX/Apache directives.
  - Full Linux system user & group provisioning (`groupadd`, `useradd`, `userdel`), chroot-checked directory tree (`web`, `web/error`, `web/stats`, `private`, `ssl`, `tmp`, `log`, `cgi-bin`, `home/<user>`), `chown`, and immutable root locking (`chattr -i` / `chattr +i`).
  - Per-site PHP-FPM pool generation (`RenderPhpFpmPool`) with `open_basedir` isolation, `disable_functions`, `pm = ondemand|dynamic|static`, `custom_php_ini` injection, and pre-reload `php-fpm<ver> -t` validation in `ReloadQueue`.
  - Automated SSL/TLS provisioning via `acme.sh` (EC-256) or `certbot`, plus custom uploaded PEM cert/key/bundle atomic writes (`0600` key permissions).
  - Expanded unit test suite (`handlers_test.go`) verifying hybrid provisioning, custom SSL, inactive site handling, path-traversal rejection, `ReloadQueue` config tests, and full site deletion.
- **Full PHP-Daemon Parity (`internal/datalog`, `internal/handlers`, enhanced `internal/monitor` & `internal/worker`):**
  - `internal/datalog`: HTTPS + Sanctum Bearer token Control-Plane client (`FetchJobs`, `AckJob`, `PushMonitor`) against RivoCP Panel `/api/v1/agent/*` with unit tests (`client_test.go`).
  - `internal/handlers`: Modular provisioning registry (`registry.go`) with deduplicated `ReloadQueue` (`nginx -t` + `systemctl reload nginx`, `apache2ctl configtest` + `systemctl reload apache2`, `rndc reload`, `postfix`/`dovecot`) and handlers for Web (`web.go`: `web_domain`, `rivo_web_site_profiles` with atomic writes & `formatter.FormatNginx`), DNS (`dns.go`: `dns_soa`, `dns_rr` with `named-checkzone`), Mail (`mail.go`: `mail_domain`, `mail_user`, `mail_forwarding` with chroot path-traversal checks), and System (`system.go`: `firewall` UFW rules, `cron`, `ftp_user`, `shell_user`, `web_database`, `web_database_user`) plus unit tests (`handlers_test.go`).
  - `internal/monitor`: Extended Linux telemetry to collect `/proc/loadavg`, `/proc/uptime`, `/proc/meminfo`, `/etc/os-release`, and live `systemctl is-active` service states (`webserver`, `smtp_server`, `imap_server`, `pop3_server`, `bind_server`, `mysql_server`, `ftp_server`).
  - `internal/worker`: Wired full realtime cycle (`monitor.Collect` → `PushMonitor` → `FetchJobs` → `registry.Dispatch` → `AckJob` → `reloads.Flush`).
- Initial zero-dependency Go daemon scaffold (`cmd/rivocpd`) with JSON structured logging (`log/slog`), graceful `SIGTERM`/`SIGINT` shutdown, `--once`, `--config`, and `--version` flags.
- `internal/execsafe`: Strict allowlisted binary execution without `/bin/sh` + NUL-byte rejection + unit tests.
- `internal/formatter`: Native Go NGINX & Apache2 pretty-formatter + unit tests.
- `internal/monitor`: Native Linux `/proc` load & memory collector with zero shell invocations.
- `internal/worker` & `deploy/systemd/rivocpd.service`: Realtime heartbeat/polling loop & hardened systemd service unit.
- SHA-pinned GitHub Actions (`quality.yml` with `go test -race`, `go vet`, `govulncheck`, `amd64`/`arm64` cross-builds; `security.yml` with CodeQL `go`+`actions`, Trivy SARIF, OpenSSF Scorecard; `release.yml` with SHA-256 checksums & SLSA Build Provenance).
