# Changelog

All notable changes to **RivoCP Agent (`rivocpd`)** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased]

### Added
- **Official `nginx.org` Repository Handler (`internal/handlers/enterprise_ops.go`):** Added native `rivo_nginx_repo` handler configuring the official `nginx.org` GPG key, APT `sources.list.d/nginx.list` + `99nginx` pinning (`Pin-Priority: 900`), installing/upgrading official `nginx`, ensuring `/etc/nginx/sites-enabled/*` & `user www-data;`, and reloading after `nginx -t`.

## [0.0.1] - 2026-12-08

> **First Public Beta (`0.x.x` development series)** — Zero-dependency Go provisioning & realtime monitoring daemon (`rivocpd`).

### Changed
- **Full Runtime Path Cutover (`/usr/local/rivocp`):** Updated all ACME webroot, Panel v2, and template paths in `internal/handlers/{docker,mail,nodeapp,updater,web}.go` from `/usr/local/ispconfig` to `/usr/local/rivocp`.

### Added
- **Enterprise Mail, Docker & GitHub Auto-Deploy Handlers (`internal/handlers/enterprise_ops.go`, `enterprise_ops_test.go`, `registry.go`):** Added native `sys_datalog` handlers for `rivo_mail_archive_policies` (Postfix `sender_bcc_maps`/`recipient_bcc_maps` + `postmap`), `rivo_mail_queue_action` (`postqueue -f` / `postsuper -d`), `rivo_mail_imap_sync`, `rivo_docker_host` (`docker_install` / `docker_system_prune`), `rivo_docker_exec`, `rivo_docker_cron_jobs`, `rivo_docker_backups`, and `rivo_github_deployments`.
- **2-Lane Parallel Worker Pool (`internal/worker/worker.go`, `worker_test.go`):** Splits `sys_datalog` execution into a strict sequential **Fast Lane** (Web, Mail, DNS, Firewall, Cron, FTP, Shell, DB configs with deduplicated `ReloadQueue`) and a bounded **3-Goroutine Async Background Pool** (`rivo_security_audits`, `rivo_update_jobs`, `rivo_server_operations`, `web_backup`, `mail_backup`, `rivo_docker_stacks`) with `inFlight` deduplication and graceful drain on shutdown — verified with `go test -race ./...` on Go 1.27.4.
- **Database Engine Operations & Multi-Engine Instance Handler (`internal/handlers/database_ops.go`, `database_ops_test.go`, `registry.go`, `execsafe.go`):** Handles `rivo_server_operations` (`db_engine_install`, `mariadb_switch_version`, `db_admin_app_install`, `db_admin_app_uninstall`) and `rivo_database_instances` (MariaDB, MySQL, PostgreSQL, Redis, Valkey, Dragonfly, KeyDB, MongoDB) with strict allowlists and zero shell execution.
- **Docker Compose, GitHub Sync & Traefik v3 / NGINX Routing Handler (`internal/handlers/docker.go`, `docker_test.go`):** Manages `rivo_docker_stacks` with optional `git clone`/`fetch` sync from GitHub, automatic Traefik v3 `compose.override.yaml` TLS/ACME router labels, or HTTP/2+3 NGINX WebSocket reverse proxy + ACME SSL.
- **Native Node.js App Provisioning Handler (`internal/handlers/nodeapp.go`, `nodeapp_test.go`):** Provisions per-app hardened `systemd` units (`rivocp-node-<app>.service` with `fnm`, `MemoryMax=1G`, `EnvironmentFile`) and HTTP/2+3 NGINX WebSocket reverse-proxy vhosts with EC-256 ACME SSL for `rivo_node_apps`.
- **Self-Update, Signed Micro-Patch & 1-Click Rollback Handler (`internal/handlers/updater.go`, `updater_test.go`):** Handles `rivo_update_jobs` (`hotfix_apply`, `hotfix_rollback`, `full_update`) with strict `RivoCP/*` HTTPS allowlist, SHA-256 verification, path-traversal protection, automatic file backup to `/var/backup/rivocp-patches/<id>/`, and `php artisan filament:optimize`.
- **Open-Source Security Audit Handler (`internal/handlers/security_audit.go`, `security_audit_test.go`, `execsafe.go`):** Executes allowlisted **Lynis**, **Trivy**, and **testssl.sh** scans (zero `/bin/sh`) triggered by `rivo_security_audits` datalog jobs, with native parsers for `lynis-report.dat`, Trivy JSON, and `testssl.sh` JSON.
- **Native Service Auto-Heal (`internal/monitor/autoheal.go`, `autoheal_test.go`, `worker.go`):** Replaces legacy Monit by automatically restarting crashed enabled systemd services (`nginx`, `apache2`, `mariadb`, `postfix`, `dovecot`, `rspamd`, `bind9`, `pure-ftpd-mysql`, `crowdsec`) with per-service 2-minute cooldown protection.
- **Zero-Config RFC 8461 MTA-STS Policy & HTTPS Vhost Provisioning (`internal/handlers/mail.go`, `dns_mail_test.go`):**
  - Handles `rivo_mail_domain_security` datalog events: atomically writes `/var/www/mta-sts/<domain>/.well-known/mta-sts.txt`, requests an EC-256 certificate for `mta-sts.<domain>` via `acme.sh`, provisions a pretty-formatted HTTPS NGINX vhost (`100-mta-sts.<domain>.vhost`), and cleans up automatically when `mta_sts_mode=none` or deleted.
- **Complete 1:1 PHP-Daemon Parity (`internal/templates`, `internal/cron`, `internal/monitor/extended.go`, `internal/handlers/{webfolder,backup,extra}.go`):**
  - **`conf-custom` Template Engine (`internal/templates/engine.go`):** Evaluates `.master` templates (`<tmpl_if>`, `<tmpl_else>`, `{tmpl_var}`) with full `conf-custom/` override precedence, integrated directly into `WebHandler`.
  - **Web Folder Protection & Symlinks (`internal/handlers/webfolder.go`):** `.htaccess` + `.htpasswd` (`web_folder`, `web_folder_user`) and `/var/www/<domain>` symlinks.
  - **Backups & Restore (`internal/handlers/backup.go`):** Website (`tar`/`borg`), MariaDB/MySQL (`mariadb-dump`), and Maildir backups, restore, and retention rotation (`web_backup`, `mail_backup`).
  - **Extended Plugins (`internal/handlers/extra.go`):** `mail_get` (Getmail), `mail_content_filter`/`mail_relay_recipient`/`mail_transport` (Postfix), `spamfilter_policy`/`spamfilter_users` (Rspamd), `postgresql_database` (`psql`), `server_ip` (Netplan), `squid_domain` (Squid), `server` (service enable/disable), `software_update_inst`, `rivo_extensions`.
  - **Native Go Maintenance Cron Scheduler & Extended Monitoring (`internal/cron/scheduler.go`, `internal/monitor/extended.go`):** Replaces PHP `server/cron.php` (`150-php_version_autodiscovery`, `500-clean_mailboxes`, `600-jailkit_maintenance`, `900-letsencrypt_renew`) and adds extended `/proc/cpuinfo`, `/proc/mdstat`, `/proc/version`, `df`, `postqueue`, `fail2ban-client`, `apt-get -s upgrade`, and log tail probes.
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
