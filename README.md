<div align="center">
  <img src=".github/assets/social-banner.png" alt="RivoCP Agent Banner" width="100%" />

  # RivoCP Agent (`rivocpd`)

  **Zero-Dependency, Memory-Safe Go Provisioning & Realtime Monitoring Daemon for [RivoCP](https://github.com/RivoCP/rivocp) — `v0.0.1` Beta**

  [![Code Quality](https://github.com/RivoCP/agent/actions/workflows/quality.yml/badge.svg)](https://github.com/RivoCP/agent/actions/workflows/quality.yml)
  [![Security Scanning](https://github.com/RivoCP/agent/actions/workflows/security.yml/badge.svg)](https://github.com/RivoCP/agent/actions/workflows/security.yml)
  [![Release](https://github.com/RivoCP/agent/actions/workflows/release.yml/badge.svg)](https://github.com/RivoCP/agent/actions/workflows/release.yml)
  [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/RivoCP/agent/badge)](https://scorecard.dev/viewer/?uri=github.com/RivoCP/agent)
  [![License](https://img.shields.io/badge/License-BSD--3--Clause-blue.svg)](LICENSE)
  [![Support](https://img.shields.io/badge/Support-donate.goover.dev-ff69b4?logo=ko-fi&logoColor=white)](https://donate.goover.dev)
</div>

---

## ✨ Overview

**`rivocpd`** is the next-generation, zero-dependency **Go** node agent for **[RivoCP](https://github.com/RivoCP/rivocp)**. It compiles to a single static Linux binary (`amd64` & `arm64`) with **zero PHP runtime or C extension dependencies** on managed slave nodes.

### Security & Architecture Highlights
- **Control-Plane API Bridge (`internal/datalog`):** Polls `sys_datalog` jobs (`GET /api/v1/agent/jobs`), acknowledges execution (`POST /api/v1/agent/jobs/{id}/ack`), and pushes realtime telemetry (`POST /api/v1/agent/monitor`) over HTTPS with Sanctum Bearer tokens — no direct SQL credentials required on managed nodes.
- **Modular Provisioning Handlers (`internal/handlers`):**
  - **Web (`web.go`, `web_templates.go`):** Full production provisioning for `web_domain` & `rivo_web_site_profiles` — `nginx`, `apache2`, and `hybrid` (NGINX HTTP/2+3 QUIC → Apache2) modes, Linux `groupadd`/`useradd`/`chown`/`chattr ±i`, per-site PHP-FPM pools (`open_basedir`, `custom_php_ini`), SSL/ACME (`acme.sh` / `certbot` + custom PEMs), aliases, redirects, and custom directives formatted via `internal/formatter`.
  - **DNS (`dns.go`):** `dns_soa` & `dns_rr` — full BIND9 zone rendering (`A`, `AAAA`, `CNAME`, `MX`, `TXT`, `SRV`, `CAA`, `NS`, `PTR`, `TLSA`), atomic `named.conf.local` management, ECDSAP256SHA256 DNSSEC signing (`dnssec-keygen`/`dnssec-signzone`), `named-checkzone` + `named-checkconf` validation, and `rndc reload`.
  - **Mail (`mail.go`):** `mail_domain`, `mail_user`, `mail_forwarding`, `mail_user_filter` — chroot-checked `Maildir` + default folders, `chown vmail:vmail`, Dovecot Sieve junk/autoresponder scripts (`sievec`), Rspamd DKIM key provisioning (`rspamadm dkim_keygen`), and `rspamd`/`postfix`/`dovecot` reloads.
  - **System & Database (`system.go`, `database.go`):** Full UFW TCP/UDP firewall sync, atomic `/etc/cron.d/rivocp_*` cron jobs (shell & URL), Linux `shell_user` + Jailkit + validated `~/.ssh/authorized_keys`, `ftp_user` + `pure-ftpd-mysql` reload, and local MariaDB/MySQL `web_database` & `web_database_user` provisioning with strict SQL identifier validation.
  - **Web Folders, Backups & Extended Plugins (`webfolder.go`, `backup.go`, `extra.go`):** `.htaccess`/`.htpasswd` (`web_folder*`), website/DB/mail `tar`/`borg`/`mariadb-dump` backups & restores with retention pruning, Getmail, Postfix/Rspamd maps, PostgreSQL (`psql`), Netplan (`server_ip`), Squid, and service-unit management.
  - **`conf-custom` Template Engine (`internal/templates`):** Evaluates `.master` templates (`<tmpl_if>`, `<tmpl_else>`, `{tmpl_var}`) with `conf-custom/` override precedence.
  - **Native Maintenance Cron Scheduler (`internal/cron`):** Replaces PHP `cron.php` with built-in periodic PHP version autodiscovery, mailbox cleanup (`doveadm`), Jailkit updates (`jk_update`), and ACME renewal (`acme.sh --cron`).
  - **Deduplicated Service Reloads (`registry.go`):** `ReloadQueue` validates configs (`nginx -t`, `apache2ctl configtest`, `php-fpm<ver> -t`) and reloads each service at most once per polling cycle.
- **Allowlisted Command Execution (`internal/execsafe`):** Direct `exec.CommandContext` without `/bin/sh`, strict binary allowlist, NUL-byte rejection, and execution timeouts.
- **Native Linux `/proc` & `systemd` Telemetry (`internal/monitor`):** Collects load average, uptime, memory, OS release, and live service states (`webserver`, `smtp_server`, `imap_server`, `pop3_server`, `bind_server`, `mysql_server`, `ftp_server`).
- **Readable Config Pretty-Formatter (`internal/formatter`):** Native Go NGINX & Apache2 vhost formatter with consistent 4-space indentation and blank-line cleanup.
  - **Enterprise Ops (`enterprise_ops.go`, `docker.go`, `nodeapp.go`, `database_ops.go`):** Native handlers for GoBD mail archiving (`sender_bcc_maps`/`recipient_bcc_maps`), Postfix queue flush/delete, IMAP sync, Docker Compose stacks, `docker system prune`, container `exec`/crons/backups, GitHub auto-deploys, Node.js (`fnm` + systemd), and multi-engine database operations.
  - **2-Lane Parallel Worker Pool (`internal/worker`):** Sequential Fast Lane (Web/Mail/DNS/Firewall/Cron) + bounded 3-goroutine Async Background Pool (Security Audits, Updates, Backups, Docker Stacks) with deduplicated `ReloadQueue`.
- **Hardened systemd Unit:** `deploy/systemd/rivocpd.service` with `TRIVY_CACHE_DIR=/var/cache/trivy`, `PrivateTmp=true`, `ProtectKernelTunables=true`, and graceful `SIGTERM` shutdown.

## 🚀 Quick Start
```bash
go build -o rivocpd ./cmd/rivocpd
./rivocpd --version
RIVOCPD_DRY_RUN=true ./rivocpd --once
```

## 📚 Related Repositories & Documentation
- **Core & Panel:** [RivoCP/rivocp](https://github.com/RivoCP/rivocp)
- **Bare-Metal AutoInstaller:** [RivoCP/autoinstaller](https://github.com/RivoCP/autoinstaller)
- **Docker & E2E Harness:** [RivoCP/docker](https://github.com/RivoCP/docker)
- **Extension & Theme Registry:** [RivoCP/registry](https://github.com/RivoCP/registry)
- **Security Policy:** [SECURITY.md](SECURITY.md)
- **Changelog:** [CHANGELOG.md](CHANGELOG.md)
- **Contributors:** [CONTRIBUTORS.md](CONTRIBUTORS.md)
