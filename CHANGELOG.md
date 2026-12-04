# Changelog

All notable changes to **RivoCP Agent (`rivocpd`)** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased]

### Added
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
