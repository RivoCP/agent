# Changelog

All notable changes to **RivoCP Agent (`rivocpd`)** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased]

### Added
- Initial zero-dependency Go daemon scaffold (`cmd/rivocpd`) with JSON structured logging (`log/slog`), graceful `SIGTERM`/`SIGINT` shutdown, `--once`, `--config`, and `--version` flags.
- `internal/execsafe`: Strict allowlisted binary execution without `/bin/sh` + NUL-byte rejection + unit tests.
- `internal/formatter`: Native Go NGINX & Apache2 pretty-formatter + unit tests.
- `internal/monitor`: Native Linux `/proc` load & memory collector with zero shell invocations.
- `internal/worker` & `deploy/systemd/rivocpd.service`: Realtime heartbeat/polling loop & hardened systemd service unit.
- SHA-pinned GitHub Actions (`quality.yml` with `go test -race`, `go vet`, `govulncheck`, `amd64`/`arm64` cross-builds; `security.yml` with CodeQL `go`+`actions`, Trivy SARIF, OpenSSF Scorecard; `release.yml` with SHA-256 checksums & SLSA Build Provenance).
