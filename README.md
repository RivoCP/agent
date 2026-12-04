<div align="center">
  <img src=".github/assets/social-banner.png" alt="RivoCP Agent Banner" width="100%" />

  # RivoCP Agent (`rivocpd`)

  **Zero-Dependency, Memory-Safe Go Provisioning & Realtime Monitoring Daemon for [RivoCP](https://github.com/RivoCP/rivocp)**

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
- **Allowlisted Command Execution (`internal/execsafe`):** Direct `exec.CommandContext` without `/bin/sh`, strict binary allowlist, NUL-byte rejection, and execution timeouts.
- **Native Linux `/proc` Telemetry (`internal/monitor`):** Collects load average and memory metrics directly from `/proc` without spawning shell processes.
- **Readable Config Pretty-Formatter (`internal/formatter`):** Native Go NGINX & Apache2 vhost formatter with consistent 4-space indentation and blank-line cleanup.
- **Hardened systemd Unit:** `deploy/systemd/rivocpd.service` with `MemoryMax=128M`, `PrivateTmp=true`, `ProtectKernelTunables=true`, and graceful `SIGTERM` shutdown.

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
