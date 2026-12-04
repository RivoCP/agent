# Security Policy

**Please do NOT report security vulnerabilities through public GitHub Issues.**

Report vulnerabilities privately via **GitHub Private Vulnerability Reporting**:

👉 **[Report a vulnerability privately](https://github.com/RivoCP/agent/security/advisories/new)**

## Security Architecture
- **Zero-Dependency Static Go Binary:** No PHP runtime or C extensions required on managed nodes.
- **No Shell Injection:** All external commands execute via `execsafe.Runner` (`exec.CommandContext` with strict binary allowlist, NUL-byte rejection, and timeout — never `/bin/sh -c`).
- **Continuous Security Verification:** `govulncheck`, CodeQL (`go` & `actions`), Trivy SARIF, OpenSSF Scorecard, SHA-pinned Actions, and SLSA Build Provenance attestations on releases.
