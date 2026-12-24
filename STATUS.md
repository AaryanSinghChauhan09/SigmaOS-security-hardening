# SigmaOS-security-hardening — Status, Connections & AI Agent Development Rules

> **Last Inspected:** 2026-12-12 | **Component ID:** `sigmaos-security-hardening` | **License:** `GPL-3.0-or-later`

## 1. Current Working Status

- **Description:** SigmaOS security hardening, vulnerability auditing, and CIS/STIG compliance
- **Working State:** **Implemented & Tested**
- **Component Metadata:** Name `sigmaos-security-hardening` · Version `0.2.0` · License `GPL-3.0-or-later`
- **Declared Maturity:** `implemented`
- **Test Evidence:** 14 unit tests + 6 integration tests + 4 property-based tests = 24 total
- **Primary Language & Build:** `Rust` (`Cargo.toml`)
- **Rust Safety Guard:** Yes (`#![forbid(unsafe_code)]` present)
- **Cargo Crates:** `chrono`, `serde`, `serde_json`, `thiserror`, `tracing`, `tracing-subscriber`
- **Dev Dependencies:** `proptest`, `tempfile`
- **CI Workflows:** `rust-validation.yml`, `ci.yml`

## 2. Connection Status (SigmaOS Fleet Interconnectivity)

- **Consumes:** `SigmaOS-config-system`, `SigmaOS-update-system`
- **Consumed by:** `SigmaOS-first-boot`, `SigmaOS-build-system`
- **Fleet Control Plane (`SigmaOS`):** `tools-sigmaos.sh` Present · `AGENTS.md` Present
- **GitHub Wiki Staging (`wiki/`):** Present — Home, Architecture, Development, Hardening-Profile, Compliance, Changelog

## 3. AI Agent Rules for Future Development

### 3.1 Core SigmaOS Engineering Rules (Mandatory)

- **No Demo & No Stub:** Every scaffold or placeholder must be upgraded to real, tested, production-ready code.
- **SigmaOS Identity Only:** Shipped code, comments, UI strings, and docs must carry SigmaOS identity only.
- **Verification Gate:** Before marking any change done:
  - `#![forbid(unsafe_code)]` present in crate root.
  - Run `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo build`, and `cargo test`.
- **Testing Standard (AAA + FIRST):** Fast, Isolated, Repeatable, Self-Validating, Timely tests using Arrange-Act-Assert.
- **Security & Git Hygiene:** Single `main` branch. Never commit secrets/keys/tokens.
- **Registry Sync:** Keep `COMPONENT.toml` truthful.

### 3.2 Domain-Specific Rules (Security Hardening)

- Every `Command::new("binary")` call must use `tools::run` with a `resolve_bin("SIGMAOS_VAR", "binary")` override.
- When a tool is absent (`ExternalToolNotFound`), log `warn!` and return an empty/`Unknown` result.
- No external tool names in user-facing output.
- Fail closed on every policy, permission, signature, or credential check.
- Use constant-time comparison for tokens/HMACs.

## 4. Known Gaps

- `lynis` integration: compliance scan only checks for `Warning` in stdout.
- FDE implementation: stub only.
- Secure Boot implementation: stub only.
- LSM profile management: not implemented.

## Debian-Edition Readiness

- [ ] nftables ruleset must apply on Debian trixie kernels unchanged;
      verify against the live image's nftables service.
- [ ] LUKS2, Secure Boot, and per-boot credential flows must work on the
      d-i-installed system, not only the Arch image.

<!-- sigmaos-whats-next:begin -->

## What's next

- **Declared maturity:** `Implemented`
- **Test evidence:** GitHub Actions CI workflow present (.github/workflows)
- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

<!-- sigmaos-whats-next:end -->
