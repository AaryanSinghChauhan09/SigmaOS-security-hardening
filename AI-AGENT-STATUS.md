# SigmaOS-security-hardening — Agent Status & Rules

_Last updated: 2026-12-12 | Version: 0.2.0_

## Current working status

- **Component:** SigmaOS-security-hardening
- **Description:** SigmaOS security hardening, vulnerability auditing, and CIS/STIG compliance
- **Implementation:** Rust crate — 7 source file(s) + 3 test files
- **Language:** Rust · **Maturity:** implemented
- **Tests:** 14 unit + 6 integration + 4 property-based = 24 total · **CI workflows:** 2
- **Working tree:** clean

## Connection status

- **Origin:** https://github.com/AaryanSinghChauhan09/SigmaOS-security-hardening.git
- **Registry:** declared in COMPONENTS.toml
- **Interconnect:** `tools-sigmaos.sh` present
- **Consumes:** SigmaOS-config-system, SigmaOS-update-system
- **Consumed by:** SigmaOS-first-boot, SigmaOS-build-system

## AI agent rules for future development

**Domain**: security hardening and compliance auditing for SigmaOS.

Fleet-wide rules (apply to every change in this repo):

- SigmaOS-native code and docs only — no upstream project references;
  GPL-3.0-or-later; SigmaOS identity.
- `#![forbid(unsafe_code)]` at crate root.
- NO DEMO & NO STUB — real working code only; every change must build and
  pass tests before commit.
- AAA test pattern; run `cargo build`, `cargo test`,
  `cargo clippy -- -D warnings`, `cargo fmt --check` before committing.
- Keep `COMPONENT.toml`, `README.md`, `tools-sigmaos.sh`, `wiki/` truthful.
- Single `main` branch; feature branches only for work needing tests.
- Never commit secrets/keys/tokens — env vars or a secret manager only.

Domain-specific rules:

- Every `Command::new("binary")` call **must** use `tools::run` with a
  `resolve_bin("SIGMAOS_VAR", "binary")` override.
- When a tool is absent (`ExternalToolNotFound`), log `warn!` and return
  an empty/`Unknown` result. Never propagate the error to the caller.
- No external tool names (`cve-check`, `lynis`, `ufw`, `auditd`) in
  user-facing output — SigmaOS identity only.

## Known gaps

- `lynis` integration: compliance scan only checks for `Warning` in stdout.
- FDE implementation: stub only.
- Secure Boot implementation: stub only.
- LSM profile management: not implemented.
