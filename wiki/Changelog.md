# Changelog

This page mirrors [`CHANGELOG.md`](../CHANGELOG.md) in the repository root.

---

All notable changes to `sigmaos-security-hardening` are documented here.
This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

> **Rolling release**: changes are pushed directly to `main`. Each entry
> reflects the state at the named version.

---

## [Unreleased]

No pending changes.

---

## [0.2.0] - 2026-12-12

### Added
- `src/tools.rs`: central tool resolver — `resolve_bin(env_var, default)` and
  `run(bin, args)` — used by all system-call sites. Every binary call now
  honours an env-var override (`SIGMAOS_SYSTEMCTL`, `SIGMAOS_UFW`,
  `SIGMAOS_AUDITD`, `SIGMAOS_CVE_CHECK`, `SIGMAOS_LYNIS`).
- `SecurityError` new variants: `ExternalToolFailed`, `ExternalToolNotFound`,
  `Parse` (all via `thiserror`). No `Box<dyn Error>` in public API.
- Live CIS/STIG compliance checks with evidence strings.
- `tracing` + `tracing-subscriber` replace `log`/`env_logger`; log level
  controlled by `SIGMAOS_LOG`.
- `[[bin]]` section in `Cargo.toml`.
- 6 integration tests + 4 property-based tests.
- Mock scripts for root-free testing.
- CI pipeline: fmt, clippy, build, test, audit.
- `COMPONENT.toml` updated with cross-references and capabilities.
- Wiki expanded with 5 new pages.

### Changed
- `apply_hardening` returns `Result<(), SecurityError>` instead of
  `Result<(), Box<dyn Error>>`.
- Graceful fallback for absent tools (warn + empty result).
- Vulnerability description improved.
- Version bumped to `0.2.0`.

### Removed
- `log` and `env_logger` dependencies.

---

## [0.1.0] - 2026-12-02

### Added
- Initial `sigmaos-security-hardening` component.
