# Changelog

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
- Live CIS/STIG compliance checks: `check_apparmor`, `check_selinux`,
  `check_firewall`, `check_auditd`, `check_password_policy` — each returns
  a real verdict and an evidence string.
- `tracing` + `tracing-subscriber` replace `log`/`env_logger`; log level
  controlled by `SIGMAOS_LOG` env var (default `warn`).
- `[[bin]]` section in `Cargo.toml` with explicit binary name.
- 6 integration tests covering all env-var override paths.
- 4 property-based tests (`proptest`) covering JSON round-trips, compliance
  shape, and no-panic on arbitrary tool output.
- Mock scripts: `tests/mock_systemctl.sh`, `tests/mock_fail.sh`,
  `tests/mock_cve.sh` (committed as executable).
- `.github/workflows/ci.yml`: `fmt`, `clippy`, `build`, `test`, `audit` jobs
  with Cargo cache.
- `COMPONENT.toml` updated with `[cross_references]`, `[capabilities]`,
  `[maturity]`, and `contract_version`.
- `wiki/` expanded: `Architecture.md`, `Development.md`, `Hardening-Profile.md`,
  `Compliance.md`, `Changelog.md`.
- `CHANGELOG.md` in Keep-a-Changelog format with rolling-release note.
- `README.md` updated with full subcommand reference, env-var override table,
  and `## See Also` links.

### Changed
- `apply_hardening` and all private hardening methods now return
  `Result<(), SecurityError>` instead of `Result<(), Box<dyn Error>>`.
- `scan_vulnerabilities` now returns `Ok(vec![])` with a `warn!` log when
  the external tool is absent (graceful fallback per requirement 1.6).
- `check_compliance` likewise falls back gracefully when the external tool
  is absent.
- Vulnerability description changed from `"Vulnerability in {name}"` to
  `"Outdated package: {name}"`.
- Version bumped to `0.2.0`.

### Removed
- `log` and `env_logger` dependencies.

---

## [0.1.0] - 2026-12-02

### Added
- Initial `sigmaos-security-hardening` component: hardening, audit, CIS/STIG
  compliance stubs, CLI binary.
