# Development

## Build and Test

```bash
# Build
cargo build

# Run all tests (unit + integration + property)
cargo test

# Format check
cargo fmt --check

# Lint
cargo clippy -- -D warnings
```

## Mock Scripts

All external system calls go through `src/tools.rs::resolve_bin`, which
checks an env-var override before falling back to the system default.
Tests override these to avoid requiring root or real system tools:

| Script | Behaviour |
|---|---|
| `tests/mock_systemctl.sh` | Prints `enabled`, exits 0 |
| `tests/mock_fail.sh` | Prints `error` to stderr, exits 1 |
| `tests/mock_cve.sh` | Prints `{"items":[{"name":"test-pkg"}]}`, exits 0 |

Example integration test run with mocks:

```bash
SIGMAOS_SYSTEMCTL=tests/mock_systemctl.sh \
SIGMAOS_UFW=tests/mock_systemctl.sh \
SIGMAOS_AUDITD=tests/mock_systemctl.sh \
SIGMAOS_CVE_CHECK=tests/mock_cve.sh \
SIGMAOS_LYNIS=tests/mock_fail.sh \
  cargo test
```

## AI-Agent Rules

**Domain**: security hardening and compliance auditing for SigmaOS.

**Mandatory checks before marking any change done**:
1. `#![forbid(unsafe_code)]` present in `src/lib.rs` and `src/main.rs`.
2. `cargo fmt --check` passes.
3. `cargo clippy -- -D warnings` passes.
4. `cargo test` passes (all 24+ tests).

**Env-var override convention**: every `Command::new("binary")` call **must**
use `tools::run(&tools::resolve_bin("SIGMAOS_VAR", "binary"), args)`. Never
call system binaries directly.

**No external tool names in user-facing output**: stdout/stderr must not
mention `cve-check`, `lynis`, `ufw`, or `auditd` by name. Use SigmaOS
identity (`sigmaos-security-hardening: ...`).

**Graceful fallback**: when a tool is absent (`ExternalToolNotFound`), log
`warn!` and return an empty/`Unknown` result. Do not propagate the error to
the caller.

## Known Gaps

- `lynis` integration: compliance scan only checks for `Warning` in stdout.
  Full lynis report parsing is not implemented.
- `cargo-audit` integration: `ci.yml` runs `cargo audit` but the result is
  not surfaced in the `audit-json` output.
- FDE implementation: `enable_full_disk_encryption` is a no-op stub.
- Secure Boot implementation: `enable_secure_boot_subsystem` is a no-op stub.
- LSM profile management: AppArmor/SELinux profile loading is not implemented;
  only service enable/disable is performed.

## Current Status

- 14 unit tests (lib)
- 6 integration tests
- 4 property-based tests (proptest)
- CI: fmt, clippy, build, test, audit
