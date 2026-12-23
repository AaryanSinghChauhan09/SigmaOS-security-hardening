# SigmaOS Security Hardening

Security hardening, vulnerability auditing, and CIS/STIG compliance checking for SigmaOS.

## Subcommands

| Command | Description |
|---|---|
| `harden` | Apply the default security hardening profile |
| `audit` | Run a vulnerability and compliance audit (human-readable) |
| `audit-json` | Audit report as JSON (suitable for scripting) |
| `cis` | Display CIS Benchmark requirements with live status |
| `stig` | Display STIG requirements with live status |
| `all` | Harden + audit + compliance check in one pass (default) |
| `config` | Show current hardening profile settings |

```bash
sigmaos-security-hardening harden
sigmaos-security-hardening audit
sigmaos-security-hardening audit-json
sigmaos-security-hardening cis
sigmaos-security-hardening stig
sigmaos-security-hardening config
```

## Env-var Override Table

Every external binary call can be overridden for testing or custom paths:

| Variable | Default binary | Used by |
|---|---|---|
| `SIGMAOS_SYSTEMCTL` | `systemctl` | AppArmor/SELinux/auditd enable + CIS/STIG checks |
| `SIGMAOS_UFW` | `ufw` | Firewall enable + CIS-1.3 check |
| `SIGMAOS_AUDITD` | `auditd` | Audit subsystem enable |
| `SIGMAOS_CVE_CHECK` | `cve-check` | Vulnerability scan |
| `SIGMAOS_LYNIS` | `lynis` | Compliance scan |
| `SIGMAOS_LOG` | *(default: warn)* | Log level for structured tracing |

Example — run with mock tools, no root required:

```bash
SIGMAOS_SYSTEMCTL=tests/mock_systemctl.sh \
SIGMAOS_UFW=tests/mock_systemctl.sh \
  sigmaos-security-hardening harden
```

## Build

```bash
cargo build --release
cargo test
```

## Features

- Security hardening profiles (AppArmor, SELinux, firewall, audit, FDE, Secure Boot)
- Live CIS Benchmark and STIG compliance checks with evidence
- Vulnerability scanning via configurable external tools
- Structured logging controlled by `SIGMAOS_LOG`
- Typed `SecurityError` — no `Box<dyn Error>` in the public API
- All system calls testable without root via env-var overrides

## What's next

- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

## See Also

- [SigmaOS-config-system](https://github.com/AaryanSinghChauhan09/SigmaOS-config-system) — SigmaOS configuration management (security section) — SigmaOS declarative configuration system
- [SigmaOS-update-system](https://github.com/AaryanSinghChauhan09/SigmaOS-update-system) — SigmaOS update system (hardens after updates) — SigmaOS rolling release update system — channel/pocket-based update manager
- [SigmaOS-first-boot](https://github.com/AaryanSinghChauhan09/SigmaOS-first-boot) — SigmaOS first-boot wizard (initial hardening pass) — Post-install first-boot wizard for SigmaOS

## License

GPL-3.0-or-later
