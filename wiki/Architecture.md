# Architecture

## Module Map

```mermaid
graph TD
    CLI["sigmaos-security-hardening CLI\n(src/main.rs)"]
    LIB["sigmaos_security_hardening library\n(src/lib.rs)"]
    HARDENING["hardening module\n(src/hardening.rs)"]
    AUDIT["audit module\n(src/audit.rs)"]
    COMPLIANCE["compliance module\n(src/compliance.rs)"]
    ERROR["error module\n(src/error.rs)"]
    TOOLS["tools module\n(src/tools.rs)"]
    LOG["tracing subscriber\n(SIGMAOS_LOG env)"]
    SYSBIN["System binaries\n(env-var overridden)"]

    CLI --> LIB
    CLI --> LOG
    LIB --> HARDENING
    LIB --> AUDIT
    LIB --> COMPLIANCE
    LIB --> ERROR
    LIB --> TOOLS
    HARDENING --> TOOLS
    AUDIT --> TOOLS
    COMPLIANCE --> TOOLS
    TOOLS --> SYSBIN
```

## Cross-Component Relationships

```mermaid
graph LR
    SEC["SigmaOS-security-hardening"]
    CFG["SigmaOS-config-system"]
    UPDATE["SigmaOS-update-system"]
    FIRSTBOOT["SigmaOS-first-boot"]
    BUILD["SigmaOS-build-system"]

    CFG -->|"reads security section"| SEC
    UPDATE -->|"hardens after update"| SEC
    FIRSTBOOT -->|"initial hardening pass"| SEC
    BUILD -->|"audit in pipeline"| SEC
```

## Env-var Override Table

| Variable | Default binary | Purpose |
|---|---|---|
| `SIGMAOS_SYSTEMCTL` | `systemctl` | Enable subsystems and check AppArmor/auditd status |
| `SIGMAOS_UFW` | `ufw` | Configure firewall and check firewall status |
| `SIGMAOS_AUDITD` | `auditd` | Enable auditd subsystem |
| `SIGMAOS_CVE_CHECK` | `cve-check` | Vulnerability scan (JSON output) |
| `SIGMAOS_LYNIS` | `lynis` | Compliance scan |
| `SIGMAOS_LOG` | *(default: warn)* | Structured log level for tracing |

All env-var overrides are resolved by `src/tools.rs::resolve_bin`. When a
binary is absent, the system logs a `warn!` and returns an empty/`Unknown`
result rather than propagating an error.

## Error Types

`SecurityError` variants:

| Variant | Meaning |
|---|---|
| `ExternalToolFailed { tool, stderr }` | Binary ran but exited non-zero |
| `ExternalToolNotFound(name)` | Binary not on PATH |
| `Parse(message)` | Could not parse tool output |
| `Io(err)` | Underlying I/O error |
| `Json(err)` | JSON deserialisation error |
| `Hardening(msg)` | Hardening-specific error |
| `Audit(msg)` | Audit-specific error |
| `Compliance(msg)` | Compliance-specific error |
| `Config(msg)` | Configuration error |
