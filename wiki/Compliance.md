# Compliance

`sigmaos-security-hardening` performs live CIS Benchmark and STIG checks.
Each check inspects actual system state and returns a `ComplianceStatus` with
an `evidence` string.

## ComplianceStatus values

| Value | Meaning |
|---|---|
| `Compliant` | Requirement is met |
| `NonCompliant` | Requirement is not met |
| `Partial` | Partially met (e.g. SELinux permissive, not enforcing) |
| `Unknown` | Could not determine (tool absent or file not found) |

## CIS Benchmark Checks

### CIS-1.1 — AppArmor

- **Method**: runs `systemctl is-enabled apparmor` (via `SIGMAOS_SYSTEMCTL`)
- **Compliant**: exit 0
- **NonCompliant**: non-zero exit
- **Unknown**: tool not found
- **Evidence**: `"systemctl is-enabled apparmor: enabled"` or similar

### CIS-1.2 — SELinux

- **Method**: reads `/etc/selinux/config`
- **Compliant**: file contains `SELINUX=enforcing`
- **Partial**: file contains `SELINUX=permissive`
- **NonCompliant**: file exists but `SELINUX` is disabled or unset
- **Unknown**: file not found
- **Evidence**: `"SELINUX=enforcing"` or `"/etc/selinux/config not found"` etc.

### CIS-1.3 — Firewall

- **Method**: runs `ufw status` (via `SIGMAOS_UFW`)
- **Compliant**: stdout contains `Status: active`
- **NonCompliant**: other output
- **Unknown**: tool not found
- **Evidence**: `"firewall status: active"` or `"firewall status: inactive"`

## STIG Checks

### STIG-1.1 — auditd

- **Method**: runs `systemctl is-enabled auditd` (via `SIGMAOS_SYSTEMCTL`)
- **Compliant**: exit 0
- **NonCompliant**: non-zero exit
- **Unknown**: tool not found
- **Evidence**: `"systemctl is-enabled auditd: enabled"` or similar

### STIG-1.2 — Password Policy

- **Method**: reads `/etc/security/pwquality.conf`
- **Compliant**: file exists and contains `minlen`
- **Partial**: file exists but `minlen` not set
- **NonCompliant**: file not found
- **Evidence**: `"pwquality.conf: minlen present"` or `"/etc/security/pwquality.conf not found"`

## Logging

Each check emits a `DEBUG` log entry:

```
DEBUG check id=CIS-1.1 outcome=Compliant
DEBUG check id=CIS-1.2 outcome=Unknown
```

Set `SIGMAOS_LOG=debug` to see these entries.

## Example JSON Output

```json
{
  "name": "CIS Benchmark",
  "version": "1.0",
  "requirements": [
    {
      "id": "CIS-1.1",
      "description": "Ensure AppArmor is enabled",
      "status": "Compliant",
      "evidence": "systemctl is-enabled apparmor: enabled"
    }
  ]
}
```
