# Hardening Profile

The hardening profile controls which security subsystems are enabled when
`sigmaos-security-hardening harden` runs. It is represented by
`HardeningConfig` in `src/hardening.rs`.

## Subsystems

### AppArmor

- **Config field**: `enable_apparmor`
- **Default**: `true`
- **Action**: runs `systemctl enable apparmor` (via `SIGMAOS_SYSTEMCTL` override)
- **On tool absent**: logs `warn!`, skips silently
- **On tool failure**: returns `Err(SecurityError::ExternalToolFailed { .. })`

### SELinux

- **Config field**: `enable_selinux`
- **Default**: `false` (requires setup)
- **Action**: runs `systemctl enable selinux`
- **On tool absent**: logs `warn!`, skips silently

### Firewall

- **Config field**: `enable_firewall`
- **Default**: `true`
- **Action**: runs `ufw enable` (via `SIGMAOS_UFW` override)
- **On tool absent**: logs `warn!`, skips silently

### Audit (auditd)

- **Config field**: `enable_audit`
- **Default**: `true`
- **Action**: runs `auditd` (via `SIGMAOS_AUDITD` override)
- **On tool absent**: logs `warn!`, skips silently

### Full Disk Encryption

- **Config field**: `enable_fde`
- **Default**: `false` (requires hardware setup)
- **Action**: stub — not yet implemented

### Secure Boot

- **Config field**: `enable_secure_boot`
- **Default**: `false` (requires UEFI setup)
- **Action**: stub — not yet implemented

## Serialisation

`HardeningConfig` serialises to/from JSON:

```json
{
  "enable_apparmor": true,
  "enable_selinux": false,
  "enable_firewall": true,
  "enable_audit": true,
  "enable_fde": false,
  "enable_secure_boot": false
}
```

## Logging

Each `enable_*` method emits:

```
INFO enabling subsystem=apparmor
INFO enabling subsystem=firewall
...
```

Set `SIGMAOS_LOG=debug` to see per-check tracing output.
