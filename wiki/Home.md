# SigmaOS Security Hardening

`sigmaos-security-hardening` is the security hardening, vulnerability auditing,
and CIS/STIG compliance checking component of SigmaOS.

## Quick Start

```bash
# Apply default hardening profile
sigmaos-security-hardening harden

# Run a full audit (human-readable)
sigmaos-security-hardening audit

# Run harden + audit + compliance check
sigmaos-security-hardening all

# View CIS Benchmark live compliance status
sigmaos-security-hardening cis
```

## Navigation

| Page | Contents |
|---|---|
| [Architecture](Architecture.md) | Module map, component relationships, env-var override table |
| [Development](Development.md) | Build, test, mock scripts, AI-agent rules |
| [Hardening-Profile](Hardening-Profile.md) | Each hardening subsystem, defaults, how to enable |
| [Compliance](Compliance.md) | CIS and STIG checks, live-check logic, evidence field |
| [Changelog](Changelog.md) | Full version history |

## Component Identity

- **Repository**: `SigmaOS-security-hardening`
- **Binary**: `sigmaos-security-hardening`
- **Version**: `0.2.0`
- **License**: GPL-3.0-or-later

## See Also

- [SigmaOS-config-system](https://github.com/AaryanSinghChauhan09/SigmaOS-config-system)
- [SigmaOS-update-system](https://github.com/AaryanSinghChauhan09/SigmaOS-update-system)
- [SigmaOS-first-boot](https://github.com/AaryanSinghChauhan09/SigmaOS-first-boot)
