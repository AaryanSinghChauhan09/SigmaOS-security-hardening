use proptest::prelude::*;
use sigmaos_security_hardening::{
    audit::{AuditReport, ComplianceIssue, Vulnerability},
    hardening::HardeningConfig,
    ComplianceChecker, SecurityAuditor,
};

// ── P1: HardeningConfig JSON round-trip ──────────────────────────────────────
proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn p1_hardening_config_roundtrip(
        enable_apparmor in any::<bool>(),
        enable_selinux in any::<bool>(),
        enable_firewall in any::<bool>(),
        enable_audit in any::<bool>(),
        enable_fde in any::<bool>(),
        enable_secure_boot in any::<bool>(),
    ) {
        // Arrange
        let cfg = HardeningConfig {
            enable_apparmor,
            enable_selinux,
            enable_firewall,
            enable_audit,
            enable_fde,
            enable_secure_boot,
        };
        // Act
        let json = serde_json::to_string(&cfg).unwrap();
        let back: HardeningConfig = serde_json::from_str(&json).unwrap();
        // Assert
        prop_assert_eq!(cfg, back);
    }
}

// ── P2: AuditReport JSON round-trip ──────────────────────────────────────────
proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn p2_audit_report_roundtrip(
        timestamp in "[a-zA-Z0-9:+Z-]{10,30}",
        severity in "[A-Z][a-z]+",
        description in "[A-Za-z ]{1,40}",
        component in "[a-z][a-z0-9-]{0,20}",
        fix_available in any::<bool>(),
        standard in "[A-Z]{2,5}",
        issue in "[A-Za-z ]{1,40}",
        issue_severity in "[A-Z][a-z]+",
    ) {
        // Arrange
        let report = AuditReport {
            timestamp: timestamp.clone(),
            vulnerabilities: vec![Vulnerability {
                severity: severity.clone(),
                description: description.clone(),
                component: component.clone(),
                fix_available,
            }],
            compliance_issues: vec![ComplianceIssue {
                standard: standard.clone(),
                issue: issue.clone(),
                severity: issue_severity.clone(),
            }],
        };
        // Act
        let json = serde_json::to_string(&report).unwrap();
        let back: AuditReport = serde_json::from_str(&json).unwrap();
        // Assert
        prop_assert_eq!(report, back);
    }
}

// ── P3: check_cis_benchmark always returns exactly 3 requirements ─────────────
proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn p3_cis_always_three_requirements(
        // Use different non-existent bins to vary env state
        suffix in "[a-z]{3,8}",
    ) {
        // Arrange: point tools at non-existent binaries → all Unknown
        std::env::set_var("SIGMAOS_SYSTEMCTL", format!("/nonexistent-{suffix}"));
        std::env::set_var("SIGMAOS_UFW", format!("/nonexistent2-{suffix}"));
        // Act
        let cis = ComplianceChecker.check_cis_benchmark();
        // Assert
        std::env::remove_var("SIGMAOS_SYSTEMCTL");
        std::env::remove_var("SIGMAOS_UFW");
        prop_assert_eq!(cis.requirements.len(), 3);
    }
}

// ── P4: scan_vulnerabilities never panics on arbitrary stdout ─────────────────
proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn p4_parse_vulnerabilities_no_panic(
        s in ".*",
    ) {
        // Arrange + Act: parse_vulnerabilities should return Ok or Err, never panic
        let auditor = SecurityAuditor;
        let _ = auditor.parse_vulnerabilities(&s);
        // Assert: reaching here means no panic
    }
}
