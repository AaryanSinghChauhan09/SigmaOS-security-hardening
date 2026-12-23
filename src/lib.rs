#![forbid(unsafe_code)]

pub mod audit;
pub mod compliance;
pub mod error;
pub mod hardening;
pub mod tools;

pub use audit::{AuditReport, SecurityAuditor};
pub use compliance::{ComplianceChecker, ComplianceStandard};
pub use error::SecurityError;
pub use hardening::{HardeningConfig, SecurityHardener};
// Re-export ComplianceStatus for integration tests
pub use compliance::ComplianceStatus;

#[cfg(test)]
mod tests {
    use super::*;
    use compliance::ComplianceStatus;

    use std::sync::Mutex;

    // Tests mutate process env vars; serialize them.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn hardening_config_defaults_are_secure() {
        let c = HardeningConfig::default();
        assert!(c.enable_apparmor);
        assert!(c.enable_firewall);
        assert!(c.enable_audit);
        // FDE/secure-boot default off (require hardware/setup)
        assert!(!c.enable_fde);
        assert!(!c.enable_secure_boot);
    }

    #[test]
    fn hardening_config_serde_roundtrip() {
        let c = HardeningConfig {
            enable_apparmor: false,
            enable_selinux: true,
            enable_firewall: false,
            enable_audit: true,
            enable_fde: true,
            enable_secure_boot: true,
        };
        let j = serde_json::to_string(&c).unwrap();
        let back: HardeningConfig = serde_json::from_str(&j).unwrap();
        assert!(back.enable_selinux);
        assert!(back.enable_fde);
        assert!(!back.enable_apparmor);
    }

    #[test]
    fn cis_benchmark_shape() {
        // This test checks shape; Unknown-status behaviour is covered by
        // test_cis_all_requirements_unknown_aaa.
        let cis = ComplianceChecker.check_cis_benchmark();
        assert_eq!(cis.name, "CIS Benchmark");
        assert_eq!(cis.requirements.len(), 3);
        assert!(cis.requirements.iter().any(|r| r.id == "CIS-1.1"));
        // Every requirement must have an evidence string populated by live checks.
        assert!(cis.requirements.iter().all(|r| r.evidence.is_some()));
    }

    #[test]
    fn stig_shape() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("SIGMAOS_SYSTEMCTL", "/nonexistent-systemctl-xyzzy");
        let stig = ComplianceChecker.check_stig();
        std::env::remove_var("SIGMAOS_SYSTEMCTL");
        assert_eq!(stig.name, "STIG");
        assert_eq!(stig.requirements.len(), 2);
    }

    #[test]
    fn audit_report_serde_roundtrip() {
        let r = AuditReport {
            timestamp: "2026-01-01T00:00:00Z".into(),
            vulnerabilities: vec![audit::Vulnerability {
                severity: "High".into(),
                description: "d".into(),
                component: "c".into(),
                fix_available: true,
            }],
            compliance_issues: vec![],
        };
        let j = serde_json::to_string(&r).unwrap();
        let back: AuditReport = serde_json::from_str(&j).unwrap();
        assert_eq!(back.vulnerabilities.len(), 1);
        assert_eq!(back.vulnerabilities[0].severity, "High");
    }

    #[test]
    fn test_hardening_config_all_disabled_is_valid_aaa() {
        // Arrange
        let cfg = HardeningConfig {
            enable_apparmor: false,
            enable_selinux: false,
            enable_firewall: false,
            enable_audit: false,
            enable_fde: false,
            enable_secure_boot: false,
        };
        // Act: serialize and deserialize
        let j = serde_json::to_string(&cfg).unwrap();
        let back: HardeningConfig = serde_json::from_str(&j).unwrap();
        // Assert
        assert!(!back.enable_apparmor);
        assert!(!back.enable_secure_boot);
    }

    #[test]
    fn test_cis_all_requirements_unknown_aaa() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // Arrange: point tools at non-existent binaries
        std::env::set_var("SIGMAOS_SYSTEMCTL", "/nonexistent-systemctl-xyzzy");
        std::env::set_var("SIGMAOS_UFW", "/nonexistent-ufw-xyzzy");
        // Act
        let cis = ComplianceChecker.check_cis_benchmark();
        // Assert: no requirement is Compliant or NonCompliant without mock tools
        std::env::remove_var("SIGMAOS_SYSTEMCTL");
        std::env::remove_var("SIGMAOS_UFW");
        for req in &cis.requirements {
            assert_eq!(
                req.status,
                ComplianceStatus::Unknown,
                "CIS requirement {} should be Unknown when tools are absent",
                req.id
            );
        }
    }
}
