use sigmaos_security_hardening::{
    ComplianceChecker, HardeningConfig, SecurityAuditor, SecurityError, SecurityHardener,
};
use std::sync::{Mutex, OnceLock};

/// All tests that mutate process-global env vars must hold this lock for the
/// full set → act → remove sequence. Without it, parallel test threads race
/// on SIGMAOS_SYSTEMCTL, SIGMAOS_UFW, SIGMAOS_CVE_CHECK, etc.
fn env_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// Return absolute path to a test mock script.
fn mock(name: &str) -> String {
    let manifest = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR not set");
    format!("{manifest}/tests/{name}")
}

// ── Task 8.1 ─────────────────────────────────────────────────────────────────
#[test]
fn harden_with_mock_systemctl_ok() {
    // Arrange
    let script = mock("mock_systemctl.sh");
    let _guard = env_lock().lock().unwrap();
    std::env::set_var("SIGMAOS_SYSTEMCTL", &script);
    std::env::set_var("SIGMAOS_UFW", &script);
    std::env::set_var("SIGMAOS_AUDITD", &script);
    let hardener = SecurityHardener::new(HardeningConfig::default());
    // Act
    let result = hardener.apply_hardening();
    // Assert
    std::env::remove_var("SIGMAOS_SYSTEMCTL");
    std::env::remove_var("SIGMAOS_UFW");
    std::env::remove_var("SIGMAOS_AUDITD");
    drop(_guard);
    assert!(result.is_ok(), "expected Ok, got {result:?}");
}

// ── Task 8.2 ─────────────────────────────────────────────────────────────────
#[test]
fn harden_with_mock_fail_returns_err() {
    // Arrange
    let script = mock("mock_fail.sh");
    let _guard = env_lock().lock().unwrap();
    std::env::set_var("SIGMAOS_SYSTEMCTL", &script);
    // apparmor is first and enabled by default; it will fail
    let hardener = SecurityHardener::new(HardeningConfig {
        enable_apparmor: true,
        enable_selinux: false,
        enable_firewall: false,
        enable_audit: false,
        enable_fde: false,
        enable_secure_boot: false,
    });
    // Act
    let result = hardener.apply_hardening();
    // Assert
    std::env::remove_var("SIGMAOS_SYSTEMCTL");
    drop(_guard);
    assert!(
        matches!(result, Err(SecurityError::ExternalToolFailed { .. })),
        "expected ExternalToolFailed, got {result:?}"
    );
}

// ── Task 8.3 ─────────────────────────────────────────────────────────────────
#[test]
fn audit_with_mock_cve_has_one_entry() {
    // Arrange
    let script = mock("mock_cve.sh");
    let _guard = env_lock().lock().unwrap();
    std::env::set_var("SIGMAOS_CVE_CHECK", &script);
    std::env::set_var("SIGMAOS_LYNIS", "/nonexistent-lynis-xyzzy");
    // Act
    let report = SecurityAuditor.audit().expect("audit should succeed");
    // Assert
    std::env::remove_var("SIGMAOS_CVE_CHECK");
    std::env::remove_var("SIGMAOS_LYNIS");
    drop(_guard);
    assert_eq!(report.vulnerabilities.len(), 1);
    assert_eq!(report.vulnerabilities[0].component, "test-pkg");
}

// ── Task 8.4 ─────────────────────────────────────────────────────────────────
#[test]
fn audit_with_nonexistent_cve_check_returns_empty() {
    // Arrange
    let _guard = env_lock().lock().unwrap();
    std::env::set_var("SIGMAOS_CVE_CHECK", "/nonexistent-cve-xyzzy");
    std::env::set_var("SIGMAOS_LYNIS", "/nonexistent-lynis-xyzzy");
    // Act
    let report = SecurityAuditor
        .audit()
        .expect("audit should succeed with graceful fallback");
    // Assert
    std::env::remove_var("SIGMAOS_CVE_CHECK");
    std::env::remove_var("SIGMAOS_LYNIS");
    drop(_guard);
    assert!(report.vulnerabilities.is_empty());
}

// ── Task 8.5 ─────────────────────────────────────────────────────────────────
#[test]
fn cis_1_1_compliant_with_mock_systemctl() {
    // Arrange
    let script = mock("mock_systemctl.sh");
    let _guard = env_lock().lock().unwrap();
    std::env::set_var("SIGMAOS_SYSTEMCTL", &script);
    // Act
    let cis = ComplianceChecker.check_cis_benchmark();
    // Assert
    std::env::remove_var("SIGMAOS_SYSTEMCTL");
    drop(_guard);
    let req = cis
        .requirements
        .iter()
        .find(|r| r.id == "CIS-1.1")
        .expect("CIS-1.1 must be present");
    assert_eq!(
        req.status,
        sigmaos_security_hardening::compliance::ComplianceStatus::Compliant,
        "CIS-1.1 should be Compliant with mock_systemctl"
    );
}

// ── Task 8.6 ─────────────────────────────────────────────────────────────────
#[test]
fn cis_1_1_non_compliant_with_mock_fail() {
    // Arrange
    let script = mock("mock_fail.sh");
    let _guard = env_lock().lock().unwrap();
    std::env::set_var("SIGMAOS_SYSTEMCTL", &script);
    // Act
    let cis = ComplianceChecker.check_cis_benchmark();
    // Assert
    std::env::remove_var("SIGMAOS_SYSTEMCTL");
    drop(_guard);
    let req = cis
        .requirements
        .iter()
        .find(|r| r.id == "CIS-1.1")
        .expect("CIS-1.1 must be present");
    assert_eq!(
        req.status,
        sigmaos_security_hardening::compliance::ComplianceStatus::NonCompliant,
        "CIS-1.1 should be NonCompliant with mock_fail"
    );
}
