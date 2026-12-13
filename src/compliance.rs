use crate::error::SecurityError;
use crate::tools;
use serde::{Deserialize, Serialize};
use std::fs;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceStandard {
    pub name: String,
    pub version: String,
    pub requirements: Vec<ComplianceRequirement>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceRequirement {
    pub id: String,
    pub description: String,
    pub status: ComplianceStatus,
    pub evidence: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ComplianceStatus {
    Compliant,
    NonCompliant,
    Partial,
    Unknown,
}

pub struct ComplianceChecker;

impl ComplianceChecker {
    /// CIS-1.1: AppArmor enabled via systemctl is-enabled
    fn check_apparmor(&self) -> (ComplianceStatus, String) {
        let bin = tools::resolve_bin("SIGMAOS_SYSTEMCTL", "systemctl");
        match tools::run(&bin, &["is-enabled", "apparmor"]) {
            Ok(out) => {
                let evidence = format!("systemctl is-enabled apparmor: {}", out.trim());
                tracing::debug!(id = "CIS-1.1", outcome = "Compliant", "check");
                (ComplianceStatus::Compliant, evidence)
            }
            Err(SecurityError::ExternalToolFailed { stderr, .. }) => {
                let evidence = format!("systemctl is-enabled apparmor: {}", stderr.trim());
                tracing::debug!(id = "CIS-1.1", outcome = "NonCompliant", "check");
                (ComplianceStatus::NonCompliant, evidence)
            }
            Err(SecurityError::ExternalToolNotFound(_)) => {
                tracing::debug!(id = "CIS-1.1", outcome = "Unknown", "check");
                (ComplianceStatus::Unknown, "tool unavailable".to_string())
            }
            Err(e) => {
                tracing::debug!(id = "CIS-1.1", outcome = "Unknown", error = %e, "check");
                (ComplianceStatus::Unknown, format!("error: {e}"))
            }
        }
    }

    /// CIS-1.2: SELinux mode from /etc/selinux/config
    fn check_selinux(&self) -> (ComplianceStatus, String) {
        match fs::read_to_string("/etc/selinux/config") {
            Ok(contents) => {
                if contents.contains("SELINUX=enforcing") {
                    tracing::debug!(id = "CIS-1.2", outcome = "Compliant", "check");
                    (ComplianceStatus::Compliant, "SELINUX=enforcing".to_string())
                } else if contents.contains("SELINUX=permissive") {
                    tracing::debug!(id = "CIS-1.2", outcome = "Partial", "check");
                    (
                        ComplianceStatus::Partial,
                        "SELINUX=permissive (not enforcing)".to_string(),
                    )
                } else {
                    tracing::debug!(id = "CIS-1.2", outcome = "NonCompliant", "check");
                    (
                        ComplianceStatus::NonCompliant,
                        "SELINUX disabled or unset".to_string(),
                    )
                }
            }
            Err(_) => {
                tracing::debug!(id = "CIS-1.2", outcome = "Unknown", "check");
                (
                    ComplianceStatus::Unknown,
                    "/etc/selinux/config not found".to_string(),
                )
            }
        }
    }

    /// CIS-1.3: Firewall active via ufw status
    fn check_firewall(&self) -> (ComplianceStatus, String) {
        let bin = tools::resolve_bin("SIGMAOS_UFW", "ufw");
        match tools::run(&bin, &["status"]) {
            Ok(out) => {
                if out.contains("Status: active") {
                    tracing::debug!(id = "CIS-1.3", outcome = "Compliant", "check");
                    (
                        ComplianceStatus::Compliant,
                        "firewall status: active".to_string(),
                    )
                } else {
                    tracing::debug!(id = "CIS-1.3", outcome = "NonCompliant", "check");
                    (
                        ComplianceStatus::NonCompliant,
                        "firewall status: inactive".to_string(),
                    )
                }
            }
            Err(SecurityError::ExternalToolNotFound(_)) => {
                tracing::debug!(id = "CIS-1.3", outcome = "Unknown", "check");
                (ComplianceStatus::Unknown, "tool unavailable".to_string())
            }
            Err(e) => {
                tracing::debug!(id = "CIS-1.3", outcome = "Unknown", error = %e, "check");
                (ComplianceStatus::Unknown, format!("error: {e}"))
            }
        }
    }

    /// STIG-1.1: auditd enabled via systemctl is-enabled
    fn check_auditd(&self) -> (ComplianceStatus, String) {
        let bin = tools::resolve_bin("SIGMAOS_SYSTEMCTL", "systemctl");
        match tools::run(&bin, &["is-enabled", "auditd"]) {
            Ok(out) => {
                let evidence = format!("systemctl is-enabled auditd: {}", out.trim());
                tracing::debug!(id = "STIG-1.1", outcome = "Compliant", "check");
                (ComplianceStatus::Compliant, evidence)
            }
            Err(SecurityError::ExternalToolFailed { stderr, .. }) => {
                let evidence = format!("systemctl is-enabled auditd: {}", stderr.trim());
                tracing::debug!(id = "STIG-1.1", outcome = "NonCompliant", "check");
                (ComplianceStatus::NonCompliant, evidence)
            }
            Err(SecurityError::ExternalToolNotFound(_)) => {
                tracing::debug!(id = "STIG-1.1", outcome = "Unknown", "check");
                (ComplianceStatus::Unknown, "tool unavailable".to_string())
            }
            Err(e) => {
                tracing::debug!(id = "STIG-1.1", outcome = "Unknown", error = %e, "check");
                (ComplianceStatus::Unknown, format!("error: {e}"))
            }
        }
    }

    /// STIG-1.2: pwquality.conf minlen present
    fn check_password_policy(&self) -> (ComplianceStatus, String) {
        match fs::read_to_string("/etc/security/pwquality.conf") {
            Ok(contents) => {
                if contents.contains("minlen") {
                    tracing::debug!(id = "STIG-1.2", outcome = "Compliant", "check");
                    (
                        ComplianceStatus::Compliant,
                        "pwquality.conf: minlen present".to_string(),
                    )
                } else {
                    tracing::debug!(id = "STIG-1.2", outcome = "Partial", "check");
                    (
                        ComplianceStatus::Partial,
                        "pwquality.conf exists but minlen not set".to_string(),
                    )
                }
            }
            Err(_) => {
                tracing::debug!(id = "STIG-1.2", outcome = "NonCompliant", "check");
                (
                    ComplianceStatus::NonCompliant,
                    "/etc/security/pwquality.conf not found".to_string(),
                )
            }
        }
    }

    pub fn check_cis_benchmark(&self) -> ComplianceStandard {
        let (apparmor_status, apparmor_evidence) = self.check_apparmor();
        let (selinux_status, selinux_evidence) = self.check_selinux();
        let (firewall_status, firewall_evidence) = self.check_firewall();

        ComplianceStandard {
            name: "CIS Benchmark".to_string(),
            version: "1.0".to_string(),
            requirements: vec![
                ComplianceRequirement {
                    id: "CIS-1.1".to_string(),
                    description: "Ensure AppArmor is enabled".to_string(),
                    status: apparmor_status,
                    evidence: Some(apparmor_evidence),
                },
                ComplianceRequirement {
                    id: "CIS-1.2".to_string(),
                    description: "Ensure SELinux is enabled".to_string(),
                    status: selinux_status,
                    evidence: Some(selinux_evidence),
                },
                ComplianceRequirement {
                    id: "CIS-1.3".to_string(),
                    description: "Ensure firewall is configured".to_string(),
                    status: firewall_status,
                    evidence: Some(firewall_evidence),
                },
            ],
        }
    }

    pub fn check_stig(&self) -> ComplianceStandard {
        let (auditd_status, auditd_evidence) = self.check_auditd();
        let (pw_status, pw_evidence) = self.check_password_policy();

        ComplianceStandard {
            name: "STIG".to_string(),
            version: "1.0".to_string(),
            requirements: vec![
                ComplianceRequirement {
                    id: "STIG-1.1".to_string(),
                    description: "Ensure auditd is enabled".to_string(),
                    status: auditd_status,
                    evidence: Some(auditd_evidence),
                },
                ComplianceRequirement {
                    id: "STIG-1.2".to_string(),
                    description: "Ensure password policy is configured".to_string(),
                    status: pw_status,
                    evidence: Some(pw_evidence),
                },
            ],
        }
    }
}
