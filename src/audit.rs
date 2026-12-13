use crate::error::SecurityError;
use crate::tools;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditReport {
    pub timestamp: String,
    pub vulnerabilities: Vec<Vulnerability>,
    pub compliance_issues: Vec<ComplianceIssue>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Vulnerability {
    pub severity: String,
    pub description: String,
    pub component: String,
    pub fix_available: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ComplianceIssue {
    pub standard: String,
    pub issue: String,
    pub severity: String,
}

pub struct SecurityAuditor;

impl SecurityAuditor {
    pub fn audit(&self) -> Result<AuditReport, SecurityError> {
        let vulnerabilities = self.scan_vulnerabilities()?;
        let compliance_issues = self.check_compliance()?;

        let vuln_count = vulnerabilities.len();
        let issue_count = compliance_issues.len();
        tracing::info!(
            vulnerabilities = vuln_count,
            issues = issue_count,
            "audit complete"
        );

        Ok(AuditReport {
            timestamp: chrono::Utc::now().to_rfc3339(),
            vulnerabilities,
            compliance_issues,
        })
    }

    fn scan_vulnerabilities(&self) -> Result<Vec<Vulnerability>, SecurityError> {
        let bin = tools::resolve_bin("SIGMAOS_CVE_CHECK", "cve-check");
        let stdout = match tools::run(&bin, &["--machine", "--format", "json"]) {
            Ok(out) => out,
            Err(SecurityError::ExternalToolNotFound(t)) => {
                tracing::warn!(tool = %t, "tool not found, skipping vulnerability scan");
                return Ok(vec![]);
            }
            Err(SecurityError::ExternalToolFailed { ref tool, .. }) => {
                tracing::warn!(tool = %tool, "tool failed, skipping vulnerability scan");
                return Ok(vec![]);
            }
            Err(e) => return Err(e),
        };
        self.parse_vulnerabilities(&stdout)
    }

    /// Parse vulnerability output from a string (also used by property tests).
    pub fn parse_vulnerabilities(&self, stdout: &str) -> Result<Vec<Vulnerability>, SecurityError> {
        let mut vulnerabilities = Vec::new();
        let result: serde_json::Value =
            serde_json::from_str(stdout).map_err(|e| SecurityError::Parse(e.to_string()))?;

        if let Some(pvds) = result["items"].as_array() {
            for pvd in pvds {
                if let Some(name) = pvd["name"].as_str() {
                    vulnerabilities.push(Vulnerability {
                        severity: "Medium".to_string(),
                        description: format!("Outdated package: {name}"),
                        component: name.to_string(),
                        fix_available: true,
                    });
                }
            }
        }

        Ok(vulnerabilities)
    }

    fn check_compliance(&self) -> Result<Vec<ComplianceIssue>, SecurityError> {
        let bin = tools::resolve_bin("SIGMAOS_LYNIS", "lynis");
        let stdout = match tools::run(&bin, &["audit"]) {
            Ok(out) => out,
            Err(SecurityError::ExternalToolNotFound(t)) => {
                tracing::warn!(tool = %t, "tool not found, skipping compliance scan");
                return Ok(vec![]);
            }
            Err(SecurityError::ExternalToolFailed { ref tool, .. }) => {
                tracing::warn!(tool = %tool, "tool failed, skipping compliance scan");
                return Ok(vec![]);
            }
            Err(e) => return Err(e),
        };

        let mut issues = Vec::new();
        if stdout.contains("Warning") {
            issues.push(ComplianceIssue {
                standard: "CIS".to_string(),
                issue: "Security configuration issues found".to_string(),
                severity: "Medium".to_string(),
            });
        }

        Ok(issues)
    }
}
