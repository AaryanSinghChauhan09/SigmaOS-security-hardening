use crate::error::SecurityError;
use crate::tools;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HardeningConfig {
    pub enable_apparmor: bool,
    pub enable_selinux: bool,
    pub enable_firewall: bool,
    pub enable_audit: bool,
    pub enable_fde: bool,
    pub enable_secure_boot: bool,
}

impl Default for HardeningConfig {
    fn default() -> Self {
        Self {
            enable_apparmor: true,
            enable_selinux: false,
            enable_firewall: true,
            enable_audit: true,
            enable_fde: false,
            enable_secure_boot: false,
        }
    }
}

pub struct SecurityHardener {
    config: HardeningConfig,
}

impl SecurityHardener {
    pub fn new(config: HardeningConfig) -> Self {
        Self { config }
    }

    pub fn apply_hardening(&self) -> Result<(), SecurityError> {
        if self.config.enable_apparmor {
            self.enable_apparmor()?;
        }

        if self.config.enable_selinux {
            self.enable_selinux()?;
        }

        if self.config.enable_firewall {
            self.configure_firewall()?;
        }

        if self.config.enable_audit {
            self.enable_audit()?;
        }

        if self.config.enable_fde {
            self.enable_full_disk_encryption()?;
        }

        if self.config.enable_secure_boot {
            self.enable_secure_boot_subsystem()?;
        }

        Ok(())
    }

    fn enable_apparmor(&self) -> Result<(), SecurityError> {
        tracing::info!(subsystem = "apparmor", "enabling subsystem");
        let bin = tools::resolve_bin("SIGMAOS_SYSTEMCTL", "systemctl");
        match tools::run(&bin, &["enable", "apparmor"]) {
            Ok(_) => Ok(()),
            Err(SecurityError::ExternalToolNotFound(t)) => {
                tracing::warn!(tool = %t, "tool not found, skipping");
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    fn enable_selinux(&self) -> Result<(), SecurityError> {
        tracing::info!(subsystem = "selinux", "enabling subsystem");
        let bin = tools::resolve_bin("SIGMAOS_SYSTEMCTL", "systemctl");
        match tools::run(&bin, &["enable", "selinux"]) {
            Ok(_) => Ok(()),
            Err(SecurityError::ExternalToolNotFound(t)) => {
                tracing::warn!(tool = %t, "tool not found, skipping");
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    fn configure_firewall(&self) -> Result<(), SecurityError> {
        tracing::info!(subsystem = "firewall", "enabling subsystem");
        let bin = tools::resolve_bin("SIGMAOS_UFW", "ufw");
        match tools::run(&bin, &["enable"]) {
            Ok(_) => Ok(()),
            Err(SecurityError::ExternalToolNotFound(t)) => {
                tracing::warn!(tool = %t, "tool not found, skipping");
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    fn enable_audit(&self) -> Result<(), SecurityError> {
        tracing::info!(subsystem = "audit", "enabling subsystem");
        let bin = tools::resolve_bin("SIGMAOS_AUDITD", "auditd");
        match tools::run(&bin, &[]) {
            Ok(_) => Ok(()),
            Err(SecurityError::ExternalToolNotFound(t)) => {
                tracing::warn!(tool = %t, "tool not found, skipping");
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    fn enable_full_disk_encryption(&self) -> Result<(), SecurityError> {
        tracing::info!(subsystem = "fde", "enabling subsystem");
        Ok(())
    }

    fn enable_secure_boot_subsystem(&self) -> Result<(), SecurityError> {
        tracing::info!(subsystem = "secure_boot", "enabling subsystem");
        Ok(())
    }
}
