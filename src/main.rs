//! sigmaos-security-hardening — SigmaOS security hardening/audit CLI
#![forbid(unsafe_code)]

use sigmaos_security_hardening::{
    ComplianceChecker, HardeningConfig, SecurityAuditor, SecurityHardener,
};
use std::env;
use std::process::exit;
use tracing_subscriber::EnvFilter;

fn usage() -> ! {
    eprintln!("usage: sigmaos-security-hardening <command> [args]");
    eprintln!("commands:");
    eprintln!("  harden                     apply hardening profile");
    eprintln!("  audit                      run security audit");
    eprintln!("  audit-json                 audit report as JSON");
    eprintln!("  cis                        CIS benchmark requirements");
    eprintln!("  stig                       STIG requirements");
    eprintln!("  all                        harden + audit + compliance (default)");
    eprintln!("  config                     show hardening profile");
    exit(2);
}

fn print_standard(std: &sigmaos_security_hardening::ComplianceStandard) {
    println!("{} v{}", std.name, std.version);
    for r in &std.requirements {
        println!("  {} [{:?}] {}", r.id, r.status, r.description);
    }
}

fn audit(json: bool) -> Result<(), String> {
    let report = SecurityAuditor
        .audit()
        .map_err(|e| format!("sigmaos-security-hardening: {e}"))?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        println!("Audit report ({}):", report.timestamp);
        println!("  vulnerabilities: {}", report.vulnerabilities.len());
        for v in &report.vulnerabilities {
            println!(
                "    [{}] {} (fix: {})",
                v.severity, v.description, v.fix_available
            );
        }
        println!("  compliance issues: {}", report.compliance_issues.len());
        for i in &report.compliance_issues {
            println!("    [{}] {} — {}", i.standard, i.severity, i.issue);
        }
    }
    Ok(())
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_env("SIGMAOS_LOG"))
        .init();

    let args: Vec<String> = env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("all");
    if cmd == "--help" || cmd == "-h" || cmd == "help" {
        usage();
    }
    let result: Result<(), String> = (|| {
        match cmd {
            "harden" => {
                let hardener = SecurityHardener::new(HardeningConfig::default());
                hardener
                    .apply_hardening()
                    .map_err(|e| format!("sigmaos-security-hardening: {e}"))?;
                println!("security hardening applied");
            }
            "all" => {
                let hardener = SecurityHardener::new(HardeningConfig::default());
                match hardener.apply_hardening() {
                    Ok(()) => println!("security hardening applied"),
                    Err(e) => {
                        eprintln!("sigmaos-security-hardening: warning: hardening incomplete: {e}")
                    }
                }
            }
            "audit" => audit(false)?,
            "audit-json" => audit(true)?,
            "cis" => print_standard(&ComplianceChecker.check_cis_benchmark()),
            "stig" => print_standard(&ComplianceChecker.check_stig()),
            "config" => {
                let c = HardeningConfig::default();
                println!("apparmor: {}", c.enable_apparmor);
                println!("selinux: {}", c.enable_selinux);
                println!("firewall: {}", c.enable_firewall);
                println!("audit: {}", c.enable_audit);
                println!("fde: {}", c.enable_fde);
                println!("secure_boot: {}", c.enable_secure_boot);
            }
            other => return Err(format!("unknown command: {other}")),
        }
        if cmd == "all" {
            audit(false)?;
            print_standard(&ComplianceChecker.check_cis_benchmark());
            print_standard(&ComplianceChecker.check_stig());
            println!("security hardening complete");
        }
        Ok(())
    })();
    match result {
        Ok(()) => {}
        Err(e) => {
            eprintln!("sigmaos-security-hardening: {e}");
            if e.contains("unknown command") {
                usage();
            }
            exit(1);
        }
    }
}
