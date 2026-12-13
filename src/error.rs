use thiserror::Error;

#[derive(Error, Debug)]
pub enum SecurityError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("external tool failed: {tool}: {stderr}")]
    ExternalToolFailed { tool: String, stderr: String },

    #[error("external tool not found: {0}")]
    ExternalToolNotFound(String),

    #[error("parse error: {0}")]
    Parse(String),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("hardening error: {0}")]
    Hardening(String),

    #[error("audit error: {0}")]
    Audit(String),

    #[error("compliance error: {0}")]
    Compliance(String),

    #[error("config error: {0}")]
    Config(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_tool_failed_display_contains_tool_name() {
        let e = SecurityError::ExternalToolFailed {
            tool: "systemctl".to_string(),
            stderr: "unit not found".to_string(),
        };
        let msg = e.to_string();
        assert!(msg.contains("systemctl"), "expected tool name in: {msg}");
        assert!(msg.contains("unit not found"), "expected stderr in: {msg}");
    }

    #[test]
    fn external_tool_not_found_display_contains_name() {
        let e = SecurityError::ExternalToolNotFound("ufw".to_string());
        let msg = e.to_string();
        assert!(msg.contains("ufw"), "expected tool name in: {msg}");
    }

    #[test]
    fn parse_error_display_contains_message() {
        let e = SecurityError::Parse("unexpected token".to_string());
        let msg = e.to_string();
        assert!(
            msg.contains("unexpected token"),
            "expected message in: {msg}"
        );
    }
}
