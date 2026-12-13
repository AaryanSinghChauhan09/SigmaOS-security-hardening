use crate::error::SecurityError;
use std::process::Command;

/// Return the binary path for a system tool, checking an env-var override first.
pub fn resolve_bin(env_var: &str, default: &str) -> String {
    std::env::var(env_var).unwrap_or_else(|_| default.to_string())
}

/// Run a command and return captured stdout on success.
///
/// Maps OS "not found" errors to [`SecurityError::ExternalToolNotFound`] and
/// non-zero exit codes to [`SecurityError::ExternalToolFailed`].
pub fn run(bin: &str, args: &[&str]) -> Result<String, SecurityError> {
    let output = Command::new(bin).args(args).output().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            SecurityError::ExternalToolNotFound(bin.to_string())
        } else {
            SecurityError::Io(e)
        }
    })?;

    if output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        Ok(stdout)
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        Err(SecurityError::ExternalToolFailed {
            tool: bin.to_string(),
            stderr,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_echo_returns_stdout() {
        // Arrange
        let bin = "echo";
        let args = &["hello"];
        // Act
        let result = run(bin, args);
        // Assert
        assert!(result.is_ok());
        assert!(result.unwrap().contains("hello"));
    }

    #[test]
    fn run_nonexistent_returns_not_found() {
        // Arrange
        let bin = "/nonexistent-binary-xyzzy";
        // Act
        let result = run(bin, &[]);
        // Assert
        match result {
            Err(SecurityError::ExternalToolNotFound(name)) => {
                assert_eq!(name, bin);
            }
            other => panic!("expected ExternalToolNotFound, got {other:?}"),
        }
    }

    #[test]
    fn resolve_bin_uses_env_override() {
        // Arrange
        std::env::set_var("SIGMAOS_TEST_BIN_OVERRIDE", "/custom/bin");
        // Act
        let result = resolve_bin("SIGMAOS_TEST_BIN_OVERRIDE", "default");
        // Assert
        assert_eq!(result, "/custom/bin");
        std::env::remove_var("SIGMAOS_TEST_BIN_OVERRIDE");
    }

    #[test]
    fn resolve_bin_uses_default_when_no_env() {
        // Arrange: ensure env var is absent
        std::env::remove_var("SIGMAOS_TEST_BIN_ABSENT");
        // Act
        let result = resolve_bin("SIGMAOS_TEST_BIN_ABSENT", "my_default");
        // Assert
        assert_eq!(result, "my_default");
    }
}
