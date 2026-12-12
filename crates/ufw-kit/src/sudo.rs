//! Non-interactive elevation for root-required commands.
//!
//! [`SudoCommandRunner`] implements [`CommandRunner`] by prefixing
//! `sudo -n` onto every spec whose `requires_root` flag is set (read
//! specs pass through untouched). `-n` never prompts: when no cached
//! credential exists, sudo fails fast and the failure is surfaced as
//! [`Error::SudoFailed`] so callers can tell the user to run `sudo -v`
//! or execute the process as root.
//!
//! The filesystem view and `binary_exists` delegate to the inner runner,
//! so wrapping an [`crate::ssh_runner::SshCommandRunner`] keeps serving
//! files from the remote host.

use std::sync::Arc;

use crate::command::{CommandRunner, FileMetadata};
use crate::error::{Error, Result};
use crate::spec::{CommandResult, CommandSpec};

/// Wraps an inner runner, elevating root-required specs via `sudo -n`.
pub struct SudoCommandRunner {
    inner: Arc<dyn CommandRunner>,
}

impl SudoCommandRunner {
    /// Wrap an already-shared runner.
    pub fn new(inner: Arc<dyn CommandRunner>) -> Self {
        Self { inner }
    }

    /// Wrap an owned runner.
    pub fn wrap(inner: impl CommandRunner + 'static) -> Self {
        Self {
            inner: Arc::new(inner),
        }
    }
}

/// sudo's stderr markers for "I would need a password and `-n` forbids it".
const PASSWORD_MARKERS: &[&str] = &[
    "a password is required",
    "no password was provided",
    "password is required for user",
];

/// Whether a sudo failure means "no cached credential" rather than the
/// wrapped command itself failing.
fn is_password_failure(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    PASSWORD_MARKERS.iter().any(|m| lower.contains(m))
}

impl CommandRunner for SudoCommandRunner {
    fn run(&self, spec: &CommandSpec) -> Result<CommandResult> {
        if !spec.requires_root {
            return self.inner.run(spec);
        }

        let mut args = Vec::with_capacity(spec.args.len() + 3);
        args.push("-n".to_string());
        args.push("--".to_string());
        args.push(spec.program.clone());
        args.extend(spec.args.iter().cloned());

        let elevated = CommandSpec {
            program: "sudo".into(),
            args,
            timeout: spec.timeout,
            requires_root: false,
            force_c_locale: spec.force_c_locale,
            redact_logs: spec.redact_logs,
        };

        let output = self.inner.run(&elevated)?;
        if output.exit_code != Some(0) && is_password_failure(&output.stderr) {
            return Err(Error::SudoFailed(output.stderr.trim().to_string()));
        }
        Ok(output)
    }

    fn binary_exists(&self, name: &str) -> bool {
        self.inner.binary_exists(name)
    }

    fn read_file(&self, path: &str) -> std::io::Result<String> {
        self.inner.read_file(path)
    }

    fn file_exists(&self, path: &str) -> bool {
        self.inner.file_exists(path)
    }

    fn file_metadata(&self, path: &str) -> Option<FileMetadata> {
        self.inner.file_metadata(path)
    }

    fn list_dir(&self, path: &str) -> Vec<String> {
        self.inner.list_dir(path)
    }
}

#[cfg(test)]
#[path = "sudo.test.rs"]
mod tests;
