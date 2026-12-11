//! Crate-wide error types for toride-runner.

use std::time::Duration;

/// Convenience alias for `Result<T, Error>`.
pub type Result<T> = std::result::Result<T, Error>;

/// All errors produced by toride-runner.
#[derive(Debug, Clone, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// An I/O error occurred.
    #[error("io error: {0}")]
    Io(String),

    /// A required binary could not be found on the system.
    #[error("binary not found: {0}")]
    BinaryNotFound(String),

    /// A command exited with a non-zero status.
    #[error("command failed (exit {exit_code:?}): {program} {args}\nstderr: {stderr}")]
    CommandFailed {
        /// Program name.
        program: String,
        /// Arguments passed.
        args: String,
        /// Exit code, if available.
        exit_code: Option<i32>,
        /// Standard error output.
        stderr: String,
    },

    /// Command execution timed out.
    #[error("command timed out: {program} (timeout: {timeout:?})")]
    CommandTimeout {
        /// Program that timed out.
        program: String,
        /// Arguments that were passed.
        args: Vec<String>,
        /// The timeout duration that was exceeded.
        timeout: Duration,
    },

    /// Command output exceeded the configured byte cap on captured stdout
    /// plus stderr.
    ///
    /// The cap is set via [`CommandSpec::output_limit`](crate::spec::CommandSpec::output_limit).
    /// When it is breached, the child process is killed and reaped; no partial
    /// output is returned. Accounted in bytes (UTF-8 decoding is applied only
    /// after the byte-limit decision).
    #[error(
        "command output limit exceeded: {program} (limit: {limit} bytes, observed: {observed} bytes)"
    )]
    OutputLimitExceeded {
        /// Program that produced the excess output.
        program: String,
        /// Arguments that were passed (redacted when the spec requests it).
        args: String,
        /// The configured byte cap.
        limit: usize,
        /// Approximate number of bytes observed before the cap was breached.
        observed: usize,
    },

    /// Failed to spawn a child process.
    #[error("failed to spawn '{program}': {detail}")]
    SpawnFailed {
        /// Program name.
        program: String,
        /// Underlying error message.
        detail: String,
    },

    /// The argv was rejected by [`ArgvPolicy::RejectShellMetachars`](crate::policy::ArgvPolicy::RejectShellMetachars)
    /// before spawn. Offending arguments are identified by position, never
    /// echoed; an offending program name is carried verbatim in `program`.
    #[error("argv rejected for '{program}': {detail}")]
    ArgvRejected {
        /// Program name.
        program: String,
        /// Which position failed and which metacharacter triggered it.
        detail: String,
    },

    /// The program was refused or could not be resolved under
    /// [`PathResolution::ChildEnvNoCwd`](crate::policy::PathResolution::ChildEnvNoCwd) before spawn.
    #[error("program rejected for '{program}': {detail}")]
    ProgramRejected {
        /// Program name as spelled in the spec.
        program: String,
        /// Why the program was refused or left unresolved.
        detail: String,
    },

    /// Failed to wait for a child process.
    #[error("failed to wait for '{program}': {detail}")]
    WaitFailed {
        /// Program name.
        program: String,
        /// Underlying error message.
        detail: String,
    },

    /// Failed to write to the child's stdin.
    ///
    /// Both real runners kill and reap the child before returning this
    /// error, so no orphaned process is left behind.
    #[error("failed to write stdin for '{program}': {detail}")]
    StdinFailed {
        /// Program name.
        program: String,
        /// Underlying error message.
        detail: String,
    },

    /// `sudo` refused a non-interactive elevation because no cached
    /// credential was available; run `sudo -v` first or execute as root.
    #[error("sudo credentials required (run `sudo -v` first or execute as root): {0}")]
    SudoFailed(String),

    /// Command output could not be parsed.
    #[error("failed to parse command output: {0}")]
    OutputParse(String),

    /// Catch-all for other errors.
    #[error("{0}")]
    Other(String),
}

impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sub-second timeouts are first-class (spec round-trips nanos), so the
    /// Display must not truncate to whole seconds: a 500 ms timeout used to
    /// render as `timeout: 0s`.
    #[test]
    fn command_timeout_display_shows_sub_second_precision() {
        let err = Error::CommandTimeout {
            program: "sleep".to_owned(),
            args: vec!["10".to_owned()],
            timeout: Duration::from_millis(500),
        };
        let rendered = err.to_string();
        assert!(
            rendered.contains("500ms"),
            "sub-second timeout must render precisely: {rendered}"
        );
        assert!(
            !rendered.contains("0s"),
            "no zero-second truncation: {rendered}"
        );

        let whole = Error::CommandTimeout {
            program: "sleep".to_owned(),
            args: vec![],
            timeout: Duration::from_secs(60),
        };
        assert!(whole.to_string().contains("60s"), "{}", whole.to_string());
    }
}
