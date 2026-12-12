//! Non-interactive `sudo -n` elevation wrapper.
//!
//! [`SudoRunner`] implements [`Runner`] by running every spec under
//! `sudo -n --`: the wrapped command's program and arguments become sudo's
//! arguments, and all other spec fields (env, stdin, cwd, timeout,
//! output mode, redaction) are carried through unchanged. `-n` never
//! prompts — when no cached credential exists, sudo fails fast and the
//! wrapper returns [`Error::SudoFailed`] so callers can tell the user to
//! run `sudo -v` or execute the process as root.
//!
//! Wrap a runner only when *every* command it will see is privileged
//! (e.g. the `systemctl` mutations behind `toride-service`); for mixed
//! root/non-root traffic, keep two runners.

use std::sync::Arc;

use crate::error::{Error, Result};
use crate::output::CommandOutput;
use crate::runner::Runner;
use crate::spec::CommandSpec;

/// Runs every command through `sudo -n` on an inner runner.
pub struct SudoRunner {
    inner: Arc<dyn Runner>,
}

impl SudoRunner {
    /// Wrap an already-shared runner.
    pub fn new(inner: Arc<dyn Runner>) -> Self {
        Self { inner }
    }

    /// Wrap an owned runner.
    pub fn wrap(inner: impl Runner + 'static) -> Self {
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

fn is_password_failure(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    PASSWORD_MARKERS.iter().any(|m| lower.contains(m))
}

impl Runner for SudoRunner {
    fn run(&self, spec: &CommandSpec) -> Result<CommandOutput> {
        let mut args = Vec::with_capacity(spec.args.len() + 3);
        args.push("-n".to_string());
        // "--" stops sudo option parsing so a program name starting with
        // '-' can never be taken as a sudo flag.
        args.push("--".to_string());
        args.push(spec.program.clone());
        args.extend(spec.args.iter().cloned());

        let elevated = CommandSpec {
            program: "sudo".into(),
            args,
            ..spec.clone()
        };

        let output = self.inner.run(&elevated)?;
        if !output.success && is_password_failure(&output.stderr) {
            // Classify on the raw stderr first, then scrub (when the
            // spec requests redaction) and cap exactly like every other
            // error path, so a secret echoed by sudo cannot leak or
            // blow up the error size through this variant.
            let scrubbed = crate::display::scrub_stderr(&elevated, &output.stderr)
                .trim()
                .to_string();
            return Err(Error::SudoFailed(scrubbed));
        }
        Ok(output)
    }
}

#[cfg(all(test, feature = "fake"))]
mod tests {
    use super::*;

    fn ok(stdout: &str) -> CommandOutput {
        CommandOutput::new(stdout.to_string(), String::new(), Some(0))
    }

    #[test]
    fn every_spec_is_prefixed_with_sudo_n() {
        let fake = Arc::new(crate::FakeRunner::new().respond(
            CommandSpec::new("sudo").args(["-n", "--", "systemctl", "enable", "nginx"]),
            ok(""),
        ));
        let runner = SudoRunner::new(fake.clone());

        let spec = CommandSpec::new("systemctl").args(["enable", "nginx"]);
        let output = runner.run(&spec).unwrap();

        assert!(output.success);
        let calls = fake.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].program, "sudo");
        assert_eq!(
            calls[0].args,
            vec!["-n", "--", "systemctl", "enable", "nginx"]
        );
        // "--" must precede the wrapped program so a leading '-' in the
        // program name can never be parsed as a sudo flag.
        assert_eq!(calls[0].args[1], "--");
        assert_eq!(calls[0].args[2], "systemctl");
    }

    #[test]
    fn spec_fields_are_carried_through_to_the_elevated_command() {
        let fake = Arc::new(
            crate::FakeRunner::new().strict().respond(
                CommandSpec::new("sudo")
                    .args(["-n", "--", "systemctl", "daemon-reload"])
                    .stdin_null(true)
                    .env("LC_ALL", "C"),
                ok(""),
            ),
        );
        let runner = SudoRunner::new(fake);

        let spec = CommandSpec::new("systemctl")
            .arg("daemon-reload")
            .stdin_null(true)
            .env("LC_ALL", "C");
        runner.run(&spec).unwrap();
    }

    #[test]
    fn password_failure_maps_to_sudo_failed() {
        let fake = Arc::new(crate::FakeRunner::new().respond(
            CommandSpec::new("sudo").args(["-n", "--", "ufw", "enable"]),
            CommandOutput::new(
                String::new(),
                "sudo: a password is required".to_string(),
                Some(1),
            ),
        ));
        let runner = SudoRunner::new(fake);

        let spec = CommandSpec::new("ufw").arg("enable");
        let err = runner.run(&spec).unwrap_err();

        assert!(matches!(err, Error::SudoFailed(ref m) if m.contains("password is required")));
    }

    #[test]
    fn other_non_zero_exits_pass_through() {
        let fake = Arc::new(crate::FakeRunner::new().respond(
            CommandSpec::new("sudo").args(["-n", "--", "ufw", "badverb"]),
            CommandOutput::new(String::new(), "ERROR: Bad syntax".to_string(), Some(1)),
        ));
        let runner = SudoRunner::new(fake);

        let spec = CommandSpec::new("ufw").arg("badverb");
        let output = runner.run(&spec).unwrap();

        assert!(!output.success);
        assert!(output.stderr.contains("Bad syntax"));
    }

    #[test]
    fn sudo_failed_scrubs_secrets_when_redact_enabled() {
        let secret = "sudo-secret-token-value";
        let stderr = format!("sudo: a password is required; rejected {secret}");
        // FIFO response avoids exact-match brittleness on the elevated spec.
        let fake = Arc::new(crate::FakeRunner::new().push_response(CommandOutput::new(
            String::new(),
            stderr,
            Some(1),
        )));
        let runner = SudoRunner::new(fake.clone());

        let spec = CommandSpec::new("ufw")
            .args(["enable", "--token", secret])
            .redact(true);
        let err = runner.run(&spec).unwrap_err();

        let calls = fake.calls();
        assert_eq!(
            calls[0].args[1], "--",
            "sudo must get -- before program: {:?}",
            calls[0].args
        );
        assert_eq!(calls[0].args[2], "ufw");

        match err {
            Error::SudoFailed(message) => {
                assert!(message.contains("password is required"), "{message}");
                assert!(
                    !message.contains(secret),
                    "secret leaked into SudoFailed: {message}"
                );
                assert!(message.contains("***"), "{message}");
            }
            other => panic!("expected SudoFailed, got {other:?}"),
        }
    }

    #[test]
    fn sudo_failed_caps_oversized_stderr() {
        let mut stderr =
            String::from("sudo: a password is required; rejected sudo-secret-token-value\n");
        stderr.push_str(&"x".repeat(crate::display::STDERR_CAP_BYTES + 1000));
        let fake = Arc::new(crate::FakeRunner::new().push_response(CommandOutput::new(
            String::new(),
            stderr,
            Some(1),
        )));
        let runner = SudoRunner::new(fake);

        let spec = CommandSpec::new("ufw")
            .args(["enable", "--token", "sudo-secret-token-value"])
            .redact(true);
        let err = runner.run(&spec).unwrap_err();

        match err {
            Error::SudoFailed(message) => {
                assert!(
                    !message.contains("sudo-secret-token-value"),
                    "secret leaked into capped SudoFailed: {message:.120}..."
                );
                assert!(
                    message.len()
                        <= crate::display::STDERR_CAP_BYTES
                            + crate::display::STDERR_TRUNCATION_MARKER.len(),
                    "SudoFailed stderr not capped: {} bytes",
                    message.len()
                );
                assert!(
                    message.ends_with(crate::display::STDERR_TRUNCATION_MARKER),
                    "capped SudoFailed must carry the truncation marker"
                );
            }
            other => panic!("expected SudoFailed, got {other:?}"),
        }
    }
}
