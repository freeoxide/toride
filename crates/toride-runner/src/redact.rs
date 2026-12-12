//! Argument redaction for sensitive command-line flags.
//!
//! When logging or displaying command invocations, values after sensitive
//! flags (passwords, tokens, keys) should be replaced with `"***"`.

/// Common command-line flags whose values should be redacted.
///
/// This list prefers long-form flags to avoid ambiguity: short flags like
/// `-p` (port, protocol, PID) and `-k` (KRL generation) mean different things
/// across tools and would cause false-positive redaction. Domain crates should
/// add their own short flags via the `flags` parameter to [`redact_args`] when
/// they know the context.
///
/// Two short flags are included as narrow exceptions because they carry
/// passphrases in tools this workspace shells out to, and the secret would
/// otherwise survive into captured stderr/args on failure:
///   - `-N`: `ssh-keygen` new passphrase (`ssh-keygen -t ... -N <passphrase>`)
///   - `-P`: `ssh-keygen` old passphrase (`ssh-keygen -y -f key -P <pass>`)
///
/// Redaction is opt-in (`spec.redact`), so these only take effect on specs that
/// request it. Caveat: OpenSSH `ssh -N` (no remote command) takes no value, so a
/// redacted `ssh -N ...` would over-redact the following token; the workspace
/// does not invoke `ssh -N`, and over-redaction is the safe failure direction.
pub const REDACT_FLAGS: &[&str] = &[
    "--password",
    "--passwd",
    "--token",
    "--access-token",
    "--api-key",
    "--apikey",
    "--secret",
    "--key",
    "--private-key",
    "--ssh-key",
    "--passphrase",
    "--password-command",
    "--email",
    // ssh-keygen passphrase short flags; see the doc comment above.
    "-N",
    "-P",
];

/// Return the value half of a `--flag=value` argument, without allocating.
pub(crate) fn strip_flag_value<'a>(arg: &'a str, flag: &str) -> Option<&'a str> {
    arg.strip_prefix(flag)?.strip_prefix('=')
}

/// Whether `flag` is a single-dash two-byte short flag (e.g. `-N`, `-P`, or a
/// custom `-X` supplied via `spec.redact_flags`). Long flags (`--token`)
/// never qualify, so they cannot be mis-parsed as attached short flags.
pub(crate) fn is_short_flag(flag: &str) -> bool {
    flag.starts_with('-') && !flag.starts_with("--") && flag.len() == 2
}

/// Return the attached value of a short flag in its valid POSIX/OpenSSH
/// attached form (`-Nsecret`, `-Poldpass`), without allocating.
///
/// Returns `None` for long flags, for the exact flag alone (`-N`, whose
/// value arrives as the next argument), and for the already-handled
/// `-N=secret` equals form.
pub(crate) fn strip_attached_short_value<'a>(arg: &'a str, flag: &str) -> Option<&'a str> {
    if !is_short_flag(flag) {
        return None;
    }
    let suffix = arg.strip_prefix(flag)?;
    if suffix.is_empty() || suffix.starts_with('=') {
        return None;
    }
    Some(suffix)
}

/// Redact sensitive values from a list of command arguments.
///
/// Any argument that appears in `flags` causes the *next* argument to be
/// replaced with `"***"`. Flag-value pairs joined by `=` (e.g.
/// `--password=secret`) are redacted to `--password=***`; a bare `--flag=`
/// with an empty inline value is treated as a standalone sensitive flag, so
/// the argument after it (the real secret) is redacted. Single-dash short
/// flags also redact the attached form (`-Nsecret` becomes `-N***`).
///
/// # Examples
///
/// ```rust
/// use toride_runner::redact::{redact_args, REDACT_FLAGS};
///
/// let args: Vec<String> = vec![
///     "program".into(),
///     "--password".into(),
///     "hunter2".into(),
///     "--verbose".into(),
/// ];
/// let redacted = redact_args(&args, REDACT_FLAGS);
/// assert_eq!(redacted[2], "***");
/// ```
pub fn redact_args(args: &[String], flags: &[&str]) -> Vec<String> {
    let mut result = Vec::with_capacity(args.len());
    let mut redact_next = false;

    for arg in args {
        if redact_next {
            result.push("***".to_owned());
            redact_next = false;
            continue;
        }

        let mut handled = false;
        for flag in flags {
            if let Some(value) = strip_flag_value(arg, flag) {
                if value.is_empty() {
                    redact_next = true;
                    result.push(arg.clone());
                } else {
                    result.push(format!("{flag}=***"));
                }
                handled = true;
                break;
            }
            if strip_attached_short_value(arg, flag).is_some() {
                result.push(format!("{flag}***"));
                handled = true;
                break;
            }
        }
        if handled {
            continue;
        }

        if flags.contains(&arg.as_str()) {
            redact_next = true;
        }

        result.push(arg.clone());
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_simple_flag_value() {
        let args: Vec<String> = vec![
            "cmd".into(),
            "--password".into(),
            "secret".into(),
            "ok".into(),
        ];
        let result = redact_args(&args, REDACT_FLAGS);
        assert_eq!(result[2], "***");
        assert_eq!(result[3], "ok");
    }

    #[test]
    fn redact_equals_form() {
        let args: Vec<String> = vec!["cmd".into(), "--token=abc123".into()];
        let result = redact_args(&args, REDACT_FLAGS);
        assert_eq!(result[1], "--token=***");
    }

    #[test]
    fn no_redaction_needed() {
        let args: Vec<String> = vec!["echo".into(), "hello".into()];
        let result = redact_args(&args, REDACT_FLAGS);
        assert_eq!(result, args);
    }

    /// Regression: provider/PII secret flags MUST be in `REDACT_FLAGS`.
    /// `--access-token`, `--email`, and `--password-command` were previously
    /// missing, so e.g. `doctl --access-token <token>.redact(true)` silently
    /// leaked the token into logs/errors despite the redact flag.
    #[test]
    fn redact_provider_specific_secret_flags() {
        // doctl --access-token <token>
        let args: Vec<String> = vec![
            "doctl".into(),
            "--access-token".into(),
            "tok-abc".into(),
            "compute".into(),
            "firewall".into(),
            "list".into(),
        ];
        let result = redact_args(&args, REDACT_FLAGS);
        assert_eq!(
            result[2], "***",
            "doctl --access-token value must be redacted"
        );
        assert_eq!(result[4], "firewall", "non-secret args preserved");

        // certbot --email <email> (PII)
        let email_args: Vec<String> = vec![
            "certbot".into(),
            "--email".into(),
            "webmaster@example.com".into(),
        ];
        let email_result = redact_args(&email_args, REDACT_FLAGS);
        assert_eq!(
            email_result[2], "***",
            "certbot --email (PII) must be redacted"
        );

        // restic/borg --password-command <cmd>
        let pw_cmd_args: Vec<String> = vec![
            "restic".into(),
            "--password-command".into(),
            "cat /etc/restic/key".into(),
        ];
        let pw_cmd_result = redact_args(&pw_cmd_args, REDACT_FLAGS);
        assert_eq!(
            pw_cmd_result[2], "***",
            "--password-command value must be redacted"
        );
    }

    /// `ssh-keygen -N <passphrase>` and `-P <passphrase>` (old passphrase)
    /// MUST be redacted: these short flags carry passphrases and reach this
    /// list as narrow exceptions. Without them the passphrase survives into
    /// captured args/stderr even when `redact(true)` is set.
    #[test]
    fn redact_ssh_keygen_passphrase_short_flags() {
        let args: Vec<String> = vec![
            "ssh-keygen".into(),
            "-t".into(),
            "ed25519".into(),
            "-f".into(),
            "/tmp/key".into(),
            "-N".into(),
            "hunter2".into(),
        ];
        let result = redact_args(&args, REDACT_FLAGS);
        assert_eq!(result[5], "-N");
        assert_eq!(result[6], "***", "-N passphrase must be redacted");

        let args_p: Vec<String> = vec![
            "ssh-keygen".into(),
            "-y".into(),
            "-f".into(),
            "/tmp/key".into(),
            "-P".into(),
            "hunter2".into(),
        ];
        let result_p = redact_args(&args_p, REDACT_FLAGS);
        assert_eq!(result_p[4], "-P");
        assert_eq!(result_p[5], "***", "-P passphrase must be redacted");
    }

    /// Regression: `--flag=` (empty inline value) followed by the real secret
    /// as the next arg must still redact that next arg. Previously the empty
    /// value was skipped and the bare `--flag=` did not match the standalone
    /// flag check, so the following secret leaked.
    #[test]
    fn redact_empty_equals_form_redacts_next_arg() {
        let args: Vec<String> = vec![
            "cmd".into(),
            "--token=".into(),
            "secret-value".into(),
            "ok".into(),
        ];
        let result = redact_args(&args, REDACT_FLAGS);
        assert_eq!(result[1], "--token=");
        assert_eq!(
            result[2], "***",
            "secret after empty `--token=` must be redacted"
        );
        assert_eq!(result[3], "ok");
    }

    /// Attached short-flag forms (-Nsecret, -Poldpass) are valid
    /// POSIX/OpenSSH argv and must not leak the passphrase into displays.
    #[test]
    fn redact_attached_short_flags() {
        let args: Vec<String> = vec![
            "ssh-keygen".into(),
            "-Nnewpassphrase".into(),
            "-Poldpass".into(),
            "ok".into(),
        ];
        let result = redact_args(&args, REDACT_FLAGS);
        assert_eq!(result[1], "-N***", "-Nsecret must be redacted");
        assert_eq!(result[2], "-P***", "-Poldpass must be redacted");
        assert_eq!(result[3], "ok", "next arg after attached form preserved");
    }

    /// A custom short flag supplied by the caller redacts its attached form.
    #[test]
    fn redact_custom_attached_short_flag() {
        let args: Vec<String> = vec!["tool".into(), "-Kmysecret".into(), "ok".into()];
        let result = redact_args(&args, &["-K"]);
        assert_eq!(result[1], "-K***");
        assert_eq!(result[2], "ok");
    }

    /// Long flags and unrelated short flags are not mis-parsed as attached
    /// short flags, and the existing separate/equals forms keep behavior.
    #[test]
    fn attached_short_flag_does_not_misparse_long_or_other_flags() {
        let args: Vec<String> = vec![
            "tool".into(),
            "--Nsecret".into(),
            "-Xsecret".into(),
            "--tokensecret".into(),
        ];
        let result = redact_args(&args, REDACT_FLAGS);
        assert_eq!(result, args, "long/other flags must pass through");

        let equals: Vec<String> = vec!["ssh-keygen".into(), "-N=secret".into()];
        assert_eq!(redact_args(&equals, REDACT_FLAGS)[1], "-N=***");

        let separate: Vec<String> =
            vec!["ssh-keygen".into(), "-N".into(), String::new(), "ok".into()];
        let separate = redact_args(&separate, REDACT_FLAGS);
        assert_eq!(separate[1], "-N");
        assert_eq!(separate[2], "***", "empty separate value still redacted");
        assert_eq!(separate[3], "ok");

        let separate_value: Vec<String> = vec!["ssh-keygen".into(), "-N".into(), "hunter2".into()];
        assert_eq!(redact_args(&separate_value, REDACT_FLAGS)[2], "***");
    }
}
