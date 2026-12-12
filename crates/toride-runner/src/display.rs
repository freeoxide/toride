//! Redacted command display helpers.
//!
//! These functions produce human-readable strings from a [`CommandSpec`]
//! suitable for logging and diagnostics. Sensitive flag values are replaced
//! with `"***"`; the actual child process arguments are never modified.

use crate::output::CommandOutput;
use crate::redact::redact_args;
use crate::spec::CommandSpec;

/// Default environment variable key substrings whose values should be redacted.
///
/// Matching is case-insensitive: the key is upper-cased before checking for
/// any of these (already upper-case) substrings, so e.g. `ghToken`, `auth`,
/// and `MY_credential` all match.
pub const REDACT_ENV_KEYS: &[&str] = &[
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "API_KEY",
    "APIKEY",
    "PRIVATE_KEY",
    "PASSPHRASE",
    "PASSCOMMAND",
    "AUTH",
    "BEARER",
    // Catch gh-CLI token vars (GH_TOKEN, GH_ENTERPRISE_TOKEN, GH_PAT) without
    // the bare "GH" substring, which case-insensitively matched benign names
    // like HIGHLIGHT/WEIGHT/THROUGHPUT and over-redacted their values.
    "GH_",
    "CREDENTIAL",
    "ACCESS_KEY",
    "ACCESSKEY",
];

/// Produce a redacted display string for a command invocation.
///
/// If `spec.redact` is `true`, values after sensitive flags are replaced with
/// `"***"`. The flag list is the default
/// [`REDACT_FLAGS`](crate::redact::REDACT_FLAGS) plus the spec's
/// [`CommandSpec::redact_flags`] plus the `extra_flags` parameter.
///
/// # Examples
///
/// ```rust
/// use toride_runner::CommandSpec;
/// use toride_runner::display::display_command;
///
/// let spec = CommandSpec::new("curl")
///     .args(["--token", "secret123", "https://example.com"])
///     .redact(true);
///
/// let displayed = display_command(&spec, &[]);
/// assert!(displayed.contains("***"));
/// assert!(!displayed.contains("secret123"));
/// ```
pub fn display_command(spec: &CommandSpec, extra_flags: &[&str]) -> String {
    display_command_with(spec, extra_flags, false)
}

/// Merge the default redaction flags with a spec's and a caller's extras.
fn merged_redact_flags<'a>(spec: &'a CommandSpec, extra_flags: &'a [&'a str]) -> Vec<&'a str> {
    crate::redact::REDACT_FLAGS
        .iter()
        .copied()
        .chain(extra_flags.iter().copied())
        .chain(spec.redact_flags.iter().map(String::as_str))
        .collect()
}

/// Render `spec`'s invocation, optionally forcing redaction on.
///
/// `force_redact` redacts sensitive flag values even when `spec.redact` is
/// `false`; it never *disables* redaction for a spec that asked for it.
fn display_command_with(spec: &CommandSpec, extra_flags: &[&str], force_redact: bool) -> String {
    let args_len: usize = spec.args.iter().map(|a| a.len() + 1).sum();
    let mut out = String::with_capacity(spec.program.len() + 1 + args_len);
    out.push_str(&spec.program);

    if spec.redact || force_redact {
        let merged;
        let flags: &[&str] = if extra_flags.is_empty() && spec.redact_flags.is_empty() {
            crate::redact::REDACT_FLAGS
        } else {
            merged = merged_redact_flags(spec, extra_flags);
            &merged
        };
        for arg in redact_args(&spec.args, flags) {
            out.push(' ');
            out.push_str(&arg);
        }
    } else {
        for arg in &spec.args {
            out.push(' ');
            out.push_str(arg);
        }
    }

    if let Some(ref cwd) = spec.cwd {
        out = format!("(cwd: {}) {out}", cwd.display());
    }

    out
}

/// Produce the command display used by runner log lines.
///
/// Runner logs are redacted by default: when `redact_logs` is on (the
/// default for both real runners), sensitive flag values are replaced with
/// `"***"` even for specs that did not opt into [`CommandSpec::redact`]:
/// logs are human diagnostics, and over-redaction there is the safe failure
/// direction. With `redact_logs` off, the display honors `spec.redact`,
/// preserving the historical behavior for operators debugging trusted
/// commands.
///
/// Error variants are NOT affected by `redact_logs`: they keep honoring
/// `spec.redact` alone (see [`redacted_args_display`]).
///
/// # Examples
///
/// ```rust
/// use toride_runner::CommandSpec;
/// use toride_runner::display::display_command_for_log;
///
/// // redact defaults to false on the spec, but the log toggle forces it:
/// let spec = CommandSpec::new("curl")
///     .args(["--token", "secret123", "https://example.com"]);
///
/// let displayed = display_command_for_log(&spec, true);
/// assert!(displayed.contains("***"));
/// assert!(!displayed.contains("secret123"));
///
/// // With the toggle off, the historical behavior (honor spec.redact):
/// assert!(display_command_for_log(&spec, false).contains("secret123"));
/// ```
pub fn display_command_for_log(spec: &CommandSpec, redact_logs: bool) -> String {
    display_command_with(spec, &[], redact_logs)
}

/// Produce a redacted display string for a spec's arguments, suitable for
/// embedding in error variants and log messages.
///
/// This is the canonical redaction entry point used by every error/log site in
/// the crate so that `CommandFailed`, `CommandTimeout`, and
/// `OutputLimitExceeded` all agree on what reaches the caller. Only the
/// arguments are returned (never the program, which callers store in the
/// error's separate `program` field and whose `Display` already prints
/// `{program} {args}`); when `spec.redact` is `false` the raw args are
/// joined with spaces.
///
/// # Examples
///
/// ```rust
/// use toride_runner::CommandSpec;
/// use toride_runner::display::redacted_args_display;
///
/// let spec = CommandSpec::new("curl")
///     .args(["--token", "secret123", "https://example.com"])
///     .redact(true);
///
/// let displayed = redacted_args_display(&spec);
/// assert!(displayed.contains("***"));
/// assert!(!displayed.contains("secret123"));
/// ```
pub fn redacted_args_display(spec: &CommandSpec) -> String {
    if spec.redact {
        redact_args(&spec.args, &merged_redact_flags(spec, &[])).join(" ")
    } else {
        spec.args.join(" ")
    }
}

/// Produce a redacted view of a spec's arguments as a `Vec<String>`, honoring
/// `spec.redact`.
///
/// Use this when an error variant must store arguments as a sequence (e.g.
/// [`Error::CommandTimeout`](crate::error::Error::CommandTimeout)) rather than
/// as a pre-joined display string. When `spec.redact` is `false`, the args are
/// returned unchanged. When it is `true`, values after sensitive flags are
/// replaced with `"***"` (using the default
/// [`REDACT_FLAGS`](crate::redact::REDACT_FLAGS) plus the spec's
/// [`CommandSpec::redact_flags`]).
pub fn redacted_args_vec(spec: &CommandSpec) -> Vec<String> {
    if spec.redact {
        redact_args(&spec.args, &merged_redact_flags(spec, &[]))
    } else {
        spec.args.clone()
    }
}

/// Produce a redacted view of the environment variables for display.
///
/// Values whose keys contain any substring from `keys` (defaulting to
/// [`REDACT_ENV_KEYS`]) are replaced with `"***"`.
///
/// # Examples
///
/// ```rust
/// use toride_runner::CommandSpec;
/// use toride_runner::display::display_env;
///
/// let spec = CommandSpec::new("cmd")
///     .env("MY_TOKEN", "secret")
///     .env("PATH", "/usr/bin");
///
/// let env = display_env(&spec, &[]);
/// assert_eq!(env[0], ("MY_TOKEN".into(), "***".into()));
/// assert_eq!(env[1], ("PATH".into(), "/usr/bin".into()));
/// ```
pub fn display_env(spec: &CommandSpec, keys: &[&str]) -> Vec<(String, String)> {
    let match_keys: &[&str] = if keys.is_empty() {
        REDACT_ENV_KEYS
    } else {
        keys
    };

    spec.env
        .iter()
        .map(|(k, v)| {
            let upper = k.to_uppercase();
            let should_redact = match_keys.iter().any(|pattern| upper.contains(pattern));
            if should_redact {
                (k.clone(), "***".to_owned())
            } else {
                (k.clone(), v.clone())
            }
        })
        .collect()
}

/// Render the sanitized environment summary for a runner log line.
///
/// Joins [`display_env`] output as comma-separated `KEY=value` pairs.
/// Sensitive values (per [`REDACT_ENV_KEYS`]) are already `"***"`, so the
/// summary is safe to print at runtime regardless of `spec.redact`. Returns
/// an empty string when the spec sets no explicit environment, so runner
/// log events then omit the `env` field entirely.
///
/// # Examples
///
/// ```rust
/// use toride_runner::CommandSpec;
/// use toride_runner::display::display_env_summary;
///
/// let spec = CommandSpec::new("cmd")
///     .env("API_TOKEN", "secret")
///     .env("PATH", "/usr/bin");
///
/// assert_eq!(display_env_summary(&spec), "API_TOKEN=***, PATH=/usr/bin");
/// ```
pub fn display_env_summary(spec: &CommandSpec) -> String {
    if spec.env.is_empty() {
        return String::new();
    }
    display_env(spec, &[])
        .into_iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Build the execution span shared by both real runners.
///
/// The span carries the program name and the log-redacted display (see
/// [`display_command_for_log`]), so every diagnostic emitted while the
/// command runs (the completion event, kill/reap warnings, failure
/// returns) correlates with the invocation. Both runners enter it around the
/// *entire* execution, wrapping success and failure paths alike.
///
/// Returns a disabled span ([`tracing::Span::none`]) when `log_commands` is
/// off: that toggle is the runners' single diagnostics switch, so a silent
/// runner records neither events nor spans.
pub(crate) fn command_execution_span(
    spec: &CommandSpec,
    log_commands: bool,
    redact_logs: bool,
) -> tracing::Span {
    if !log_commands {
        return tracing::Span::none();
    }
    tracing::info_span!(
        "command",
        program = %spec.program,
        command = %display_command_for_log(spec, redact_logs),
    )
}

/// Maximum number of stderr bytes retained in error variants.
///
/// Failed commands can emit arbitrarily large (or even unbounded) stderr.
/// Capping it bounds the size of [`Error::CommandFailed`](crate::error::Error::CommandFailed)
/// values and limits the surface area for accidental secret exposure when a
/// command echoes a token or passphrase to stderr.
pub const STDERR_CAP_BYTES: usize = 4 * 1024;

/// Truncation marker appended when stderr exceeds [`STDERR_CAP_BYTES`].
pub const STDERR_TRUNCATION_MARKER: &str = "...[stderr truncated]";

/// Minimum length a secret value must reach before [`redact_output`] will
/// substring-scrub it from captured output. Shorter values are skipped for the
/// free-form scrub (they would mangle benign output) but are still position-
/// redacted in argv by [`redact_args`].
pub const MIN_SUBSTRING_SCRUB_LEN: usize = 3;

/// Scrub captured stderr for inclusion in an error variant.
///
/// Two policies apply, in order:
///
/// 1. **Value scrubbing** (only when `spec.redact` is `true`): the *values*
///    of sensitive arguments, environment variables, and secret-bearing
///    stdin content ([`CommandSpec::stdin`] or
///    [`CommandSpec::stdin_bytes`], whichever is effective) are replaced
///    with `"***"` wherever they appear in stderr. Failed auth/key commands
///    routinely echo a token or passphrase back to stderr even though the
///    caller asked for redaction, so this mirrors the arg-redaction intent
///    on the free-form stderr stream. Only the secret *values* are matched
///    (not flag names), keeping the scrub targeted and low-risk.
///
///    Stdin scrubbing covers the two paths this crate pipes a secret through
///    stdin: `wg pubkey <privkey>` (the raw single-token case) and
///    `wg setconf/syncconf` with a config blob embedding
///    `PrivateKey = <val>` (the `<name> = <val>` assignment case). On
///    failure, `wg` echoes the offending config line verbatim to stderr
///    (`wireguard-tools`: `fprintf(stderr, "Line unrecognized: '%s'\n",
///    line)`), so the raw private key would otherwise reach
///    [`Error::CommandFailed`](crate::error::Error::CommandFailed).stderr.
/// 2. **Length cap** (always): stderr is truncated to [`STDERR_CAP_BYTES`]
///    bytes on a character boundary, with [`STDERR_TRUNCATION_MARKER`]
///    appended, bounding error size regardless of the redact setting.
///
/// # Examples
///
/// ```rust
/// use toride_runner::CommandSpec;
/// use toride_runner::display::scrub_stderr;
///
/// let spec = CommandSpec::new("curl")
///     .args(["--token", "hunter2"])
///     .redact(true);
///
/// let scrubbed = scrub_stderr(&spec, "auth failed for hunter2");
/// assert!(!scrubbed.contains("hunter2"));
/// assert!(scrubbed.contains("***"));
/// ```
pub fn scrub_stderr(spec: &CommandSpec, stderr: &str) -> String {
    let scrubbed = redact_output(spec, stderr);
    cap_stderr(&scrubbed)
}

/// Return a copy of `output` with secret values scrubbed from both stdout and
/// stderr when `spec.redact()` is `true`, honoring the redact flag on the
/// *returned* captured output (not only error variants).
///
/// Uses [`redact_output`] (value replacement only, no length cap), so a
/// successful captured stdout/stderr stream never carries a token or passphrase
/// a failing command would have had scrubbed. The exit code and `success` flag
/// are preserved unchanged. When `spec.redact()` is `false`, the output is
/// returned unchanged.
pub fn scrub_output(spec: &CommandSpec, output: &CommandOutput) -> CommandOutput {
    if !spec.redact {
        return output.clone();
    }
    CommandOutput::new(
        redact_output(spec, &output.stdout),
        redact_output(spec, &output.stderr),
        output.exit_code,
    )
}

/// Ownership-taking sibling of [`scrub_output`] used by the real runners on
/// their success paths: when `spec.redact()` is `false` the captured output
/// is returned as-is instead of paying a full clone of megabytes of stdout
/// and stderr. Under redaction the scrubbing semantics are identical to
/// [`scrub_output`].
pub(crate) fn scrub_output_owned(spec: &CommandSpec, output: CommandOutput) -> CommandOutput {
    if !spec.redact {
        return output;
    }
    let CommandOutput {
        stdout,
        stderr,
        exit_code,
        ..
    } = output;
    CommandOutput::new(
        redact_output(spec, &stdout),
        redact_output(spec, &stderr),
        exit_code,
    )
}

/// Collect every secret value carried by `spec`: sensitive argument
/// values (including attached short-flag suffixes), sensitive environment
/// values, and secret-bearing stdin values. This is the single collection
/// used by [`redact_output`] and by the streaming path, which needs the
/// longest secret length to bound its holdback tail.
pub(crate) fn collect_secret_values(spec: &CommandSpec) -> Vec<String> {
    let mut secrets: Vec<String> = Vec::new();
    collect_arg_secret_values(&spec.args, &merged_redact_flags(spec, &[]), &mut secrets);
    for (key, value) in &spec.env {
        let upper = key.to_uppercase();
        if REDACT_ENV_KEYS
            .iter()
            .any(|pattern| upper.contains(pattern))
        {
            secrets.push(value.clone());
        }
    }
    if let Some(bytes) = spec.effective_stdin_bytes() {
        collect_stdin_secret_values(&String::from_utf8_lossy(bytes), &mut secrets);
    }
    secrets
}

/// Replace secret *values* in `text` with `"***"`, honoring `spec.redact`.
///
/// This is the value-replacement core shared by [`scrub_stderr`] (which then
/// applies the error-variant length cap) and the streaming path (which must
/// redact each line/chunk without truncating live output). It collects the
/// same secret sources as [`scrub_stderr`]: argument values following a
/// sensitive flag (the default list plus the spec's
/// [`CommandSpec::redact_flags`]), `--flag=value` secret values, environment
/// values whose key matches a redaction pattern, and secret-bearing values
/// carried in stdin. Stdin secrets are collected from
/// [`CommandSpec::effective_stdin_bytes`] decoded lossily, so a payload piped
/// via `stdin_bytes` (the documented carrier for non-UTF-8 data) is scrubbed
/// too. Each occurrence is replaced with `"***"`, longest-first so a longer
/// secret shadows a shorter prefix overlap.
///
/// Returns the text unchanged when `spec.redact` is `false`.
pub fn redact_output(spec: &CommandSpec, text: &str) -> String {
    if !spec.redact {
        return text.to_owned();
    }

    let mut secrets = collect_secret_values(spec);
    secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
    let mut scrubbed = text.to_owned();
    for secret in secrets {
        if secret.len() >= MIN_SUBSTRING_SCRUB_LEN {
            scrubbed = scrubbed.replace(&secret, "***");
        }
    }
    scrubbed
}

/// Collect the *value* tokens that follow a sensitive flag, plus the value
/// half of `--flag=value` pairs, into `out`. Mirrors the matching logic of
/// [`redact_args`] but returns the secrets rather than the redacted form.
fn collect_arg_secret_values(args: &[String], flags: &[&str], out: &mut Vec<String>) {
    let mut redact_next = false;
    for arg in args {
        if redact_next {
            out.push(arg.clone());
            redact_next = false;
            continue;
        }
        let mut handled = false;
        for flag in flags {
            if let Some(value) = crate::redact::strip_flag_value(arg, flag) {
                if value.is_empty() {
                    redact_next = true;
                } else {
                    out.push(value.to_owned());
                }
                handled = true;
                break;
            }
            if let Some(suffix) = crate::redact::strip_attached_short_value(arg, flag) {
                out.push(suffix.to_owned());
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
    }
}

/// Name substrings (uppercased, matched anywhere in the field name) that mark
/// a `<name> = <value>` assignment in stdin as secret-bearing. Mirrors the
/// intent of [`REDACT_ENV_KEYS`] for the free-form stdin stream (e.g. a
/// `WireGuard` `wg setconf`/`wg syncconf` config blob carrying
/// `PrivateKey = <val>`).
const STDIN_SECRET_NAME_KEYS: &[&str] =
    &["KEY", "SECRET", "PASSWORD", "PASSWD", "PASSPHRASE", "TOKEN"];

/// Collect secret values carried in [`CommandSpec::stdin`] into `out`.
///
/// Two shapes are recognized, covering both stdin-secret paths used by this
/// workspace:
///
/// - **`<name> = <value>` assignments** (e.g. a `WireGuard` config blob):
///   any line of the form `<name> = <value>` whose `name` contains one of
///   [`STDIN_SECRET_NAME_KEYS`] (case-insensitive) contributes `<value>`.
///   This catches `PrivateKey = <base64>`, `PresharedKey = <base64>`,
///   `Password = ...`, etc. The value is trimmed of surrounding whitespace.
/// - **Raw single token** (e.g. `wg pubkey <privkey>`): if stdin is a single
///   line that is not a recognized secret assignment, the whole (trimmed)
///   payload is treated as one secret value. A Base64 key ends in padding
///   `=` characters, so mere presence of `=` is not enough to classify a
///   line as an assignment; only a `<name> = <value>` split that yields a
///   secret-bearing name counts. This keeps the private-key-piped-to-`pubkey`
///   case scrubbed.
///
/// Empty values are skipped. Values already present in `out` from other
/// sources are harmless: the scrub loop deduplicates by replacement.
fn collect_stdin_secret_values(stdin: &str, out: &mut Vec<String>) {
    let mut found_assignment = false;

    // Assignment case: scan each line for `<name> = <value>` whose name marks
    // it as secret-bearing (e.g. a WireGuard `PrivateKey = <base64>` line).
    for line in stdin.lines() {
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.is_empty() || value.is_empty() {
            continue;
        }
        // Only a split that actually matches a secret-bearing name AND
        // yields a real value counts as an assignment. A single-line
        // secret containing '=' (Base64 '==' padding, a password with
        // '=', a token/URL with '=') must fall through to the raw-token
        // case below: its first '=' split yields a value that is all
        // padding ('=' or '==') or shorter than the substring-scrub
        // minimum, even when the prefix coincidentally contains 'KEY'.
        let upper = name.to_uppercase();
        let is_secret_assignment = STDIN_SECRET_NAME_KEYS.iter().any(|k| upper.contains(k))
            && value.len() >= MIN_SUBSTRING_SCRUB_LEN
            && !value.chars().all(|c| c == '=');
        if is_secret_assignment {
            found_assignment = true;
            out.push(value.to_owned());
        }
    }

    // Single non-empty line that is not a recognized assignment (e.g. a raw
    // key piped to `wg pubkey`): the whole payload is the secret. Trailing
    // newlines are tolerated by counting non-empty lines.
    if !found_assignment {
        let non_empty: Vec<&str> = stdin.lines().filter(|l| !l.trim().is_empty()).collect();
        if non_empty.len() == 1 {
            out.push(non_empty[0].trim().to_owned());
        }
    }
}

/// Truncate `stderr` to [`STDERR_CAP_BYTES`] on a `char` boundary, appending
/// [`STDERR_TRUNCATION_MARKER`] when truncation occurs.
fn cap_stderr(stderr: &str) -> String {
    if stderr.len() <= STDERR_CAP_BYTES {
        return stderr.to_owned();
    }

    // Find the largest char boundary at or below the cap so we never split a
    // multi-byte UTF-8 sequence (which would panic on String construction).
    let mut boundary = STDERR_CAP_BYTES;
    while boundary > 0 && !stderr.is_char_boundary(boundary) {
        boundary -= 1;
    }
    let mut truncated = String::with_capacity(boundary + STDERR_TRUNCATION_MARKER.len());
    truncated.push_str(&stderr[..boundary]);
    truncated.push_str(STDERR_TRUNCATION_MARKER);
    truncated
}

/// Test-only tracing capture: records every span and event the runners emit
/// (field names and values) into process-global buffers, so tests can assert
/// on actual log content without a `tracing-subscriber` dependency.
///
/// [`install`] serializes capture tests process-wide (they share the buffers)
/// and installs a thread-local subscriber; hold the returned guard across the
/// whole runner call, then read it back with [`spans`]/[`events`]. This works
/// under `#[tokio::test]` because its default current-thread runtime polls
/// the test's futures on the installing thread.
#[cfg(test)]
pub(crate) mod diag_capture {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id};
    use tracing::{Event, Subscriber};

    #[derive(Default)]
    struct CapturedDiags {
        spans: Vec<String>,
        events: Vec<String>,
    }

    fn captured() -> &'static Mutex<CapturedDiags> {
        static CAPTURED: OnceLock<Mutex<CapturedDiags>> = OnceLock::new();
        CAPTURED.get_or_init(Mutex::default)
    }

    fn capture_lock() -> &'static Mutex<()> {
        static LOCK: Mutex<()> = Mutex::new(());
        &LOCK
    }

    /// Serialize capture tests and install the capture subscriber on the
    /// current thread, clearing previous captures. Read through the guard's
    /// [`CaptureGuard::spans`]/[`CaptureGuard::events`] methods so the
    /// snapshot is taken while the serialization lock is still held; drop
    /// to release.
    pub(crate) struct CaptureGuard {
        _dispatch: tracing::subscriber::DefaultGuard,
        _lock: MutexGuard<'static, ()>,
    }

    impl CaptureGuard {
        /// Snapshot every captured span as `name field=value ...` strings.
        // `self` is intentionally unused: the receiver exists to require a
        // live guard (and with it the held capture lock) at the call site.
        #[expect(clippy::unused_self)]
        pub(crate) fn spans(&self) -> Vec<String> {
            captured()
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .spans
                .clone()
        }

        /// Snapshot every captured event as `name field=value ...` strings.
        #[expect(clippy::unused_self)]
        pub(crate) fn events(&self) -> Vec<String> {
            captured()
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .events
                .clone()
        }
    }

    /// Install the capture subscriber on this thread (see [`install`]).
    pub(crate) fn install() -> CaptureGuard {
        let lock = capture_lock()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        ensure_permissive_global();
        {
            let mut diags = captured().lock().unwrap_or_else(PoisonError::into_inner);
            diags.spans.clear();
            diags.events.clear();
        }
        let dispatch = tracing::subscriber::set_default(CaptureSubscriber {
            next_id: AtomicU64::new(0),
        });
        // `set_default` alone does not refresh every callsite: rebuild the
        // interest cache with this subscriber registered so callsites that
        // were hit earlier in the process are re-enabled.
        tracing::callsite::rebuild_interest_cache();
        CaptureGuard {
            _dispatch: dispatch,
            _lock: lock,
        }
    }

    /// Process-wide fallback subscriber: registers every callsite as
    /// `Interest::sometimes`, enables everything, and drops all spans and
    /// events.
    ///
    /// Without a global default, a macro callsite first executed on a
    /// thread with no thread-local subscriber registers against the
    /// implicit `NoSubscriber` and caches `Interest::never`, permanently
    /// disabling that callsite for the rest of the process, including for
    /// capture subscribers installed later on other threads. This fallback
    /// keeps every callsite consultative (`sometimes`), so the capture
    /// subscriber's `enabled` is always asked.
    struct PermissiveGlobal;

    impl Subscriber for PermissiveGlobal {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn register_callsite(
            &self,
            _metadata: &'static tracing::Metadata<'static>,
        ) -> tracing::subscriber::Interest {
            tracing::subscriber::Interest::sometimes()
        }

        fn max_level_hint(&self) -> Option<tracing::metadata::LevelFilter> {
            Some(tracing::metadata::LevelFilter::TRACE)
        }

        fn new_span(&self, _span: &Attributes<'_>) -> Id {
            Id::from_u64(0x1)
        }

        fn record(&self, _span: &Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

        fn event(&self, _event: &Event<'_>) {}

        fn enter(&self, _span: &Id) {}

        fn exit(&self, _span: &Id) {}
    }

    /// Install [`PermissiveGlobal`] once per process. A global default can
    /// only be set once; a later (or concurrent) `Err` means some
    /// permissive default is already in place.
    fn ensure_permissive_global() {
        static INSTALLED: OnceLock<()> = OnceLock::new();
        INSTALLED.get_or_init(|| {
            let _ = tracing::subscriber::set_global_default(PermissiveGlobal);
        });
    }

    struct CaptureSubscriber {
        next_id: AtomicU64,
    }

    #[derive(Default)]
    struct FieldVisitor(Vec<(String, String)>);

    impl Visit for FieldVisitor {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            self.0.push((field.name().to_owned(), format!("{value:?}")));
        }
    }

    fn format_diag(name: &str, fields: &[(String, String)]) -> String {
        let mut out = String::from(name);
        for (key, value) in fields {
            out.push(' ');
            out.push_str(key);
            out.push('=');
            out.push_str(value);
        }
        out
    }

    impl Subscriber for CaptureSubscriber {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }

        // Declare unconditional interest so cache rebuilds compute
        // `Interest::always` while this subscriber is registered (see the
        // comment in `install`).
        fn register_callsite(
            &self,
            _metadata: &'static tracing::Metadata<'static>,
        ) -> tracing::subscriber::Interest {
            tracing::subscriber::Interest::always()
        }

        fn max_level_hint(&self) -> Option<tracing::metadata::LevelFilter> {
            Some(tracing::metadata::LevelFilter::TRACE)
        }

        fn new_span(&self, span: &Attributes<'_>) -> Id {
            let mut visitor = FieldVisitor::default();
            span.record(&mut visitor);
            let text = format_diag(span.metadata().name(), &visitor.0);
            captured()
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .spans
                .push(text);
            Id::from_u64(self.next_id.fetch_add(1, Ordering::Relaxed) + 1)
        }

        fn record(&self, _span: &Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

        fn event(&self, event: &Event<'_>) {
            let mut visitor = FieldVisitor::default();
            event.record(&mut visitor);
            let text = format_diag(event.metadata().name(), &visitor.0);
            captured()
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .events
                .push(text);
        }

        fn enter(&self, _span: &Id) {}

        fn exit(&self, _span: &Id) {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CommandSpec;

    #[test]
    fn display_no_redaction_when_disabled() {
        let spec = CommandSpec::new("curl")
            .args(["--token", "secret123"])
            .redact(false);
        let displayed = display_command(&spec, &[]);
        assert!(displayed.contains("secret123"));
        assert!(!displayed.contains("***"));
    }

    #[test]
    fn display_redacts_when_enabled() {
        let spec = CommandSpec::new("curl")
            .args(["--token", "secret123", "https://example.com"])
            .redact(true);
        let displayed = display_command(&spec, &[]);
        assert!(displayed.contains("***"));
        assert!(!displayed.contains("secret123"));
        assert!(displayed.contains("https://example.com"));
    }

    #[test]
    fn display_shows_cwd() {
        let spec = CommandSpec::new("make").cwd("/project");
        let displayed = display_command(&spec, &[]);
        assert!(displayed.contains("(cwd: /project)"));
    }

    #[test]
    fn display_env_redacts_token() {
        let spec = CommandSpec::new("cmd")
            .env("API_TOKEN", "secret")
            .env("VERBOSE", "1");
        let env = display_env(&spec, &[]);
        assert_eq!(env[0].1, "***");
        assert_eq!(env[1].1, "1");
    }

    #[test]
    fn display_env_custom_keys() {
        let spec = CommandSpec::new("cmd").env("X_SPECIAL", "hidden");
        let env = display_env(&spec, &["SPECIAL"]);
        assert_eq!(env[0].1, "***");
    }

    /// 5.1: the log display redacts when the runner toggle forces it, even
    /// though `spec.redact` is false (its default).
    #[test]
    fn display_command_for_log_redacts_when_toggle_on() {
        let spec = CommandSpec::new("curl")
            .args(["--token", "secret123", "https://example.com"])
            .cwd("/srv");

        let displayed = display_command_for_log(&spec, true);
        assert!(displayed.contains("curl --token ***"), "{displayed}");
        assert!(!displayed.contains("secret123"), "{displayed}");
        assert!(displayed.contains("https://example.com"));
        assert!(displayed.contains("(cwd: /srv)"), "{displayed}");
    }

    /// 5.1: with the toggle off, the log display honors `spec.redact`; the
    /// historical behavior is preserved for the opt-out direction.
    #[test]
    fn display_command_for_log_honors_spec_when_toggle_off() {
        let raw = CommandSpec::new("curl").args(["--token", "secret123"]);
        assert!(
            display_command_for_log(&raw, false).contains("secret123"),
            "opt-out must restore the raw display"
        );

        let opted_in = CommandSpec::new("curl")
            .args(["--token", "secret123"])
            .redact(true);
        assert!(
            display_command_for_log(&opted_in, false).contains("***"),
            "spec.redact=true must still redact with the toggle off"
        );
    }

    /// 5.3: the env summary is sanitized (sensitive values `"***"`) and
    /// empty when the spec sets no explicit environment.
    #[test]
    fn display_env_summary_sanitizes_sensitive_values() {
        let spec = CommandSpec::new("cmd")
            .env("API_TOKEN", "env-secret")
            .env("PATH", "/usr/bin");

        assert_eq!(display_env_summary(&spec), "API_TOKEN=***, PATH=/usr/bin");
    }

    #[test]
    fn display_env_summary_empty_when_no_explicit_env() {
        assert_eq!(display_env_summary(&CommandSpec::new("cmd")), "");
    }

    /// 5.2: the shared span builder emits a `command` span carrying the
    /// program and the log-redacted display; the off switch produces a
    /// span with no metadata (a `Span::none`).
    #[test]
    fn command_execution_span_carries_program_and_redacted_display() {
        // A subscriber must be installed: without one the `info_span!`
        // callsite is disabled and the macro yields a `Span::none`.
        let cap = diag_capture::install();
        let spec = CommandSpec::new("curl").args(["--token", "secret123"]);

        let span = command_execution_span(&spec, true, true);
        assert!(span.metadata().is_some(), "span must exist when enabled");

        let spans = cap.spans();
        assert_eq!(spans.len(), 1, "spans: {spans:?}");
        assert!(
            spans[0].starts_with("command program=curl command=curl --token ***"),
            "span: {}",
            spans[0]
        );
        assert!(
            !spans[0].contains("secret123"),
            "span display must be redacted: {}",
            spans[0]
        );

        assert!(
            command_execution_span(&spec, false, true)
                .metadata()
                .is_none(),
            "log_commands=false must produce a disabled span"
        );
    }

    #[test]
    fn redacted_args_display_preserves_args_when_redact_disabled() {
        let spec = CommandSpec::new("curl").args(["--token", "secret"]);
        assert_eq!(redacted_args_display(&spec), "--token secret");
    }

    #[test]
    fn redacted_args_display_redacts_when_enabled() {
        let spec = CommandSpec::new("curl")
            .args(["--token", "secret"])
            .redact(true);
        let displayed = redacted_args_display(&spec);
        // Args only: callers store the program separately (and the
        // CommandFailed Display prints "{program} {args}"), so the
        // program must not be duplicated here.
        assert_eq!(displayed, "--token ***");
        assert!(!displayed.contains("secret"));
    }

    #[test]
    fn redacted_args_vec_preserves_args_when_redact_disabled() {
        let spec = CommandSpec::new("curl").args(["--token", "secret"]);
        assert_eq!(redacted_args_vec(&spec), vec!["--token", "secret"]);
    }

    #[test]
    fn redacted_args_vec_redacts_when_enabled() {
        let spec = CommandSpec::new("curl")
            .args(["--token", "secret", "url"])
            .redact(true);
        assert_eq!(redacted_args_vec(&spec), vec!["--token", "***", "url"]);
    }

    #[test]
    fn scrub_stderr_redacts_secret_arg_values_when_enabled() {
        let spec = CommandSpec::new("curl")
            .args(["--token", "hunter2"])
            .redact(true);
        let scrubbed = scrub_stderr(&spec, "auth failed for hunter2");
        assert!(!scrubbed.contains("hunter2"));
        assert!(scrubbed.contains("***"));
    }

    #[test]
    fn scrub_stderr_redacts_equals_form_secret() {
        let spec = CommandSpec::new("curl")
            .args(["--token=abc123"])
            .redact(true);
        let scrubbed = scrub_stderr(&spec, "rejected abc123");
        assert!(!scrubbed.contains("abc123"));
        assert!(scrubbed.contains("***"));
    }

    #[test]
    fn scrub_stderr_redacts_sensitive_env_values_when_enabled() {
        let spec = CommandSpec::new("cmd")
            .env("API_TOKEN", "env-secret")
            .redact(true);
        let scrubbed = scrub_stderr(&spec, "echoed env-secret here");
        assert!(!scrubbed.contains("env-secret"));
        assert!(scrubbed.contains("***"));
    }

    #[test]
    fn scrub_stderr_does_not_redact_when_redact_disabled() {
        let spec = CommandSpec::new("curl").args(["--token", "hunter2"]);
        // redact defaults to false, so the secret survives (only the length
        // cap applies).
        let scrubbed = scrub_stderr(&spec, "auth failed for hunter2");
        assert!(scrubbed.contains("hunter2"));
    }

    #[test]
    fn scrub_stderr_caps_oversized_output() {
        let spec = CommandSpec::new("cmd");
        let big = "x".repeat(STDERR_CAP_BYTES + 1000);
        let scrubbed = scrub_stderr(&spec, &big);
        assert!(scrubbed.len() < big.len());
        assert!(scrubbed.ends_with(STDERR_TRUNCATION_MARKER));
        // Never exceeds the cap by more than the marker length.
        assert!(scrubbed.len() <= STDERR_CAP_BYTES + STDERR_TRUNCATION_MARKER.len());
    }

    #[test]
    fn scrub_stderr_preserves_short_output() {
        let spec = CommandSpec::new("cmd");
        let stderr = "a short error";
        assert_eq!(scrub_stderr(&spec, stderr), stderr);
    }

    #[test]
    fn scrub_stderr_caps_on_char_boundary() {
        // A multi-byte sequence straddling the cap must not panic and must
        // produce valid UTF-8.
        let spec = CommandSpec::new("cmd");
        let mut stderr = String::from("x").repeat(STDERR_CAP_BYTES - 1);
        stderr.push('🦀'); // 4-byte char starting at the cap boundary
        stderr.push_str("tail");
        let scrubbed = scrub_stderr(&spec, &stderr);
        assert!(scrubbed.ends_with(STDERR_TRUNCATION_MARKER));
    }

    /// A `WireGuard` private key is a 32-byte Base64 value (44 chars incl. padding).
    /// This is a synthetic test value, never used for anything secure.
    const WG_TEST_PRIVATE_KEY: &str = "yAnz5TF+lXXJte14tji3zsMNmPaKj7jMEumQzxRjZn4=";

    #[test]
    fn scrub_stderr_redacts_private_key_embedded_in_stdin_config_blob() {
        // Mirrors `wg setconf wg0 /dev/stdin` with a config carrying a private
        // key (toride-wireguard/src/client.rs `setconf_spec`). The spec is
        // built `redact(true)`, promising the secret is scrubbed from errors.
        let config =
            format!("[Interface]\nPrivateKey = {WG_TEST_PRIVATE_KEY}\nListenPort = 51820\n");
        let spec = CommandSpec::new("wg")
            .args(["setconf", "wg0", "/dev/stdin"])
            .stdin(config)
            .redact(true);

        // `wg` echoing the offending line to stderr on failure; the exact
        // leak vector described in wireguard-tools' config parser.
        let stderr = format!("Line unrecognized: 'PrivateKey = {WG_TEST_PRIVATE_KEY}'\n");

        let scrubbed = scrub_stderr(&spec, &stderr);
        // Non-vacuous: the secret VALUE itself must be gone from the output.
        assert!(
            !scrubbed.contains(WG_TEST_PRIVATE_KEY),
            "private key leaked into scrubbed stderr: {scrubbed}"
        );
        // And replaced with the redaction marker.
        assert!(scrubbed.contains("***"));
        // Non-secret content survives.
        assert!(scrubbed.contains("Line unrecognized"));
    }

    #[test]
    fn scrub_stderr_redacts_raw_single_token_stdin_pubkey_case() {
        // Mirrors `wg pubkey` with the private key piped via stdin
        // (toride-wireguard/src/key.rs `derive_public_key_with`). stdin is a
        // single token with no newline / `=`; the whole payload is the secret.
        let spec = CommandSpec::new("wg")
            .arg("pubkey")
            .stdin(WG_TEST_PRIVATE_KEY)
            .redact(true);

        // A hypothetical stderr that echoes the piped key back.
        let stderr = format!("invalid key: {WG_TEST_PRIVATE_KEY}");

        let scrubbed = scrub_stderr(&spec, &stderr);
        assert!(
            !scrubbed.contains(WG_TEST_PRIVATE_KEY),
            "private key leaked into scrubbed stderr: {scrubbed}"
        );
        assert!(scrubbed.contains("***"));
    }

    #[test]
    fn scrub_stderr_redacts_single_token_stdin_with_trailing_newline() {
        // Regression: a caller piping `echo <key>` (or any single secret with a
        // trailing newline) must still be scrubbed. The single-token branch
        // counts non-empty lines rather than rejecting any '\n', so a lone
        // secret line followed by a newline is still recognized as the secret.
        let stdin = format!("{WG_TEST_PRIVATE_KEY}\n");
        let spec = CommandSpec::new("wg")
            .arg("pubkey")
            .stdin(stdin)
            .redact(true);

        let stderr = format!("invalid key: {WG_TEST_PRIVATE_KEY}");
        let scrubbed = scrub_stderr(&spec, &stderr);
        assert!(
            !scrubbed.contains(WG_TEST_PRIVATE_KEY),
            "private key (trailing-newline stdin) leaked into scrubbed stderr: {scrubbed}"
        );
        assert!(scrubbed.contains("***"));
    }

    #[test]
    fn scrub_stderr_redacts_multiple_secret_assignments_in_stdin() {
        // A config blob carrying more than one secret-bearing line: the
        // PresharedKey is also sensitive and must be scrubbed independently.
        let psk = "SyntaxMPHJq1+DSEyFjQEZcsTQnMkk5dMtHOdPzTQw2c=";
        let config = format!(
            "[Interface]\nPrivateKey = {WG_TEST_PRIVATE_KEY}\n\
             [Peer]\nPresharedKey = {psk}\nAllowedIPs = 10.0.0.2/32\n"
        );
        let spec = CommandSpec::new("wg")
            .args(["syncconf", "wg0", "/dev/stdin"])
            .stdin(config)
            .redact(true);

        let stderr = format!("Line unrecognized: 'PresharedKey = {psk}'\n");

        let scrubbed = scrub_stderr(&spec, &stderr);
        assert!(!scrubbed.contains(psk), "preshared key leaked: {scrubbed}");
        assert!(
            !scrubbed.contains(WG_TEST_PRIVATE_KEY),
            "private key leaked: {scrubbed}"
        );
        assert!(scrubbed.contains("***"));
    }

    /// foundations-5: a payload piped via `stdin_bytes` is the documented
    /// carrier for non-UTF-8 data and must be scrubbed from captured output
    /// exactly like `stdin`, not silently skipped.
    #[test]
    fn redact_output_scrubs_stdin_bytes_payloads() {
        let config = format!("[Interface]\nPrivateKey = {WG_TEST_PRIVATE_KEY}\n");
        let spec = CommandSpec::new("wg")
            .args(["setconf", "wg0", "/dev/stdin"])
            .stdin_bytes(config.as_bytes().to_vec())
            .redact(true);

        let stderr = format!("Line unrecognized: 'PrivateKey = {WG_TEST_PRIVATE_KEY}'\n");
        let scrubbed = redact_output(&spec, &stderr);
        assert!(
            !scrubbed.contains(WG_TEST_PRIVATE_KEY),
            "stdin_bytes private key leaked: {scrubbed}"
        );
        assert!(scrubbed.contains("***"));

        let raw_token_spec = CommandSpec::new("wg")
            .arg("pubkey")
            .stdin_bytes(WG_TEST_PRIVATE_KEY.as_bytes().to_vec())
            .redact(true);
        let echoed = format!("invalid key: {WG_TEST_PRIVATE_KEY}");
        let scrubbed = redact_output(&raw_token_spec, &echoed);
        assert!(
            !scrubbed.contains(WG_TEST_PRIVATE_KEY),
            "single-token stdin_bytes secret leaked: {scrubbed}"
        );
    }

    /// `stdin_bytes` wins over `stdin` for what the child reads; the scrub
    /// must follow the same precedence, collecting only the effective
    /// payload.
    #[test]
    fn redact_output_scrubs_the_effective_stdin_payload() {
        let spec = CommandSpec::new("wg")
            .arg("pubkey")
            .stdin("not-the-secret-payload-value")
            .stdin_bytes(WG_TEST_PRIVATE_KEY.as_bytes().to_vec())
            .redact(true);

        let stderr = format!("invalid key: {WG_TEST_PRIVATE_KEY}");
        let scrubbed = redact_output(&spec, &stderr);
        assert!(
            !scrubbed.contains(WG_TEST_PRIVATE_KEY),
            "the effective (winning) payload must be scrubbed: {scrubbed}"
        );
    }

    /// foundations-6: a spec-level `redact_flags` entry must hide the value
    /// in argv display AND scrub it from free-form output, sharing one list
    /// with the default flags.
    #[test]
    fn spec_redact_flags_apply_to_display_and_value_scrub() {
        let spec = CommandSpec::new("restic")
            .args([
                "--repo",
                "s3:https://backups.example",
                "--restic-token",
                "shhh-super-secret-token",
            ])
            .redact(true)
            .redact_flag("--restic-token");

        let displayed = display_command(&spec, &[]);
        assert!(
            displayed.contains("--restic-token ***"),
            "display must redact the custom flag value: {displayed}"
        );
        assert!(!displayed.contains("shhh-super-secret-token"));

        let vec = redacted_args_vec(&spec);
        assert_eq!(vec[3], "***", "redacted_args_vec: {vec:?}");

        let scrubbed = redact_output(&spec, "restic: rejected shhh-super-secret-token");
        assert!(
            !scrubbed.contains("shhh-super-secret-token"),
            "custom flag value must be scrubbed from output: {scrubbed}"
        );
        assert!(scrubbed.contains("***"));
    }

    /// The `--flag=value` form of a spec-level redact flag is redacted and
    /// scrubbed too.
    #[test]
    fn spec_redact_flags_cover_the_equals_form() {
        let spec = CommandSpec::new("tool")
            .args(["--client-secret=abc123def456"])
            .redact(true)
            .redact_flag("--client-secret");

        let displayed = display_command(&spec, &[]);
        assert!(displayed.contains("--client-secret=***"), "{displayed}");
        assert!(!displayed.contains("abc123def456"));

        let scrubbed = redact_output(&spec, "oauth denied abc123def456");
        assert!(!scrubbed.contains("abc123def456"), "{scrubbed}");
    }

    #[test]
    fn scrub_stderr_leaves_stdin_secret_when_redact_disabled() {
        // redact=false MUST preserve prior behavior: no stdin scrubbing.
        let config = format!("[Interface]\nPrivateKey = {WG_TEST_PRIVATE_KEY}\n");
        let spec = CommandSpec::new("wg")
            .args(["setconf", "wg0", "/dev/stdin"])
            .stdin(config);
        let stderr = format!("echoed {WG_TEST_PRIVATE_KEY}");
        let scrubbed = scrub_stderr(&spec, &stderr);
        assert!(
            scrubbed.contains(WG_TEST_PRIVATE_KEY),
            "redact=false must not scrub stdin: {scrubbed}"
        );
    }

    #[test]
    fn scrub_stderr_does_not_redact_non_secret_stdin_assignment() {
        // A non-secret `=` assignment (e.g. `ListenPort`) must not be scrubbed
        // even when redact is on, keeping the scrub targeted.
        let config = String::from("[Interface]\nListenPort = 51820\n");
        let spec = CommandSpec::new("wg")
            .args(["setconf", "wg0", "/dev/stdin"])
            .stdin(config)
            .redact(true);
        let stderr = "Line unrecognized: 'ListenPort = 51820'\n";
        let scrubbed = scrub_stderr(&spec, stderr);
        assert!(scrubbed.contains("51820"));
        assert!(!scrubbed.contains("***"));
    }

    /// The `"GH_"` env pattern must catch gh-CLI token vars without
    /// over-redacting benign names that merely contain the letters "GH".
    #[test]
    fn display_env_redacts_gh_token_not_benign_highlight() {
        let spec = CommandSpec::new("cmd")
            .env("GH_TOKEN", "ghp_secret")
            .env("HIGHLIGHT_COLOR", "yellow")
            .env("WEIGHT_LIMIT", "100");
        let env = display_env(&spec, &[]);
        let by_key: std::collections::HashMap<&str, &str> =
            env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        assert_eq!(by_key["GH_TOKEN"], "***", "GH_TOKEN must be redacted");
        assert_eq!(
            by_key["HIGHLIGHT_COLOR"], "yellow",
            "HIGHLIGHT must NOT be over-redacted by the bare GH substring"
        );
        assert_eq!(
            by_key["WEIGHT_LIMIT"], "100",
            "WEIGHT must NOT be over-redacted"
        );
    }

    /// A trivially short secret value (1-2 chars) is position-redacted in argv
    /// but NOT substring-scrubbed from the free-form stream; otherwise a
    /// 1-char token would redact every occurrence of that char and mangle the
    /// output. Real-length secrets are still scrubbed.
    #[test]
    fn redact_output_skips_trivially_short_secret_substring() {
        let spec_short = CommandSpec::new("cmd").args(["--token", "a"]).redact(true);
        let scrubbed = redact_output(&spec_short, "auth failed at api endpoint");
        assert!(
            scrubbed.contains('a'),
            "1-char secret must not substring-mangle benign output: {scrubbed}"
        );

        let spec_real = CommandSpec::new("cmd")
            .args(["--token", "auth"])
            .redact(true);
        let scrubbed_real = redact_output(&spec_real, "auth failed at api endpoint");
        assert!(
            !scrubbed_real.contains("auth"),
            "normal-length secret must be scrubbed: {scrubbed_real}"
        );
        assert!(scrubbed_real.contains("***"));
    }

    #[test]
    fn scrub_stderr_redacts_single_line_base64_secret_with_double_padding() {
        // Regression: a raw single-line Base64 secret ending in "==" must
        // not be mistaken for a "<name> = <value>" assignment. Both a short
        // token and a realistic 16-byte key (24 chars incl. "==" padding).
        for secret in ["dGVzdA==", "MDEyMzQ1Njc4OWFiY2RlZg=="] {
            let spec = CommandSpec::new("wg")
                .arg("pubkey")
                .stdin(secret)
                .redact(true);
            let stderr = format!("invalid key: {secret}");
            let scrubbed = scrub_stderr(&spec, &stderr);
            assert!(
                !scrubbed.contains(secret),
                "base64 secret {secret} leaked: {scrubbed}"
            );
            assert!(scrubbed.contains("***"), "scrubbed: {scrubbed}");
        }
    }

    #[test]
    fn scrub_stderr_redacts_single_line_password_containing_equals() {
        let secret = "p@ss=w0rd!secret";
        let spec = CommandSpec::new("tool")
            .arg("login")
            .stdin(secret)
            .redact(true);
        let scrubbed = scrub_stderr(&spec, &format!("rejected password {secret}"));
        assert!(
            !scrubbed.contains(secret),
            "password containing '=' leaked: {scrubbed}"
        );
        assert!(scrubbed.contains("***"));
    }

    #[test]
    fn scrub_stderr_redacts_base64_secret_with_key_in_prefix_and_padding() {
        // The prefix before the first '=' coincidentally contains KEY and
        // the remainder after that split is just "=" (length 1). That must
        // not suppress collecting the full single-line token.
        let secret = "abcKEYdefgh12345==";
        let spec = CommandSpec::new("wg")
            .arg("pubkey")
            .stdin(secret)
            .redact(true);
        let scrubbed = scrub_stderr(&spec, &format!("invalid key: {secret}"));
        assert!(
            !scrubbed.contains(secret),
            "KEY-prefixed base64 secret leaked: {scrubbed}"
        );
        assert!(scrubbed.contains("***"));
    }

    #[test]
    fn scrub_stderr_wireguard_multiline_scrubs_secrets_not_non_secrets() {
        let psk = "SyntaxMPHJq1+DSEyFjQEZcsTQnMkk5dMtHOdPzTQw2c=";
        let config = format!(
            "[Interface]\nPrivateKey = {WG_TEST_PRIVATE_KEY}\nAddress = 10.8.0.2/32\nListenPort = 51820\n[Peer]\nPresharedKey = {psk}\nAllowedIPs = 10.0.0.2/32\n"
        );
        let spec = CommandSpec::new("wg")
            .args(["setconf", "wg0", "/dev/stdin"])
            .stdin(config)
            .redact(true);
        let stderr = format!(
            "PrivateKey = {WG_TEST_PRIVATE_KEY} PresharedKey = {psk} Address = 10.8.0.2/32 ListenPort = 51820 AllowedIPs = 10.0.0.2/32"
        );
        let scrubbed = scrub_stderr(&spec, &stderr);
        assert!(!scrubbed.contains(WG_TEST_PRIVATE_KEY), "{scrubbed}");
        assert!(!scrubbed.contains(psk), "{scrubbed}");
        assert!(
            scrubbed.contains("10.8.0.2/32"),
            "Address must not be scrubbed: {scrubbed}"
        );
        assert!(
            scrubbed.contains("51820"),
            "ListenPort must not be scrubbed: {scrubbed}"
        );
        assert!(
            scrubbed.contains("10.0.0.2/32"),
            "AllowedIPs must not be scrubbed: {scrubbed}"
        );
    }

    #[test]
    fn attached_short_flags_redacted_in_display_and_scrubbed_from_output() {
        let spec = CommandSpec::new("ssh-keygen")
            .args(["-Nnewpassphrase", "-Poldpass"])
            .redact(true);
        let displayed = display_command(&spec, &[]);
        assert!(displayed.contains("-N***"), "{displayed}");
        assert!(displayed.contains("-P***"), "{displayed}");
        assert!(!displayed.contains("newpassphrase"), "{displayed}");
        assert!(!displayed.contains("oldpass"), "{displayed}");

        let scrubbed = redact_output(&spec, "failed newpassphrase / oldpass");
        assert!(!scrubbed.contains("newpassphrase"), "{scrubbed}");
        assert!(!scrubbed.contains("oldpass"), "{scrubbed}");
        assert!(scrubbed.contains("***"), "{scrubbed}");
    }

    #[test]
    fn custom_attached_short_flag_redacted_in_display_and_scrubbed() {
        let spec = CommandSpec::new("tool")
            .args(["-Kmysecretvalue"])
            .redact(true)
            .redact_flag("-K");
        let displayed = display_command(&spec, &[]);
        assert!(displayed.contains("-K***"), "{displayed}");
        assert!(!displayed.contains("mysecretvalue"), "{displayed}");

        let scrubbed = redact_output(&spec, "echoed mysecretvalue here");
        assert!(!scrubbed.contains("mysecretvalue"), "{scrubbed}");
        assert!(scrubbed.contains("***"), "{scrubbed}");
    }

    /// The runners' ownership-taking scrub must agree with the public
    /// [`scrub_output`]: unchanged output when redaction is off, scrubbed
    /// values when it is on.
    #[test]
    fn scrub_output_owned_matches_scrub_output() {
        let clean = CommandSpec::new("cmd").args(["--token", "hunter2"]);
        let output = CommandOutput::new("plain out".to_owned(), "plain err".to_owned(), Some(0));
        let owned = scrub_output_owned(&clean, output.clone());
        assert_eq!(owned.stdout, "plain out", "no scrubbing when redact is off");
        assert_eq!(owned.stderr, "plain err");
        assert_eq!(owned.exit_code, Some(0));
        assert!(owned.success);

        let redacting = clean.redact(true);
        let secret_output =
            CommandOutput::new("token hunter2 here".to_owned(), String::new(), Some(0));
        let owned = scrub_output_owned(&redacting, secret_output.clone());
        let borrowed = scrub_output(&redacting, &secret_output);
        assert_eq!(owned.stdout, borrowed.stdout, "scrubbed text must match");
        assert!(!owned.stdout.contains("hunter2"), "{}", owned.stdout);
        assert_eq!(owned.exit_code, Some(0));
    }
}
