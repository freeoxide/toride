//! Real async command execution via `tokio::process`.
//!
//! [`TokioRunner`] is the async production implementation of
//! [`AsyncRunner`]. It spawns subprocesses via
//! `tokio::process::Command`, captures stdout/stderr, and respects timeouts
//! without blocking runtime worker threads.
//!
//! # Timeout and child process cleanup
//!
//! When a timeout expires, `TokioRunner` kills the direct child process and
//! waits for it to terminate. Process-group termination (killing the entire
//! process tree) is not yet supported and may be added later if domain
//! commands require it.
//!
//! # Cancellation
//!
//! If the future returned by [`AsyncRunner::run`] is dropped (cancelled) before
//! completion, the `tokio::process::Child` handle is also dropped. Tokio will
//! send `SIGKILL` to the child when the handle is dropped, preventing orphaned
//! processes. However, this is a best-effort guarantee: only the direct child
//! is tracked, not the entire process tree. For whole-tree cleanup,
//! process-group support should be added later.
//!
//! Stdout and stderr reader tasks (if any) are joined or aborted during normal
//! completion. On timeout, the child is killed before pipe readers are dropped,
//! ensuring no dangling I/O.

use std::ffi::OsStr;
use std::time::Duration;

use async_trait::async_trait;
use tracing::Instrument as _;

use crate::async_runner::AsyncRunner;
use crate::error::{Error, Result};
use crate::output::CommandOutput;
use crate::policy::EnvPrecedence;
use crate::policy::{env_key_matches, platform_env_preserved_for_clean_env, prepare_program};
use crate::spec::CommandSpec;

/// Default command timeout in seconds when none is specified.
const DEFAULT_TIMEOUT_SECS: u64 = 60;

/// Bounded budget for the post-drain reap wait in the cap-aware path.
///
/// After both pipes reach EOF under the cap but the child has not yet exited
/// (the `Drained` outcome), this bounds how long we wait for the child's exit
/// status before killing it. A child that closes its pipes early but lingers
/// (ignoring signals or stuck in uninterruptible sleep) would otherwise hang
/// the runner indefinitely.
const POST_DRAIN_REAP_TIMEOUT: Duration = Duration::from_secs(30);

/// An [`AsyncRunner`] implementation that executes commands via `tokio::process`.
///
/// # Examples
///
/// ```rust,ignore
/// use toride_runner::{CommandSpec, tokio_runner::TokioRunner, AsyncRunner};
///
/// #[tokio::main]
/// async fn main() {
///     let runner = TokioRunner;
///     let spec = CommandSpec::new("echo").arg("hello");
///     let output = runner.run(&spec).await.unwrap();
///     assert!(output.success);
///     assert_eq!(output.stdout_trimmed(), "hello");
/// }
/// ```
/// `TokioRunner` is a stateless unit struct, so it is `Clone`/`Default`
/// (matching `DuctRunner`, the configured sibling
/// [`ConfiguredTokioRunner`], and the test `FakeRunner`, feature `fake`).
/// This lets a single shared runner be handed to several owning subsystems
/// via `Clone`.
#[derive(Debug, Clone, Default)]
pub struct TokioRunner;

/// Runtime policy for [`TokioRunner`] command execution.
///
/// The async sibling of `DuctRunnerOptions`: these are runner defaults, and a
/// timeout set directly on [`CommandSpec::timeout`] still wins for that
/// individual command. The unit [`TokioRunner`] runs with
/// [`TokioRunnerOptions::default`]; use [`TokioRunner::builder`] or
/// [`TokioRunner::with_options`] to change the defaults.
#[derive(Debug, Clone)]
pub struct TokioRunnerOptions {
    /// Timeout applied when [`CommandSpec::timeout`] is absent.
    ///
    /// `None` means commands without an explicit timeout can run until they
    /// exit naturally.
    pub default_timeout: Option<Duration>,
    /// Whether command diagnostics are emitted: the completion debug event
    /// and the execution span. `false` makes the runner silent.
    pub log_commands: bool,
    /// Whether runner log lines redact sensitive flag values (default
    /// `true`).
    ///
    /// With this on, every log display of the command is redacted even for
    /// specs that did not set [`CommandSpec::redact`]: logs are human
    /// diagnostics, and over-redaction there is the safe failure direction.
    /// Error variants are not affected: they keep honoring `spec.redact`
    /// alone. Set `false` to restore the raw log display for debugging
    /// trusted commands.
    pub redact_logs: bool,
}

impl Default for TokioRunnerOptions {
    fn default() -> Self {
        Self {
            default_timeout: Some(Duration::from_secs(DEFAULT_TIMEOUT_SECS)),
            log_commands: true,
            redact_logs: true,
        }
    }
}

/// Builder for configured Tokio-backed runners.
#[derive(Debug, Clone)]
pub struct TokioRunnerBuilder {
    options: TokioRunnerOptions,
}

impl TokioRunnerBuilder {
    /// Set the fallback timeout for specs that do not define one.
    pub fn default_timeout(mut self, timeout: Duration) -> Self {
        self.options.default_timeout = Some(timeout);
        self
    }

    /// Disable the fallback timeout for specs that do not define one.
    pub fn no_default_timeout(mut self) -> Self {
        self.options.default_timeout = None;
        self
    }

    /// Enable or disable completion debug logs.
    pub fn log_commands(mut self, enabled: bool) -> Self {
        self.options.log_commands = enabled;
        self
    }

    /// Enable or disable redaction of runner log lines.
    pub fn redact_logs(mut self, enabled: bool) -> Self {
        self.options.redact_logs = enabled;
        self
    }

    /// Build a configured Tokio runner.
    pub fn build(self) -> ConfiguredTokioRunner {
        ConfiguredTokioRunner {
            options: self.options,
        }
    }
}

/// A Tokio-backed runner with explicit execution options.
///
/// Produced by [`TokioRunner::builder`] or [`TokioRunner::with_options`];
/// the async sibling of `ConfiguredDuctRunner`. The options apply to the
/// captured-output path and, behind the `stream` feature, to the streaming
/// path.
#[derive(Debug, Clone)]
pub struct ConfiguredTokioRunner {
    options: TokioRunnerOptions,
}

impl ConfiguredTokioRunner {
    /// Return this runner's execution options.
    #[must_use]
    pub fn options(&self) -> &TokioRunnerOptions {
        &self.options
    }
}

#[async_trait]
impl AsyncRunner for ConfiguredTokioRunner {
    async fn run(&self, spec: &CommandSpec) -> Result<CommandOutput> {
        run_tokio_with_options(spec, &self.options).await
    }
}

#[cfg(feature = "stream")]
#[async_trait]
impl AsyncStreamingRunner for ConfiguredTokioRunner {
    async fn run_streaming(
        &self,
        spec: &CommandSpec,
        sink: &mut dyn CommandEventSink,
    ) -> Result<CommandOutput> {
        let span = crate::display::command_execution_span(
            spec,
            self.options.log_commands,
            self.options.redact_logs,
        );
        let output = run_streaming_command(spec, sink, self.options.default_timeout)
            .instrument(span)
            .await?;
        // The emitted chunks/lines are already scrubbed inline; scrub the
        // final aggregate too for parity with the non-streaming run path.
        Ok(crate::display::scrub_output_owned(spec, output))
    }
}

impl TokioRunner {
    /// Start building a configured Tokio runner.
    pub fn builder() -> TokioRunnerBuilder {
        TokioRunnerBuilder {
            options: TokioRunnerOptions::default(),
        }
    }

    /// Create a configured Tokio runner from explicit options.
    pub fn with_options(options: TokioRunnerOptions) -> ConfiguredTokioRunner {
        ConfiguredTokioRunner { options }
    }
}

#[async_trait]
impl AsyncRunner for TokioRunner {
    async fn run(&self, spec: &CommandSpec) -> Result<CommandOutput> {
        run_tokio_with_options(spec, &TokioRunnerOptions::default()).await
    }
}

/// Execute `spec` under the runner-level policy in `options`.
///
/// Both the unit [`TokioRunner`] (default options) and
/// [`ConfiguredTokioRunner`] route through here, so they differ only in the
/// options they pass.
async fn run_tokio_with_options(
    spec: &CommandSpec,
    options: &TokioRunnerOptions,
) -> Result<CommandOutput> {
    let timeout = spec.effective_timeout(options.default_timeout);

    let span =
        crate::display::command_execution_span(spec, options.log_commands, options.redact_logs);

    // Box::pin keeps the future off the caller's stack (these async fns are
    // large state machines); see clippy::large_futures.
    let output = Box::pin(run_tokio_command(spec, timeout, options))
        .instrument(span)
        .await?;
    Ok(crate::display::scrub_output_owned(spec, output))
}

async fn run_tokio_command(
    spec: &CommandSpec,
    timeout: Option<Duration>,
    options: &TokioRunnerOptions,
) -> Result<CommandOutput> {
    // OutputMode::Stream is only honored by the streaming runner
    // (`run_streaming`); the captured-output path rejects it, matching
    // DuctRunner's behavior.
    if spec.output_mode == crate::OutputMode::Stream {
        return Err(Error::Other(
            "OutputMode::Stream is not supported by TokioRunner::run; use run_streaming instead"
                .to_owned(),
        ));
    }

    let program = prepare_program(spec)?;

    // Inherit mode does not capture, so the cap is ignored there (mirrors
    // DuctRunner); dispatch before the unlimited `read_to_end` drain, which
    // could not trip the cap mid-stream.
    if spec.output_mode == crate::OutputMode::Capture
        && let Some(cap) = spec.effective_output_limit()
    {
        return Box::pin(run_tokio_limited(
            spec,
            timeout,
            cap,
            program.as_os_str(),
            options,
        ))
        .await;
    }

    let mut cmd = build_tokio_command(spec, program.as_os_str());

    // Spawn the child process.
    let mut child = cmd.spawn().map_err(|e| Error::SpawnFailed {
        program: spec.program.clone(),
        detail: e.to_string(),
    })?;

    // The pipes are owned separately from `&mut child`, so the reads below
    // do not alias the borrow that `child.wait()` needs.
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    // Both pipes must drain *while* waiting: reading only after `wait()`
    // returns deadlocks on a child that fills the ~64 KB pipe buffer and
    // blocks on write.
    let run = async {
        write_stdin(&mut child, spec).await?;

        let (stdout_bytes, stderr_bytes, status) = tokio::join!(
            read_pipe_to_end(stdout_pipe, &spec.program, "stdout"),
            read_pipe_to_end(stderr_pipe, &spec.program, "stderr"),
            child.wait()
        );
        let status = status.map_err(|e| Error::WaitFailed {
            program: spec.program.clone(),
            detail: e.to_string(),
        })?;
        let exit_code = status.code();

        let stdout = crate::output::decode_lossy(stdout_bytes);
        let stderr = crate::output::decode_lossy(stderr_bytes);
        Ok::<CommandOutput, Error>(CommandOutput::new(stdout, stderr, exit_code))
    };

    // A `None` timeout (runner configured with `no_default_timeout` and a
    // spec without its own) runs unbounded: no timeout wrapper at all.
    let result = match timeout {
        Some(timeout) => {
            // The future borrowing `child` is dropped when this `await`
            // resolves, so the `else` branch below may kill and reap it.
            let timed = tokio::time::timeout(timeout, run).await;
            let Ok(result) = timed else {
                // The inner future (and its `&mut child` borrow) has been
                // dropped, so the child can be killed and reaped here.
                let _ = child.kill().await;
                // Wait for the child to terminate so we don't leave zombies.
                let _ = child.wait().await;

                tracing::warn!(
                    program = %spec.program,
                    timeout_secs = timeout.as_secs(),
                    "async command timed out, child killed"
                );

                return Err(Error::CommandTimeout {
                    program: spec.program.clone(),
                    args: crate::display::redacted_args_vec(spec),
                    timeout,
                });
            };
            result
        }
        None => run.await,
    };

    match result {
        Ok(output) => {
            if options.log_commands {
                log_command_completion(spec, options, output.exit_code);
            }
            Ok(output)
        }
        Err(e) => Err(e),
    }
}

/// Drain a child stdout or stderr pipe to EOF, logging read errors instead of
/// silently discarding them.
async fn read_pipe_to_end<R: tokio::io::AsyncRead + Unpin>(
    pipe: Option<R>,
    program: &str,
    stream: &str,
) -> Vec<u8> {
    use tokio::io::AsyncReadExt;

    match pipe {
        Some(mut pipe) => {
            let mut buf = Vec::new();
            if let Err(e) = pipe.read_to_end(&mut buf).await {
                tracing::warn!(
                    program = %program,
                    stream,
                    error = %e,
                    "failed to read child pipe"
                );
            }
            buf
        }
        None => Vec::new(),
    }
}

/// Emit the completion debug event for a finished command.
///
/// The event carries the log-redacted display plus, when the spec sets
/// explicit environment variables, the sanitized env summary: sensitive
/// values are `"***"` there regardless of `spec.redact`, so a runtime env
/// summary never leaks a secret.
fn log_command_completion(
    spec: &CommandSpec,
    options: &TokioRunnerOptions,
    exit_code: Option<i32>,
) {
    let displayed = crate::display::display_command_for_log(spec, options.redact_logs);
    let env = crate::display::display_env_summary(spec);
    if env.is_empty() {
        tracing::debug!(
            command = %displayed,
            program = %spec.program,
            exit_code = ?exit_code,
            "async command completed"
        );
    } else {
        tracing::debug!(
            command = %displayed,
            program = %spec.program,
            exit_code = ?exit_code,
            env = %env,
            "async command completed"
        );
    }
}

fn build_tokio_command(spec: &CommandSpec, program: &OsStr) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(&spec.args)
        // Ensure the child is SIGKILLed when the `Child` handle is dropped
        // (e.g. on future cancellation), so the documented kill-on-drop
        // guarantee actually holds regardless of how the future is polled.
        .kill_on_drop(true);

    // Capture pipes both streams for draining below; Inherit leaves them on
    // the parent and the drain returns empty strings with the real exit code.
    // Stream is rejected upstream (the streaming runner's domain).
    let piped = matches!(
        spec.output_mode,
        crate::OutputMode::Capture | crate::OutputMode::Stream
    );
    if piped {
        cmd.stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
    } else {
        cmd.stdout(std::process::Stdio::inherit())
            .stderr(std::process::Stdio::inherit());
    }

    if let Some(ref cwd) = spec.cwd {
        cmd.current_dir(cwd);
    }

    apply_env_policy(&mut cmd, spec);

    if spec.effective_stdin_bytes().is_some() {
        cmd.stdin(std::process::Stdio::piped());
    } else if spec.stdin_null {
        // Same wiring as DuctRunner: a null-stdin spec must not inherit the
        // parent's stdin, or a stdin-reading child blocks on (or consumes)
        // the parent's terminal instead of seeing EOF.
        cmd.stdin(std::process::Stdio::null());
    }

    cmd
}

/// Write the spec's stdin data to the child, mapping write failures to
/// `Error::StdinFailed`. On a write failure the child is killed and reaped so
/// no orphaned process is left behind. Shared by the unlimited, limited, and
/// streaming paths.
async fn write_stdin(child: &mut tokio::process::Child, spec: &CommandSpec) -> Result<()> {
    if let Some(payload) = spec.effective_stdin_bytes() {
        use tokio::io::AsyncWriteExt;
        if let Some(mut stdin_handle) = child.stdin.take() {
            if let Err(e) = stdin_handle.write_all(payload).await {
                // A failed write can leave the child still running. Kill and
                // reap it so we never leak an orphan, then surface StdinFailed.
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err(Error::StdinFailed {
                    program: spec.program.clone(),
                    detail: e.to_string(),
                });
            }
            // Close stdin to signal EOF.
            drop(stdin_handle);
        }
    }
    Ok(())
}

/// Size of each bounded read in the cap-aware Tokio path.
const TOKIO_CAP_READ_BUF: usize = 8 * 1024;

#[allow(clippy::too_many_lines)]
async fn run_tokio_limited(
    spec: &CommandSpec,
    timeout: Option<Duration>,
    cap: usize,
    program: &OsStr,
    options: &TokioRunnerOptions,
) -> Result<CommandOutput> {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncReadExt;

    let mut cmd = build_tokio_command(spec, program);
    let mut child = cmd.spawn().map_err(|e| Error::SpawnFailed {
        program: spec.program.clone(),
        detail: e.to_string(),
    })?;
    let counter = Arc::new(AtomicUsize::new(0));

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    // Done streams become `std::future::pending` so the `select!` focuses on
    // the remaining one; `Breach` is the synchronous signal raced against
    // `child.wait()` and the outer timeout below.
    let drain = async {
        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        let mut stdout_pipe = stdout_pipe;
        let mut stderr_pipe = stderr_pipe;
        let mut sbuf = [0u8; TOKIO_CAP_READ_BUF];
        let mut ebuf = [0u8; TOKIO_CAP_READ_BUF];

        loop {
            if stdout_pipe.is_none() && stderr_pipe.is_none() {
                return DrainOutcome::Done((stdout_buf, stderr_buf));
            }

            let mut stdout_read = Box::pin(async {
                match stdout_pipe.as_mut() {
                    Some(pipe) => pipe.read(&mut sbuf).await,
                    None => std::future::pending().await,
                }
            });
            let mut stderr_read = Box::pin(async {
                match stderr_pipe.as_mut() {
                    Some(pipe) => pipe.read(&mut ebuf).await,
                    None => std::future::pending().await,
                }
            });

            tokio::select! {
                n = &mut stdout_read => {
                    match n {
                        Ok(0) | Err(_) => { stdout_pipe = None; }
                        Ok(n) => {
                            let prev = counter.fetch_add(n, Ordering::AcqRel);
                            if prev.saturating_add(n) > cap {
                                return DrainOutcome::Breach;
                            }
                            stdout_buf.extend_from_slice(&sbuf[..n]);
                        }
                    }
                }
                n = &mut stderr_read => {
                    match n {
                        Ok(0) | Err(_) => { stderr_pipe = None; }
                        Ok(n) => {
                            let prev = counter.fetch_add(n, Ordering::AcqRel);
                            if prev.saturating_add(n) > cap {
                                return DrainOutcome::Breach;
                            }
                            stderr_buf.extend_from_slice(&ebuf[..n]);
                        }
                    }
                }
            }
        }
    };

    // Race the drain against the child exiting, bounded by the outer timeout.
    // Whichever fires first wins: breach or timeout kill+reap, a finished
    // drain waits for the child's status.
    let race = async {
        if let Err(e) = write_stdin(&mut child, spec).await {
            return RaceOutcome::StdinFailed(e);
        }
        let mut drain = Box::pin(drain);
        let mut wait = Box::pin(child.wait());
        // Both arms resolve the race on their own, so a single `select!`
        // suffices (a loop would trip clippy::never_loop).
        tokio::select! {
            outcome = &mut drain => {
                match outcome {
                    DrainOutcome::Breach => RaceOutcome::Breach,
                    DrainOutcome::Done(bytes) => RaceOutcome::Drained(bytes),
                }
            }
            status = &mut wait => {
                // The child exited. Let the drain finish (it will reach EOF
                // quickly now) so we have the captured bytes, then map.
                let bytes = match drain.as_mut().await {
                    DrainOutcome::Breach => return RaceOutcome::Breach,
                    DrainOutcome::Done(b) => b,
                };
                match status {
                    Ok(s) => RaceOutcome::Exited(bytes, s.code()),
                    Err(e) => RaceOutcome::WaitFailed(e),
                }
            }
        }
    };

    // A `None` timeout (runner configured with `no_default_timeout` and a
    // spec without its own) races the drain and wait unbounded.
    let outcome = match timeout {
        Some(timeout) => {
            // Bound the race by the timeout. The future borrowing `child` is
            // consumed and dropped when this `await` resolves, so the `else`
            // branch below may kill and reap the child.
            let timed = Box::pin(tokio::time::timeout(timeout, race)).await;
            let Ok(outcome) = timed else {
                // Outer timeout fired: the drain+wait did not complete in
                // time. The inner `child` borrow was dropped when the timeout
                // cancelled `race`, so we can kill+reap here.
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err(Error::CommandTimeout {
                    program: spec.program.clone(),
                    args: crate::display::redacted_args_vec(spec),
                    timeout,
                });
            };
            outcome
        }
        None => Box::pin(race).await,
    };

    match outcome {
        RaceOutcome::Breach => {
            // Cap breached. Kill+reap the child; discard partial output.
            let _ = child.kill().await;
            let _ = child.wait().await;
            Err(Error::OutputLimitExceeded {
                program: spec.program.clone(),
                args: crate::display::redacted_args_display(spec),
                limit: cap,
                observed: counter.load(Ordering::Acquire),
            })
        }
        RaceOutcome::Drained(bytes) => {
            // Pipes reached EOF under the cap but the child lingers: bound
            // the status wait by POST_DRAIN_REAP_TIMEOUT so it cannot hang the
            // runner; on reap-timeout, kill+reap and surface a timeout.
            match tokio::time::timeout(POST_DRAIN_REAP_TIMEOUT, child.wait()).await {
                Ok(Ok(status)) => Ok(finish_under_cap(spec, status.code(), bytes, options)),
                Ok(Err(e)) => Err(Error::WaitFailed {
                    program: spec.program.clone(),
                    detail: e.to_string(),
                }),
                Err(_) => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    tracing::warn!(
                        program = %spec.program,
                        "child did not exit after pipes closed; killed after reap timeout"
                    );
                    Err(Error::CommandTimeout {
                        program: spec.program.clone(),
                        args: crate::display::redacted_args_vec(spec),
                        // With no command timeout configured, the bound that
                        // actually fired is the post-drain reap budget.
                        timeout: timeout.unwrap_or(POST_DRAIN_REAP_TIMEOUT),
                    })
                }
            }
        }
        RaceOutcome::Exited(bytes, exit_code) => {
            Ok(finish_under_cap(spec, exit_code, bytes, options))
        }
        RaceOutcome::WaitFailed(e) => {
            let _ = child.kill().await;
            Err(Error::WaitFailed {
                program: spec.program.clone(),
                detail: e.to_string(),
            })
        }
        RaceOutcome::StdinFailed(e) => Err(e),
    }
}

/// Build the final `CommandOutput` for a successful under-cap run.
fn finish_under_cap(
    spec: &CommandSpec,
    exit_code: Option<i32>,
    (stdout_bytes, stderr_bytes): (Vec<u8>, Vec<u8>),
    options: &TokioRunnerOptions,
) -> CommandOutput {
    let stdout = crate::output::decode_lossy(stdout_bytes);
    let stderr = crate::output::decode_lossy(stderr_bytes);
    if options.log_commands {
        log_command_completion(spec, options, exit_code);
    }
    CommandOutput::new(stdout, stderr, exit_code)
}

/// Outcome of the cap-aware draining loop.
enum DrainOutcome {
    /// A read crossed the cap; partial output must be discarded.
    Breach,
    /// Both pipes reached EOF under the cap with these retained bytes.
    Done((Vec<u8>, Vec<u8>)),
}

/// Outcome of racing the drain against the child wait.
enum RaceOutcome {
    /// The cap was breached during draining.
    Breach,
    /// The drain reached EOF before the child exited (under the cap).
    Drained((Vec<u8>, Vec<u8>)),
    /// The child exited with this status; the drain also finished.
    Exited((Vec<u8>, Vec<u8>), Option<i32>),
    /// Waiting on the child failed.
    WaitFailed(std::io::Error),
    /// Writing stdin failed (child already killed and reaped).
    StdinFailed(Error),
}

#[cfg(feature = "stream")]
use crate::streaming::{AsyncStreamingRunner, CommandEvent, CommandEventSink};

#[cfg(feature = "stream")]
#[allow(clippy::too_many_lines)]
async fn run_streaming_command(
    spec: &CommandSpec,
    sink: &mut dyn CommandEventSink,
    default_timeout: Option<Duration>,
) -> Result<CommandOutput> {
    let timeout = spec.effective_timeout(default_timeout);

    let program = prepare_program(spec)?;

    let mut cmd = tokio::process::Command::new(program.as_os_str());
    cmd.args(&spec.args)
        // Ensure the child is SIGKILLed when the `Child` handle is dropped
        // (e.g. on future cancellation), so the documented kill-on-drop
        // guarantee actually holds.
        .kill_on_drop(true)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    if let Some(ref cwd) = spec.cwd {
        cmd.current_dir(cwd);
    }
    apply_env_policy(&mut cmd, spec);
    if spec.effective_stdin_bytes().is_some() {
        cmd.stdin(std::process::Stdio::piped());
    } else if spec.stdin_null {
        cmd.stdin(std::process::Stdio::null());
    }

    let mut child = cmd.spawn().map_err(|e| Error::SpawnFailed {
        program: spec.program.clone(),
        detail: e.to_string(),
    })?;

    // Emit Started. Redact args when the spec requests it so a streamed
    // invocation never delivers secret flag values to the sink.
    if let Err(e) = sink
        .on_event(CommandEvent::Started {
            program: spec.program.clone(),
            args: crate::display::redacted_args_vec(spec),
        })
        .await
    {
        let _ = child.kill().await;
        let _ = child.wait().await;
        return Err(e);
    }

    // Bounded `read(&mut [u8; N])` (not `read_line`): a newline-free stream
    // cannot buffer unbounded memory before the cap triggers. `select!`
    // interleaves both streams so the cap observes their combined bytes.
    let stdout_reader = child.stdout.take();
    let stderr_reader = child.stderr.take();

    // Fixed-size chunks (not whole lines) so the cap can count stderr bytes;
    // the JoinHandle is retained so a breach can abort the task (a lingering
    // grandchild would otherwise keep it, and its fd, alive forever).
    let (stderr_tx, mut stderr_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(STREAM_CHANNEL_CHUNKS);

    let stderr_task: Option<tokio::task::JoinHandle<()>> = if let Some(mut reader) = stderr_reader {
        use tokio::io::AsyncReadExt;
        Some(tokio::spawn(async move {
            let mut buf = [0u8; STREAM_READ_BUF];
            loop {
                match reader.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if stderr_tx.send(buf[..n].to_vec()).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }))
    } else {
        None
    };

    let exec = async {
        use tokio::io::AsyncReadExt;

        // Write stdin inside the timeout so large payloads to a hung child
        // cannot bypass the configured timeout.
        write_stdin(&mut child, spec).await?;

        let cap = spec.effective_output_limit();
        let mut observed: usize = 0;
        let mut stdout_bytes = Vec::new();
        let mut stderr_bytes = Vec::new();
        let mut stdout_reader = stdout_reader;
        let mut sbuf = [0u8; STREAM_READ_BUF];
        let mut stderr_closed = stderr_task.is_none();
        // Partial-line accumulators, flushed on every bounded read.
        // Under redaction they are additionally bounded by
        // `flush_redacted_prefix` (see `forward_stream_chunk`).
        let mut stdout_line_buf = String::new();
        let mut stderr_line_buf = String::new();
        // Incomplete trailing UTF-8 byte sequences (at most 3 bytes),
        // held across reads so a multi-byte character split by an 8 KiB
        // read boundary is not corrupted into U+FFFD.
        let mut stdout_pending_utf8: Vec<u8> = Vec::new();
        let mut stderr_pending_utf8: Vec<u8> = Vec::new();

        // `recv()` from the stderr channel interleaves with stdout `read()`;
        // when stderr closes, fall through to a stdout-only loop.
        loop {
            while stdout_reader.is_some() && !stderr_closed {
                tokio::select! {
                    n = stdout_reader.as_mut().expect("some").read(&mut sbuf) => {
                        match n {
                            Ok(0) | Err(_) => { stdout_reader = None; }
                            Ok(n) => {
                                let chunk = &sbuf[..n];
                                if let Some(limit) = cap {
                                    observed = observed.saturating_add(chunk.len());
                                    if observed > limit {
                                        return Err(stream_breach_error(spec, limit, observed));
                                    }
                                }
                                stdout_bytes.extend_from_slice(chunk);
                                forward_stream_chunk(StreamKind::Stdout, chunk, &mut stdout_line_buf, &mut stdout_pending_utf8, spec, sink).await?;
                            }
                        }
                    }
                    recv = stderr_rx.recv() => {
                        match recv {
                            Some(chunk) => {
                                if let Some(limit) = cap {
                                    observed = observed.saturating_add(chunk.len());
                                    if observed > limit {
                                        return Err(stream_breach_error(spec, limit, observed));
                                    }
                                }
                                stderr_bytes.extend_from_slice(&chunk);
                                forward_stream_chunk(StreamKind::Stderr, &chunk, &mut stderr_line_buf, &mut stderr_pending_utf8, spec, sink).await?;
                            }
                            None => { stderr_closed = true; }
                        }
                    }
                }
            }

            if let Some(reader) = stdout_reader.as_mut() {
                let n = reader.read(&mut sbuf).await;
                match n {
                    Ok(0) | Err(_) => {
                        stdout_reader = None;
                    }
                    Ok(n) => {
                        let chunk = &sbuf[..n];
                        if let Some(limit) = cap {
                            observed = observed.saturating_add(chunk.len());
                            if observed > limit {
                                return Err(stream_breach_error(spec, limit, observed));
                            }
                        }
                        stdout_bytes.extend_from_slice(chunk);
                        forward_stream_chunk(
                            StreamKind::Stdout,
                            chunk,
                            &mut stdout_line_buf,
                            &mut stdout_pending_utf8,
                            spec,
                            sink,
                        )
                        .await?;
                    }
                }
                continue;
            }

            while !stderr_closed {
                match stderr_rx.recv().await {
                    Some(chunk) => {
                        if let Some(limit) = cap {
                            observed = observed.saturating_add(chunk.len());
                            if observed > limit {
                                return Err(stream_breach_error(spec, limit, observed));
                            }
                        }
                        stderr_bytes.extend_from_slice(&chunk);
                        forward_stream_chunk(
                            StreamKind::Stderr,
                            &chunk,
                            &mut stderr_line_buf,
                            &mut stderr_pending_utf8,
                            spec,
                            sink,
                        )
                        .await?;
                    }
                    None => {
                        stderr_closed = true;
                    }
                }
            }

            break;
        }

        // Flush trailing partial lines; under redact the trailing chunk/line
        // is scrubbed too, so a secret in the final line never leaks.
        flush_stream_line(
            StreamKind::Stdout,
            &mut stdout_line_buf,
            &mut stdout_pending_utf8,
            spec,
            sink,
        )
        .await?;
        flush_stream_line(
            StreamKind::Stderr,
            &mut stderr_line_buf,
            &mut stderr_pending_utf8,
            spec,
            sink,
        )
        .await?;

        let status = child.wait().await.map_err(|e| Error::WaitFailed {
            program: spec.program.clone(),
            detail: e.to_string(),
        })?;
        let exit_code = status.code();

        sink.on_event(CommandEvent::Exited { exit_code }).await?;

        let stdout = crate::output::decode_lossy(stdout_bytes);
        let stderr = crate::output::decode_lossy(stderr_bytes);

        Ok::<CommandOutput, Error>(CommandOutput::new(stdout, stderr, exit_code))
    };

    // A `None` timeout runs the streaming session unbounded.
    let result = match timeout {
        Some(timeout) => {
            // The future borrowing `child` is dropped when this `await`
            // resolves, so the `else` branch below may kill and reap it.
            let timed = tokio::time::timeout(timeout, exec).await;
            let Ok(result) = timed else {
                // Abort the stderr task first so a lingering grandchild can't
                // keep it, and its fd, alive after the child is killed.
                if let Some(handle) = stderr_task {
                    handle.abort();
                    let _ = handle.await;
                }
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err(Error::CommandTimeout {
                    program: spec.program.clone(),
                    args: crate::display::redacted_args_vec(spec),
                    timeout,
                });
            };
            result
        }
        None => exec.await,
    };

    // Abort the stderr task on any terminating path so a lingering
    // grandchild cannot keep it, and its fd, alive.
    if let Some(handle) = stderr_task {
        handle.abort();
        let _ = handle.await;
    }

    match result {
        Ok(output) => Ok(output),
        Err(e) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            Err(e)
        }
    }
}

/// Bounded read buffer size for the streaming path.
#[cfg(feature = "stream")]
const STREAM_READ_BUF: usize = 8 * 1024;
#[cfg(feature = "stream")]
/// Number of in-flight fixed-size chunks the stderr task may queue.
const STREAM_CHANNEL_CHUNKS: usize = 64;

/// Build the `OutputLimitExceeded` error for a streaming breach.
#[cfg(feature = "stream")]
fn stream_breach_error(spec: &CommandSpec, limit: usize, observed: usize) -> Error {
    Error::OutputLimitExceeded {
        program: spec.program.clone(),
        args: crate::display::redacted_args_display(spec),
        limit,
        observed,
    }
}

/// Which child stream a forwarded chunk belongs to.
#[cfg(feature = "stream")]
#[derive(Clone, Copy)]
enum StreamKind {
    Stdout,
    Stderr,
}

#[cfg(feature = "stream")]
impl StreamKind {
    /// Build the raw-bytes chunk event for this stream.
    fn chunk_event(self, bytes: Vec<u8>) -> CommandEvent {
        match self {
            Self::Stdout => CommandEvent::StdoutChunk(bytes),
            Self::Stderr => CommandEvent::StderrChunk(bytes),
        }
    }

    /// Build the complete-line event for this stream.
    fn line_event(self, line: String) -> CommandEvent {
        match self {
            Self::Stdout => CommandEvent::StdoutLine(line),
            Self::Stderr => CommandEvent::StderrLine(line),
        }
    }
}

/// Decode one raw read chunk as UTF-8 without corrupting a multi-byte
/// character split across the read boundary.
///
/// `pending` carries the incomplete trailing byte sequence from the
/// previous chunk (at most 3 bytes: a valid prefix of a 2-, 3-, or 4-byte
/// character). Truly invalid sequences are replaced with U+FFFD, exactly
/// as `String::from_utf8_lossy` would; only a trailing sequence that
/// `Utf8Error::error_len` reports as incomplete (`None`) is held back for
/// the next chunk. Callers flush any still-pending bytes at EOF via
/// [`flush_stream_line`], which lossy-decodes them to U+FFFD.
#[cfg(feature = "stream")]
fn decode_utf8_chunk(raw: &[u8], pending: &mut Vec<u8>) -> String {
    use std::borrow::Cow;
    let combined: Cow<[u8]> = if pending.is_empty() {
        Cow::Borrowed(raw)
    } else {
        let mut owned = Vec::with_capacity(pending.len() + raw.len());
        owned.extend_from_slice(pending);
        owned.extend_from_slice(raw);
        pending.clear();
        Cow::Owned(owned)
    };

    let mut out = String::new();
    let mut rest: &[u8] = &combined;
    loop {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                out.push_str(valid);
                break;
            }
            Err(err) => {
                let valid_up_to = err.valid_up_to();
                if let Ok(valid) = std::str::from_utf8(&rest[..valid_up_to]) {
                    out.push_str(valid);
                }
                if let Some(len) = err.error_len() {
                    out.push('\u{fffd}');
                    rest = &rest[valid_up_to + len..];
                } else {
                    // Incomplete trailing sequence: hold it for the next
                    // read instead of corrupting it.
                    pending.extend_from_slice(&rest[valid_up_to..]);
                    break;
                }
            }
        }
    }
    out
}

/// Find the start of the first occurrence of `secret` in `text` that
/// strictly crosses byte offset `cut` (starts before it, ends after it),
/// scanning overlapping occurrences as well. Such an occurrence must not
/// be split by a bounded-prefix flush: redacting the prefix alone would
/// leak its first fragment.
#[cfg(feature = "stream")]
fn secret_crossing_start(text: &str, secret: &str, cut: usize) -> Option<usize> {
    if secret.is_empty() || cut == 0 {
        return None;
    }
    let mut search_from = 0usize;
    while search_from < text.len() {
        let rel = text[search_from..].find(secret)?;
        let start = search_from + rel;
        let end = start + secret.len();
        if start < cut && end > cut {
            return Some(start);
        }
        if start >= cut {
            return None;
        }
        // Advance one char so overlapping occurrences are also seen.
        let next = text[start..]
            .char_indices()
            .nth(1)
            .map_or(text.len(), |(idx, _)| start + idx);
        if next <= search_from {
            return None;
        }
        search_from = next;
    }
    None
}

/// Flush the safe prefix of a newline-free redacted `line_buf` as a chunk
/// event and as a line segment, retaining a tail of at least the longest
/// secret length.
///
/// The desired cut keeps `max_secret_len` bytes in the tail, adjusted
/// backward to a char boundary (so the tail only grows), and then
/// backward again past any complete secret occurrence crossing the cut.
/// A secret that is incomplete at the end of the buffer therefore starts
/// inside the retained tail, and a complete secret is never split across
/// the emitted prefix: both cases would otherwise leak a fragment.
///
/// Newline-free redacted streams exceeding
/// `STREAM_READ_BUF + max_secret_len` flush as bounded chunk + line
/// segments, so memory stays bounded without dropping line-event payload:
/// chunk events concatenate to the whole redacted stream and line events
/// concatenate to that same stream, each byte emitted exactly once in
/// each form. This includes `max_secret_len == 0`, where the whole
/// buffer is the safe prefix and may be drained here; the buffered
/// prefix is still delivered as a line segment, so the EOF flush in
/// [`flush_stream_line`] correctly has nothing left rather than
/// silently dropping the final line event.
#[cfg(feature = "stream")]
async fn flush_redacted_prefix(
    kind: StreamKind,
    line_buf: &mut String,
    secrets: &[String],
    max_secret_len: usize,
    spec: &CommandSpec,
    sink: &mut dyn CommandEventSink,
) -> Result<()> {
    let mut cut = line_buf.len().saturating_sub(max_secret_len);
    while cut > 0 && !line_buf.is_char_boundary(cut) {
        cut -= 1;
    }
    loop {
        let mut moved_to: Option<usize> = None;
        for secret in secrets {
            if secret.len() < crate::display::MIN_SUBSTRING_SCRUB_LEN {
                continue;
            }
            if let Some(start) = secret_crossing_start(line_buf, secret, cut) {
                moved_to = Some(start);
                break;
            }
        }
        match moved_to {
            Some(start) if start < cut => {
                cut = start;
            }
            _ => break,
        }
        if cut == 0 {
            break;
        }
    }
    if cut == 0 {
        return Ok(());
    }
    let prefix: String = line_buf.drain(..cut).collect();
    let redacted = crate::display::redact_output(spec, &prefix);
    sink.on_event(kind.chunk_event(redacted.as_bytes().to_vec()))
        .await?;
    // Emit the flushed prefix as a line segment too, matching
    // `flush_stream_line`: dropping it here would lose that span from
    // the line-event stream (and, when `max_secret_len == 0` drains the
    // whole buffer, would leave no line event at all).
    sink.on_event(kind.line_event(redacted)).await
}

/// Forward one raw chunk to the sink, emitting both the chunk event and any
/// newly completed line events.
///
/// When `spec.redact()` is `false` (the default), behavior is unchanged: the
/// raw chunk bytes are forwarded verbatim, and lines are emitted as they
/// complete (trailing partial lines stay buffered in `line_buf` across chunks,
/// matching the pre-redact implementation).
///
/// When `spec.redact()` is `true`, streamed output is scrubbed so secret
/// values never reach the sink:
///
/// - The chunk is appended to the per-stream `line_buf`, and only the portion
///   up to and including the **last newline boundary** is emitted (as a chunk
///   event and as completed lines), with secret values replaced by `"***"` via
///   [`crate::display::redact_output`]. The trailing partial line is held in
///   `line_buf` until the next chunk or EOF, so a secret *split across an 8 KB
///   chunk boundary* is reassembled inside `line_buf` before redaction and is
///   caught. At EOF the remaining buffer is flushed (redacted) by
///   [`flush_stream_line`].
/// - Each completed line is redacted before its `StdoutLine`/`StderrLine`
///   event.
///
/// Under redact the buffer is also bounded on newline-free streams: once
/// the held partial line exceeds `STREAM_READ_BUF + max_secret_len`, the
/// safe prefix is scrubbed and emitted as bounded chunk + line segments
/// (see `flush_redacted_prefix`) while a tail of at least
/// `max_secret_len` bytes is retained, so a secret straddling the flush
/// cannot slip through unredacted and no line-event payload is dropped.
/// A secret is assumed not to contain a newline, matching the assumption
/// of the captured-output scrubber, so newline boundaries are safe split
/// points.
///
/// UTF-8 is decoded across chunk boundaries via `pending_utf8` (see
/// `decode_utf8_chunk`), so a multi-byte character split by a read is
/// reassembled instead of becoming U+FFFD.
#[cfg(feature = "stream")]
async fn forward_stream_chunk(
    kind: StreamKind,
    raw: &[u8],
    line_buf: &mut String,
    pending_utf8: &mut Vec<u8>,
    spec: &CommandSpec,
    sink: &mut dyn CommandEventSink,
) -> Result<()> {
    // Append the incoming chunk to the line buffer first, so a partial line
    // (or, under redact, a secret) split across a chunk boundary is
    // reassembled before it is emitted/redacted. Decoding goes through
    // `pending_utf8` so a multi-byte character split across the read
    // boundary is completed by the next chunk instead of becoming U+FFFD.
    let decoded = decode_utf8_chunk(raw, pending_utf8);
    line_buf.push_str(&decoded);

    if spec.redact {
        // Only the portion through the last newline is "safe" to emit: any
        // secret within it is fully contained (secrets do not span newlines),
        // so redaction will catch it. The trailing partial line stays buffered.
        let safe_end = line_buf.rfind('\n').map_or(0, |i| i + 1);
        if safe_end > 0 {
            let safe: String = line_buf.drain(..safe_end).collect();
            // Redact the raw chunk bytes (including their newlines) before emitting.
            let redacted = crate::display::redact_output(spec, &safe);
            sink.on_event(kind.chunk_event(redacted.as_bytes().to_vec()))
                .await?;
            // Walk the (already-redacted) safe region for line events.
            // `safe` ends at a newline, so there is no partial line in it;
            // any trailing partial line remains in `line_buf` below.
            emit_complete_lines(kind, &redacted, sink).await?;
        }
        // Bound the holdback on a newline-free (or trailing-partial)
        // redacted stream: without this, `line_buf` would grow until EOF
        // waiting for a newline that may never come. The threshold keeps
        // at least `max_secret_len` bytes of tail, and
        // `flush_redacted_prefix` additionally never splits a secret.
        // The threshold is at least STREAM_READ_BUF, so only collect
        // secrets once that lower bound is crossed.
        if line_buf.len() > STREAM_READ_BUF {
            let secrets = crate::display::collect_secret_values(spec);
            let max_secret_len = secrets
                .iter()
                .filter(|s| s.len() >= crate::display::MIN_SUBSTRING_SCRUB_LEN)
                .map(String::len)
                .max()
                .unwrap_or(0);
            if line_buf.len() > STREAM_READ_BUF + max_secret_len {
                flush_redacted_prefix(kind, line_buf, &secrets, max_secret_len, spec, sink).await?;
            }
        }
        Ok(())
    } else {
        // Forward the raw chunk verbatim, then emit the newly completed lines
        // (leaving the partial tail buffered in `line_buf`).
        sink.on_event(kind.chunk_event(raw.to_vec())).await?;
        drain_complete_lines(kind, line_buf, sink).await
    }
}

/// Emit one line event per complete line at the *front* of `line_buf`,
/// draining them from the buffer and leaving any trailing partial line
/// buffered for the next chunk. Lines are split on `\n`, with a trailing `\r`
/// trimmed. Used by the non-redact streaming path (line text is forwarded
/// verbatim).
#[cfg(feature = "stream")]
async fn drain_complete_lines(
    kind: StreamKind,
    line_buf: &mut String,
    sink: &mut dyn CommandEventSink,
) -> Result<()> {
    let text = line_buf.as_str();
    let mut rest = text;
    while let Some(idx) = rest.find('\n') {
        let line = &rest[..idx];
        rest = &rest[idx + 1..];
        let trimmed = line.trim_end_matches('\r');
        sink.on_event(kind.line_event(trimmed.to_owned())).await?;
    }
    let consumed = text.len() - rest.len();
    if consumed > 0 {
        line_buf.drain(..consumed);
    }
    Ok(())
}

/// Emit one line event per complete line in `text` (which is expected to end at
/// a newline boundary, so there is no partial tail to buffer). Lines are split
/// on `\n`, with a trailing `\r` trimmed. Used by the redact streaming path,
/// where `text` is already-redacted text.
#[cfg(feature = "stream")]
async fn emit_complete_lines(
    kind: StreamKind,
    text: &str,
    sink: &mut dyn CommandEventSink,
) -> Result<()> {
    let mut rest = text;
    while let Some(idx) = rest.find('\n') {
        let line = &rest[..idx];
        rest = &rest[idx + 1..];
        let trimmed = line.trim_end_matches('\r');
        sink.on_event(kind.line_event(trimmed.to_owned())).await?;
    }
    Ok(())
}

/// Flush a per-stream line buffer at EOF, emitting a final (redacted when the
/// spec requests it) chunk and/or line event for any trailing partial line.
///
/// Any incomplete UTF-8 bytes still held in `pending_utf8` are first
/// flushed as U+FFFD into the buffer, so an EOF-truncated multi-byte
/// character surfaces as a replacement char instead of vanishing.
///
/// Event parity with the per-chunk path is preserved: under redact the
/// trailing bytes were held back and not yet emitted as a chunk, so the
/// flush emits their (redacted) chunk form followed by the line form;
/// without redact the raw chunk bytes were already emitted verbatim per
/// read, so the flush emits only the line form. Either way a sink
/// concatenating chunk events observes each byte exactly once, and the
/// final line event is emitted in both modes.
///
/// Newline-free redacted streams exceeding
/// `STREAM_READ_BUF + max_secret_len` never reach this flush with the
/// full line buffered: [`flush_redacted_prefix`] emits bounded chunk +
/// line segments as they become safe, so memory stays bounded without
/// dropping line-event payload. When `max_secret_len == 0` that bounded
/// flush may drain the entire buffer (including the final segment at
/// EOF); this flush then correctly has nothing left to emit, and the
/// line events already delivered by the bounded segments are the final
/// line event(s) — concatenating line events still yields the whole
/// redacted stream rather than zero `StdoutLine` events.
#[cfg(feature = "stream")]
async fn flush_stream_line(
    kind: StreamKind,
    line_buf: &mut String,
    pending_utf8: &mut Vec<u8>,
    spec: &CommandSpec,
    sink: &mut dyn CommandEventSink,
) -> Result<()> {
    if !pending_utf8.is_empty() {
        line_buf.push_str(&String::from_utf8_lossy(pending_utf8));
        pending_utf8.clear();
    }
    if line_buf.is_empty() {
        return Ok(());
    }
    let trailing = std::mem::take(line_buf);
    if spec.redact {
        let redacted = crate::display::redact_output(spec, &trailing);
        // Emit the redacted trailing chunk so a sink counting raw bytes still
        // observes the final segment, then the line form.
        sink.on_event(kind.chunk_event(redacted.as_bytes().to_vec()))
            .await?;
        sink.on_event(kind.line_event(redacted)).await?;
    } else {
        sink.on_event(kind.line_event(trailing)).await?;
    }
    Ok(())
}

#[cfg(feature = "stream")]
#[async_trait]
impl AsyncStreamingRunner for TokioRunner {
    async fn run_streaming(
        &self,
        spec: &CommandSpec,
        sink: &mut dyn CommandEventSink,
    ) -> Result<CommandOutput> {
        let options = TokioRunnerOptions::default();
        let span =
            crate::display::command_execution_span(spec, options.log_commands, options.redact_logs);
        let output = run_streaming_command(spec, sink, options.default_timeout)
            .instrument(span)
            .await?;
        // The emitted chunks/lines are already scrubbed inline; scrub the
        // final aggregate too for parity with the non-streaming run path.
        Ok(crate::display::scrub_output_owned(spec, output))
    }
}

fn apply_env_policy(cmd: &mut tokio::process::Command, spec: &CommandSpec) {
    if spec.clear_env {
        cmd.env_clear();
        for (key, value) in clean_env_values(spec) {
            cmd.env(key, value);
        }
    } else if spec.env_precedence == EnvPrecedence::ExplicitWins {
        for key in &spec.env_remove {
            cmd.env_remove(key);
        }
    }

    for (key, value) in &spec.env {
        cmd.env(key, value);
    }

    if spec.env_precedence == EnvPrecedence::RemoveWins {
        for key in &spec.env_remove {
            cmd.env_remove(key);
        }
    }
}

fn clean_env_values(spec: &CommandSpec) -> Vec<(String, String)> {
    platform_env_preserved_for_clean_env()
        .into_iter()
        .filter(|(key, _)| {
            !spec
                .env_remove
                .iter()
                .any(|removed| env_key_matches(removed, key))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn echo_hello() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("echo").arg("hello");
        let output = runner.run(&spec).await.unwrap();
        assert!(output.success);
        assert_eq!(output.stdout_trimmed(), "hello");
    }

    #[tokio::test]
    async fn failed_command() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("false");
        let output = runner.run(&spec).await.unwrap();
        assert!(!output.success);
    }

    #[tokio::test]
    async fn timeout_expires() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("sleep")
            .arg("10")
            .timeout(Duration::from_millis(50));
        let result = runner.run(&spec).await;
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, Error::CommandTimeout { .. }));
    }

    #[tokio::test]
    async fn stdin_piped() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("cat").stdin("piped content");
        let output = runner.run(&spec).await.unwrap();
        assert_eq!(output.stdout_trimmed(), "piped content");
    }

    #[tokio::test]
    async fn stdin_null_reads_eof_instead_of_inheriting() {
        // Mirrors the DuctRunner test of the same name: a null-stdin spec must
        // wire the child to the null device, not inherit the harness's stdin
        // (where an interactive run would block `cat` until the timeout).
        let runner = TokioRunner;
        let spec = CommandSpec::new("cat")
            .stdin_null(true)
            .timeout(Duration::from_secs(2));
        let output = runner.run(&spec).await.unwrap();
        assert!(output.success);
        assert_eq!(output.stdout, "");
    }

    #[tokio::test]
    async fn stdin_bytes_piped_non_utf8() {
        // Mirrors the DuctRunner test: bytes that cannot be expressed through
        // `stdin: Option<String>` must arrive unmodified (lossy capture shows
        // two replacement chars).
        let runner = TokioRunner;
        let spec = CommandSpec::new("cat").stdin_bytes([0xff, 0xfe]);
        let output = runner.run(&spec).await.unwrap();
        assert!(output.success);
        assert_eq!(output.stdout, "\u{FFFD}\u{FFFD}");
    }

    #[tokio::test]
    async fn stdin_bytes_wins_over_stdin() {
        // Mirrors the DuctRunner precedence ruling: the raw-byte field wins
        // when both stdin fields are set.
        let runner = TokioRunner;
        let spec = CommandSpec::new("cat")
            .stdin("text payload")
            .stdin_bytes(&b"bytes payload"[..]);
        let output = runner.run(&spec).await.unwrap();
        assert_eq!(output.stdout_trimmed(), "bytes payload");
    }

    #[tokio::test]
    async fn env_passed() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("env").env("TORIDE_TEST_ASYNC_VAR", "42");
        let output = runner.run(&spec).await.unwrap();
        assert!(output.stdout.contains("TORIDE_TEST_ASYNC_VAR=42"));
    }

    #[tokio::test]
    async fn env_remove_unsets_inherited_variable() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("/bin/sh")
            .args(["-c", "printf '%s' \"${HOME-unset}\""])
            .env_remove("HOME");
        let output = runner.run(&spec).await.unwrap();

        assert_eq!(output.stdout, "unset");
    }

    #[tokio::test]
    async fn explicit_env_wins_over_env_remove() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("/bin/sh")
            .args(["-c", "printf '%s' \"${TORIDE_REMOVE_ME-unset}\""])
            .env_remove("TORIDE_REMOVE_ME")
            .env("TORIDE_REMOVE_ME", "present");
        let output = runner.run(&spec).await.unwrap();

        assert_eq!(output.stdout, "present");
    }

    #[tokio::test]
    async fn clear_env_removes_inherited_variables() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("/bin/sh")
            .args(["-c", "printf '%s:%s' \"${HOME-unset}\" \"$TORIDE_ONLY\""])
            .clear_env(true)
            .env("TORIDE_ONLY", "kept");
        let output = runner.run(&spec).await.unwrap();

        assert_eq!(output.stdout, "unset:kept");
    }

    #[tokio::test]
    async fn cwd_applied() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("pwd").cwd("/tmp");
        let output = runner.run(&spec).await.unwrap();
        // On macOS /tmp is a symlink to /private/tmp, so canonicalize for comparison.
        let resolved = std::path::Path::new("/tmp")
            .canonicalize()
            .map_or_else(|_| "/tmp".to_owned(), |p| p.to_string_lossy().into_owned());
        assert_eq!(output.stdout_trimmed(), resolved);
    }

    #[tokio::test]
    async fn run_checked_errors_on_failure() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("false");
        let result = runner.run_checked(&spec).await;
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, Error::CommandFailed { .. }));
    }

    #[tokio::test]
    async fn spawn_failed() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("definitely_not_a_real_binary_xyz_123");
        let result = runner.run(&spec).await;
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, Error::SpawnFailed { .. }));
    }

    /// Verify that a timed-out child process is actually killed.
    ///
    /// This test spawns a background process that creates a marker file,
    /// then triggers a timeout. After the timeout error is returned, we
    /// verify that the child was terminated by checking that it does not
    /// continue to run.
    #[tokio::test]
    async fn timeout_kills_child_process() {
        let runner = TokioRunner;
        let timeout = Duration::from_millis(100);

        // Use bash to sleep in the background while writing a marker.
        // If the child is not killed, the marker will be written.
        let spec = CommandSpec::new("bash")
            .args([
                "-c",
                "sleep 10 && echo SURVIVED > /tmp/toride_runner_timeout_test",
            ])
            .timeout(timeout);

        let result = runner.run(&spec).await;
        assert!(result.is_err(), "timeout should produce an error");
        let err = result.unwrap_err();
        assert!(
            matches!(err, Error::CommandTimeout { .. }),
            "expected CommandTimeout, got {err:?}"
        );

        // Wait briefly, then check the marker file was NOT created (child was killed).
        tokio::time::sleep(Duration::from_millis(200)).await;
        let marker_exists = std::path::Path::new("/tmp/toride_runner_timeout_test").exists();
        if marker_exists {
            // Clean up and fail.
            let _ = std::fs::remove_file("/tmp/toride_runner_timeout_test");
            panic!("child process survived timeout: it was not killed");
        }
    }

    /// Verify that the timeout error carries correct metadata.
    #[tokio::test]
    async fn timeout_error_metadata() {
        let runner = TokioRunner;
        let timeout = Duration::from_millis(50);
        let spec = CommandSpec::new("sleep").arg("10").timeout(timeout);

        let result = runner.run(&spec).await;
        let err = result.unwrap_err();

        match err {
            Error::CommandTimeout {
                program,
                args,
                timeout: t,
            } => {
                assert_eq!(program, "sleep");
                assert_eq!(args, vec!["10"]);
                assert_eq!(t, timeout);
            }
            other => panic!("expected CommandTimeout, got {other:?}"),
        }
    }

    /// `CommandTimeout` must store already-redacted args so the derived `Debug`
    /// never leaks secret flag values for a redact(true) spec.
    #[tokio::test]
    async fn timeout_redacts_args_when_requested() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("bash")
            .args(["-c", "sleep 10", "--token", "secret-value"])
            .redact(true)
            .timeout(Duration::from_millis(50));
        let result = runner.run(&spec).await;

        match result.unwrap_err() {
            Error::CommandTimeout { args, .. } => {
                assert!(
                    args.contains(&"***".to_owned()),
                    "expected redacted args, got {args:?}"
                );
                assert!(
                    !args.contains(&"secret-value".to_owned()),
                    "secret value leaked into CommandTimeout args: {args:?}"
                );
            }
            other => panic!("expected CommandTimeout, got {other:?}"),
        }
    }

    /// `run_checked` (async default) must redact args when spec.redact is true;
    /// this is the async-runner parity gap with the sync `Runner` default.
    #[tokio::test]
    async fn run_checked_redacts_args_when_requested() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("bash")
            .args(["-c", "exit 7", "--token", "secret-value"])
            .redact(true);
        let result = runner.run_checked(&spec).await;

        match result.unwrap_err() {
            Error::CommandFailed { args, .. } => {
                assert!(args.contains("***"));
                assert!(!args.contains("secret-value"));
            }
            other => panic!("expected CommandFailed, got {other:?}"),
        }
    }

    /// `OutputMode::Inherit` must connect child stdio to the parent and return
    /// empty captured strings plus the real exit code, matching `DuctRunner`.
    #[tokio::test]
    async fn inherit_output_mode_returns_empty_captured_output() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("bash")
            .args(["-c", "exit 17"])
            .output_mode(crate::OutputMode::Inherit);
        let output = runner.run(&spec).await.unwrap();

        assert!(!output.success);
        assert_eq!(output.exit_code, Some(17));
        assert_eq!(output.stdout, "");
        assert_eq!(output.stderr, "");
    }

    /// `OutputMode::Inherit` must ignore `output_limit` and still return the real
    /// exit code (parity with `DuctRunner`'s `output_limit_inherit_mode_is_ignored`).
    #[tokio::test]
    async fn inherit_output_mode_ignores_output_limit() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("bash")
            .args(["-c", "exit 17"])
            .output_mode(crate::OutputMode::Inherit)
            .output_limit(8);
        let output = runner.run(&spec).await.unwrap();

        assert!(!output.success);
        assert_eq!(output.exit_code, Some(17));
        assert_eq!(output.stdout, "");
        assert_eq!(output.stderr, "");
    }

    /// `OutputMode::Stream` is rejected by the captured-output run path (it is
    /// the streaming runner's domain), matching `DuctRunner`'s explicit error.
    #[tokio::test]
    async fn stream_output_mode_is_rejected_by_run() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("echo")
            .arg("hello")
            .output_mode(crate::OutputMode::Stream);
        let result = runner.run(&spec).await;

        match result.unwrap_err() {
            Error::Other(message) => assert!(message.contains("Stream")),
            other => panic!("expected unsupported stream error, got {other:?}"),
        }
    }

    /// Verify that stdout and stderr are both captured and not mixed up.
    #[tokio::test]
    async fn stdout_stderr_separation() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("bash").args(["-c", "echo OUT; echo ERR >&2"]);

        let output = runner.run(&spec).await.unwrap();
        assert!(output.success);
        assert!(output.stdout.contains("OUT"));
        assert!(output.stderr.contains("ERR"));
        assert!(
            !output.stdout.contains("ERR"),
            "stderr should not leak into stdout"
        );
        assert!(
            !output.stderr.contains("OUT"),
            "stdout should not leak into stderr"
        );
    }

    #[tokio::test]
    async fn stdin_to_exiting_command_succeeds() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("bash")
            .args(["-c", "cat > /dev/null"])
            .stdin("data");
        let output = runner.run(&spec).await.unwrap();
        assert!(output.success);
    }

    /// Verify that large output is captured completely.
    #[tokio::test]
    async fn large_output_captured() {
        let runner = TokioRunner;
        // Generate ~100 lines of output.
        let spec = CommandSpec::new("bash")
            .args(["-c", "for i in $(seq 1 100); do echo \"line $i\"; done"]);

        let output = runner.run(&spec).await.unwrap();
        assert!(output.success);
        let lines: Vec<&str> = output.stdout.lines().filter(|l| !l.is_empty()).collect();
        assert_eq!(lines.len(), 100);
        assert_eq!(lines[0], "line 1");
        assert_eq!(lines[99], "line 100");
    }

    /// Verify that exit code is preserved for non-zero exits.
    #[tokio::test]
    async fn specific_exit_code_preserved() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("bash").args(["-c", "exit 42"]);

        let output = runner.run(&spec).await.unwrap();
        assert!(!output.success);
        assert_eq!(output.exit_code, Some(42));
    }

    /// Verify the concurrent-draining conversion: a command that writes far
    /// more than the ~64 KB OS pipe buffer must not deadlock.
    ///
    /// Under the old read-after-`wait()` model, this command would fill the
    /// pipe buffer, block on write, and never exit; only the 60s default
    /// timeout would eventually fire. Here we give the run a short timeout and
    /// assert it completes successfully well before that, proving the parent
    /// drains the pipe concurrently with the wait.
    #[tokio::test]
    async fn large_output_does_not_deadlock() {
        let runner = TokioRunner;
        // ~512 KB to stdout, well over the 64 KB pipe buffer.
        let spec = CommandSpec::new("bash")
            .args([
                "-c",
                "for i in $(seq 1 16384); do echo \"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\"; done",
            ])
            .timeout(Duration::from_secs(10));

        let output = runner.run(&spec).await.unwrap();
        assert!(output.success);
        assert!(output.stdout.len() > 64 * 1024);
    }

    #[tokio::test]
    async fn output_limit_preserves_under_cap_capture() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("echo").arg("hello").output_limit(1024);
        let output = runner.run(&spec).await.unwrap();

        assert!(output.success);
        assert_eq!(output.stdout_trimmed(), "hello");
    }

    #[tokio::test]
    async fn output_limit_exceeded_on_stdout() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("bash")
            .args(["-c", "for i in $(seq 1 100); do echo line; done"])
            .output_limit(64);
        let result = runner.run(&spec).await;

        assert!(matches!(
            result,
            Err(Error::OutputLimitExceeded { limit, .. }) if limit == 64
        ));
    }

    #[tokio::test]
    async fn output_limit_exceeded_on_stderr() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("bash")
            .args(["-c", "for i in $(seq 1 100); do echo line >&2; done"])
            .output_limit(64);
        let result = runner.run(&spec).await;

        assert!(matches!(result, Err(Error::OutputLimitExceeded { .. })));
    }

    #[tokio::test]
    async fn output_limit_counts_stdout_plus_stderr() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("bash")
            .args(["-c", "echo AAAA; echo BBBB >&2; echo CCCC; echo DDDD >&2"])
            .output_limit(8);
        let result = runner.run(&spec).await;

        assert!(matches!(result, Err(Error::OutputLimitExceeded { .. })));
    }

    #[tokio::test]
    async fn output_limit_bounds_memory_on_newline_free_stream() {
        // A single newline-free stream that writes far more than the cap. Bounded
        // reads must trip the cap and kill the child rather than buffering it.
        let runner = TokioRunner;
        let spec = CommandSpec::new("bash")
            .args(["-c", "yes | tr -d '\\n' | head -c 100000"])
            .output_limit(256)
            .timeout(Duration::from_secs(10));
        let result = runner.run(&spec).await;

        match result {
            Err(Error::OutputLimitExceeded { .. }) => {}
            other => panic!(
                "expected OutputLimitExceeded, got {other:?} (cap should fire before timeout)"
            ),
        }
    }

    #[tokio::test]
    async fn output_limit_kills_running_process() {
        // A slow stream that would run for a while; the cap must kill it promptly.
        let runner = TokioRunner;
        let marker_dir = tempfile::tempdir().unwrap();
        let marker = marker_dir.path().join("marker");
        let script = format!(
            "for i in $(seq 1 100000); do echo x; done; echo SURVIVED > {}",
            marker.display()
        );
        let spec = CommandSpec::new("bash")
            .args(["-c", script.as_str()])
            .output_limit(128);

        let result = runner.run(&spec).await;
        assert!(matches!(result, Err(Error::OutputLimitExceeded { .. })));

        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !marker.exists(),
            "output-limited child was not killed (reached SURVIVED)"
        );
    }

    #[tokio::test]
    async fn output_limit_redacts_args_in_error_when_requested() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("bash")
            .args(["-c", "yes | head -c 10000", "--token", "secret-value"])
            .redact(true)
            .output_limit(64);
        let result = runner.run(&spec).await;

        match result {
            Err(Error::OutputLimitExceeded { args, .. }) => {
                assert!(args.contains("***"));
                assert!(!args.contains("secret-value"));
            }
            other => panic!("expected OutputLimitExceeded, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn output_limit_unset_preserves_unlimited_capture() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("bash")
            .args(["-c", "for i in $(seq 1 50); do echo \"line $i\"; done"]);
        let output = runner.run(&spec).await.unwrap();

        assert!(output.success);
        let lines: Vec<&str> = output.stdout.lines().filter(|l| !l.is_empty()).collect();
        assert_eq!(lines.len(), 50);
    }

    #[tokio::test]
    async fn remove_wins_env_remove_beats_explicit_env() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("/bin/sh")
            .args(["-c", "printf '%s' \"${TORIDE_REMOVE_ME-unset}\""])
            .env_remove("TORIDE_REMOVE_ME")
            .env("TORIDE_REMOVE_ME", "present")
            .env_precedence(crate::policy::EnvPrecedence::RemoveWins);
        let output = runner.run(&spec).await.unwrap();

        assert_eq!(output.stdout, "unset");
    }

    #[tokio::test]
    async fn remove_wins_clear_env_still_removes() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("/bin/sh")
            .args([
                "-c",
                "printf '%s:%s' \"${TORIDE_BOTH-unset}\" \"$TORIDE_KEEP\"",
            ])
            .clear_env(true)
            .env_remove("TORIDE_BOTH")
            .env("TORIDE_BOTH", "x")
            .env("TORIDE_KEEP", "kept")
            .env_precedence(crate::policy::EnvPrecedence::RemoveWins);
        let output = runner.run(&spec).await.unwrap();

        assert_eq!(output.stdout, "unset:kept");
    }

    #[tokio::test]
    async fn argv_policy_rejects_metachar_arg_before_spawn() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("echo")
            .arg("hello; rm -rf /")
            .argv_policy(crate::policy::ArgvPolicy::RejectShellMetachars);
        match runner.run(&spec).await {
            Err(Error::ArgvRejected { program, detail }) => {
                assert_eq!(program, "echo");
                assert!(detail.contains("index 0"), "detail: {detail}");
                assert!(!detail.contains("rm -rf"));
            }
            other => panic!("expected ArgvRejected, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn path_resolution_refuses_cwd_relative_program() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("./definitely_not_a_real_binary_xyz_123")
            .path_resolution(crate::policy::PathResolution::ChildEnvNoCwd);
        match runner.run(&spec).await {
            Err(Error::ProgramRejected { program, detail }) => {
                assert_eq!(program, "./definitely_not_a_real_binary_xyz_123");
                assert!(detail.contains("working directory"));
            }
            other => panic!("expected ProgramRejected, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn path_resolution_rejects_bare_name_missing_from_child_path() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("definitely_not_a_real_binary_xyz_123")
            .env("PATH", "/nonexistent/toride-policy-probe")
            .path_resolution(crate::policy::PathResolution::ChildEnvNoCwd);
        match runner.run(&spec).await {
            Err(Error::ProgramRejected { program, detail }) => {
                assert_eq!(program, "definitely_not_a_real_binary_xyz_123");
                assert!(detail.contains("not found on PATH"), "detail: {detail}");
            }
            other => panic!("expected ProgramRejected, got {other:?}"),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn path_resolution_runs_binary_resolved_from_child_env_path() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let probe = dir.path().join("toride_tokio_probe");
        std::fs::write(&probe, "#!/bin/sh\necho from-probe\n").unwrap();
        let mut perms = std::fs::metadata(&probe).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&probe, perms).unwrap();

        let runner = TokioRunner;
        let spec = CommandSpec::new("toride_tokio_probe")
            .env("PATH", dir.path().to_string_lossy().into_owned())
            .path_resolution(crate::policy::PathResolution::ChildEnvNoCwd)
            .timeout(Duration::from_secs(5));
        let output = runner.run(&spec).await.unwrap();

        assert_eq!(output.stdout_trimmed(), "from-probe");
    }

    #[tokio::test]
    async fn output_cap_always_enforces_without_output_limit() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("bash")
            .args(["-c", "for i in $(seq 1 100); do echo line; done"])
            .output_cap(crate::policy::OutputCap::Always(64));
        match runner.run(&spec).await {
            Err(Error::OutputLimitExceeded { limit, .. }) => assert_eq!(limit, 64),
            other => panic!("expected OutputLimitExceeded, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn output_cap_always_overrides_larger_output_limit() {
        let runner = TokioRunner;
        let spec = CommandSpec::new("bash")
            .args(["-c", "for i in $(seq 1 100); do echo line; done"])
            .output_limit(1_000_000)
            .output_cap(crate::policy::OutputCap::Always(64));
        match runner.run(&spec).await {
            Err(Error::OutputLimitExceeded { limit, .. }) => assert_eq!(limit, 64),
            other => panic!("expected OutputLimitExceeded, got {other:?}"),
        }
    }

    /// Regression: a quiet under-cap child that never exits must still time out.
    /// The cap-aware path previously did not bound its drain by `timeout`, so a
    /// non-emitting child under a cap could run for the child's full lifetime
    /// instead of the configured timeout.
    #[tokio::test]
    async fn output_limit_quiet_child_times_out() {
        let runner = TokioRunner;
        // A child that produces no output, never exceeds the cap, and outlives
        // the timeout. Must return CommandTimeout promptly.
        let spec = CommandSpec::new("sleep")
            .arg("30")
            .output_limit(1024)
            .timeout(Duration::from_millis(100));

        let start = std::time::Instant::now();
        let result = runner.run(&spec).await;
        let elapsed = start.elapsed();

        assert!(
            matches!(result, Err(Error::CommandTimeout { .. })),
            "expected CommandTimeout, got {result:?}"
        );
        // Must return well before the child's 30s lifetime, proving the timeout
        // bounded the drain (allow generous CI headroom over the 100ms timeout).
        assert!(
            elapsed < Duration::from_secs(10),
            "quiet-child timeout took {elapsed:?}; drain was not bounded by timeout"
        );
    }

    /// Regression: when the cap is breached by a child that would otherwise keep
    /// running, the runner must return `OutputLimitExceeded` AND kill the child
    /// promptly (not wait for self-exit or a timeout). Previously the breach was
    /// sometimes misrouted and reported as `CommandTimeout`, or the child kept
    /// running until self-exit.
    #[tokio::test]
    async fn output_limit_breach_kills_promptly() {
        let runner = TokioRunner;
        let marker_dir = tempfile::tempdir().unwrap();
        let marker = marker_dir.path().join("marker");
        // Emit 64-byte chunks forever; cap at 128 so breach happens fast. The
        // marker is only written at the natural end (never reached if killed).
        let script = format!(
            "for i in $(seq 1 1000000); do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; done; echo SURVIVED > {}",
            marker.display()
        );
        let spec = CommandSpec::new("bash")
            .args(["-c", script.as_str()])
            .output_limit(128)
            .timeout(Duration::from_secs(30));

        let start = std::time::Instant::now();
        let result = runner.run(&spec).await;
        let elapsed = start.elapsed();

        assert!(
            matches!(result, Err(Error::OutputLimitExceeded { .. })),
            "expected OutputLimitExceeded, got {result:?}"
        );
        // Must return promptly: the cap fires after ~2 chunks, not after a
        // timeout or the million-iteration self-exit.
        assert!(
            elapsed < Duration::from_secs(5),
            "breach handling took {elapsed:?}; child was not killed promptly"
        );

        // Give the kill time to take effect, then confirm the child never
        // reached the natural end.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !marker.exists(),
            "output-limited child was not killed (reached SURVIVED)"
        );
    }

    #[tokio::test]
    async fn options_default_preserves_unit_runner_policy() {
        let options = TokioRunnerOptions::default();

        assert_eq!(
            options.default_timeout,
            Some(Duration::from_secs(DEFAULT_TIMEOUT_SECS))
        );
        assert!(options.log_commands);
        // Log redaction is on by default, mirroring DuctRunnerOptions.
        assert!(options.redact_logs);
    }

    #[tokio::test]
    async fn builder_configures_default_timeout() {
        let runner = TokioRunner::builder()
            .default_timeout(Duration::from_millis(50))
            .build();
        let spec = CommandSpec::new("sleep").arg("10");
        let result = runner.run(&spec).await;

        assert!(matches!(result.unwrap_err(), Error::CommandTimeout { .. }));
    }

    #[tokio::test]
    async fn builder_can_disable_default_timeout() {
        let runner = TokioRunner::builder()
            .no_default_timeout()
            .log_commands(false)
            .build();
        let spec = CommandSpec::new("bash").args(["-c", "sleep 0.05; echo done"]);
        let output = runner.run(&spec).await.unwrap();

        assert_eq!(runner.options().default_timeout, None);
        assert!(!runner.options().log_commands);
        assert_eq!(output.stdout_trimmed(), "done");
    }

    #[tokio::test]
    async fn spec_timeout_overrides_runner_default_timeout() {
        let runner = TokioRunner::builder()
            .default_timeout(Duration::from_millis(50))
            .build();
        let spec = CommandSpec::new("bash")
            .args(["-c", "sleep 0.1; echo done"])
            .timeout(Duration::from_secs(1));
        let output = runner.run(&spec).await.unwrap();

        assert_eq!(output.stdout_trimmed(), "done");
    }

    #[tokio::test]
    async fn timeout_policy_never_ignores_spec_timeout_and_runner_default() {
        // Mirrors the DuctRunner ruling: both the spec timeout and the 50ms
        // runner default would kill this command; `Never` suppresses both.
        let runner = TokioRunner::builder()
            .default_timeout(Duration::from_millis(50))
            .build();
        let spec = CommandSpec::new("bash")
            .args(["-c", "sleep 0.1; echo done"])
            .timeout(Duration::from_millis(50))
            .timeout_policy(crate::policy::TimeoutPolicy::Never);
        let output = runner.run(&spec).await.unwrap();

        assert_eq!(output.stdout_trimmed(), "done");
    }

    #[tokio::test]
    async fn timeout_policy_explicit_overrides_spec_timeout_and_runner_default() {
        // Mirrors the DuctRunner ruling: the 50ms explicit policy wins over
        // both the 10s spec timeout and the 10s runner default, and is the
        // timeout reported in the error.
        let runner = TokioRunner::builder()
            .default_timeout(Duration::from_secs(10))
            .build();
        let spec = CommandSpec::new("sleep")
            .arg("10")
            .timeout(Duration::from_secs(10))
            .timeout_policy(crate::policy::TimeoutPolicy::Explicit(
                Duration::from_millis(50),
            ));
        match runner.run(&spec).await {
            Err(Error::CommandTimeout { timeout, .. }) => {
                assert_eq!(timeout, Duration::from_millis(50));
            }
            other => panic!("expected CommandTimeout, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn with_options_builds_configured_runner() {
        let runner = TokioRunner::with_options(TokioRunnerOptions {
            default_timeout: None,
            log_commands: false,
            redact_logs: false,
        });

        assert_eq!(runner.options().default_timeout, None);
        assert!(!runner.options().log_commands);
        assert!(!runner.options().redact_logs);
    }

    #[tokio::test]
    async fn builder_can_toggle_log_redaction() {
        let runner = TokioRunner::builder().redact_logs(false).build();
        assert!(!runner.options().redact_logs);
    }

    /// 5.1: with the default options, the actual log output never contains
    /// the unredacted secret even though `spec.redact` is false.
    #[tokio::test]
    async fn captured_logs_redact_args_by_default() {
        let cap = crate::display::diag_capture::install();
        let runner = TokioRunner;
        let spec = CommandSpec::new("bash").args(["-c", "exit 0", "--token", "secret-value"]);
        runner.run(&spec).await.unwrap();
        let events = cap.events();
        drop(cap);
        let text = events.join("\n");
        assert!(!events.is_empty(), "completion event must be emitted");
        assert!(
            text.contains("***"),
            "log must redact secret flag values: {text}"
        );
        assert!(
            !text.contains("secret-value"),
            "secret leaked into logs: {text}"
        );
    }

    /// 5.1 opt-out direction: `redact_logs(false)` restores the raw log
    /// display (the historical behavior).
    #[tokio::test]
    async fn captured_logs_show_raw_args_when_redaction_disabled() {
        let cap = crate::display::diag_capture::install();
        let runner = TokioRunner::builder().redact_logs(false).build();
        let spec = CommandSpec::new("bash").args(["-c", "exit 0", "--token", "secret-value"]);
        runner.run(&spec).await.unwrap();
        let events = cap.events();
        drop(cap);

        let text = events.join("\n");
        assert!(
            text.contains("secret-value"),
            "opt-out must restore raw args in logs: {text}"
        );
    }

    /// 5.3: the completion event carries a sanitized env summary when the
    /// spec sets explicit environment variables.
    #[tokio::test]
    async fn captured_logs_include_sanitized_env_summary() {
        let cap = crate::display::diag_capture::install();
        let runner = TokioRunner;
        let spec = CommandSpec::new("bash")
            .args(["-c", "exit 0"])
            .env("TORIDE_API_TOKEN", "env-secret-value")
            .env("TORIDE_PLAIN", "visible");
        runner.run(&spec).await.unwrap();
        let events = cap.events();
        drop(cap);

        let text = events.join("\n");
        assert!(
            text.contains("env=TORIDE_API_TOKEN=***, TORIDE_PLAIN=visible"),
            "sanitized env summary missing: {text}"
        );
        assert!(
            !text.contains("env-secret-value"),
            "env secret leaked into logs: {text}"
        );
    }

    /// 5.2: one `command` span per invocation, wrapping both success and
    /// failure paths, carrying the program and the redacted display.
    #[tokio::test]
    async fn execution_span_wraps_success_and_failure_paths() {
        let cap = crate::display::diag_capture::install();
        let runner = TokioRunner;

        runner.run(&CommandSpec::new("true")).await.unwrap();

        let failing = CommandSpec::new("bash")
            .args(["-c", "exit 0", "--token", "secret-value"])
            .stdin_bytes(vec![b'x'; 512 * 1024]);
        let _ = runner.run(&failing).await; // StdinFailed failure path
        let spans = cap.spans();
        drop(cap);
        assert_eq!(spans.len(), 2, "one span per invocation: {spans:?}");
        assert!(
            spans[0].starts_with("command program=true command=true"),
            "success span: {}",
            spans[0]
        );
        assert!(
            spans[1].contains("program=bash"),
            "failure span: {}",
            spans[1]
        );
        assert!(
            spans[1].contains("***") && !spans[1].contains("secret-value"),
            "span display must be redacted: {}",
            spans[1]
        );
    }

    /// `log_commands(false)` is the single diagnostics switch for command
    /// logging: a silent runner emits neither completion events nor
    /// execution spans. (Pre-existing failure `warn!`s, e.g. the timeout
    /// kill notice, are always-on safety diagnostics and remain.)
    #[tokio::test]
    async fn log_commands_off_emits_no_diagnostics() {
        let cap = crate::display::diag_capture::install();
        let runner = TokioRunner::builder().log_commands(false).build();

        runner.run(&CommandSpec::new("true")).await.unwrap();
        let _ = runner
            .run(
                &CommandSpec::new("sleep")
                    .arg("10")
                    .timeout(Duration::from_millis(50)),
            )
            .await;
        let spans = cap.spans();
        let events = cap.events();
        drop(cap);

        assert!(spans.is_empty(), "silent runner must not emit spans");
        let completions: Vec<&String> = events
            .iter()
            .filter(|event| event.contains("async command completed"))
            .collect();
        assert!(
            completions.is_empty(),
            "silent runner must not emit completion events: {completions:?}"
        );
    }

    /// A sink that records events, for direct `forward_stream_chunk` tests.
    #[cfg(feature = "stream")]
    #[derive(Default)]
    struct CollectingSink {
        events: Vec<CommandEvent>,
    }

    #[cfg(feature = "stream")]
    #[async_trait::async_trait]
    impl CommandEventSink for CollectingSink {
        async fn on_event(&mut self, event: CommandEvent) -> Result<()> {
            self.events.push(event);
            Ok(())
        }
    }

    #[cfg(feature = "stream")]
    fn collecting_lines(sink: &CollectingSink) -> Vec<String> {
        sink.events
            .iter()
            .filter_map(|e| match e {
                CommandEvent::StdoutLine(line) => Some(line.clone()),
                _ => None,
            })
            .collect()
    }

    #[cfg(feature = "stream")]
    fn collecting_chunk_bytes(sink: &CollectingSink) -> Vec<u8> {
        let mut out = Vec::new();
        for event in &sink.events {
            if let CommandEvent::StdoutChunk(bytes) = event {
                out.extend_from_slice(bytes);
            }
        }
        out
    }

    /// Multi-byte UTF-8 characters split at every byte boundary must
    /// decode cleanly (no U+FFFD) in line events.
    #[cfg(feature = "stream")]
    #[tokio::test]
    async fn stream_forward_decodes_multibyte_split_across_chunks() {
        let spec = CommandSpec::new("tool");
        let text = "café 砦 🦀\n";
        let mut line_buf = String::new();
        let mut pending: Vec<u8> = Vec::new();
        let mut sink = CollectingSink::default();
        // Byte-at-a-time feeds split every multi-byte character.
        for byte in text.as_bytes() {
            forward_stream_chunk(
                StreamKind::Stdout,
                &[*byte],
                &mut line_buf,
                &mut pending,
                &spec,
                &mut sink,
            )
            .await
            .unwrap();
        }
        assert_eq!(collecting_lines(&sink), vec!["café 砦 🦀".to_owned()]);
        assert!(
            !collecting_lines(&sink)[0].contains('\u{fffd}'),
            "split multi-byte char corrupted: {:?}",
            collecting_lines(&sink)
        );
        assert_eq!(collecting_chunk_bytes(&sink), text.as_bytes());
        assert_eq!(pending, Vec::<u8>::new());
    }

    /// A UTF-8 secret split across chunks must decode cleanly and be
    /// redacted from both chunk and line events.
    #[cfg(feature = "stream")]
    #[tokio::test]
    async fn stream_forward_redacts_utf8_secret_split_across_chunks() {
        let secret = "sécrèt-🦀-token-value";
        let spec = CommandSpec::new("tool")
            .args(["--token", secret])
            .redact(true);
        let text = format!("auth={secret} end\n");
        let mut line_buf = String::new();
        let mut pending: Vec<u8> = Vec::new();
        let mut sink = CollectingSink::default();
        for byte in text.as_bytes() {
            forward_stream_chunk(
                StreamKind::Stdout,
                &[*byte],
                &mut line_buf,
                &mut pending,
                &spec,
                &mut sink,
            )
            .await
            .unwrap();
        }
        assert_eq!(collecting_lines(&sink), vec!["auth=*** end".to_owned()]);
        let chunks = collecting_chunk_bytes(&sink);
        let chunk_text = String::from_utf8_lossy(&chunks);
        assert!(
            !chunk_text.contains(secret),
            "secret leaked in chunks: {chunk_text}"
        );
        assert!(chunk_text.contains("***"), "{chunk_text}");
        assert!(
            !chunk_text.contains('\u{fffd}'),
            "corrupted utf8: {chunk_text}"
        );
    }

    /// Truly invalid bytes become U+FFFD, and an EOF-truncated sequence is
    /// flushed as U+FFFD by `flush_stream_line` rather than dropped.
    #[cfg(feature = "stream")]
    #[tokio::test]
    async fn stream_forward_invalid_and_truncated_utf8_become_replacement() {
        let spec = CommandSpec::new("tool");
        let mut line_buf = String::new();
        let mut pending: Vec<u8> = Vec::new();
        let mut sink = CollectingSink::default();
        forward_stream_chunk(
            StreamKind::Stdout,
            &[0xff, 0xfe, b'\n'],
            &mut line_buf,
            &mut pending,
            &spec,
            &mut sink,
        )
        .await
        .unwrap();
        assert_eq!(collecting_lines(&sink), vec!["\u{fffd}\u{fffd}".to_owned()]);

        let mut line_buf = String::new();
        let mut pending: Vec<u8> = Vec::new();
        let mut sink = CollectingSink::default();
        forward_stream_chunk(
            StreamKind::Stdout,
            &[b'a', 0xc3],
            &mut line_buf,
            &mut pending,
            &spec,
            &mut sink,
        )
        .await
        .unwrap();
        assert!(
            sink.events
                .iter()
                .all(|e| !matches!(e, CommandEvent::StdoutLine(_)))
        );
        flush_stream_line(
            StreamKind::Stdout,
            &mut line_buf,
            &mut pending,
            &spec,
            &mut sink,
        )
        .await
        .unwrap();
        assert_eq!(collecting_lines(&sink), vec!["a\u{fffd}".to_owned()]);
    }

    /// A >8 KiB newline-free redacted stream must bound `line_buf`:
    /// safe prefixes are emitted as chunks before EOF, a secret spanning
    /// a read boundary is redacted, and the retained tail stays small.
    #[cfg(feature = "stream")]
    #[tokio::test]
    async fn stream_forward_bounds_newline_free_redacted_line_buf() {
        let secret = "BOUNDARY-SECRET-0123456789";
        let spec = CommandSpec::new("tool")
            .args(["--token", secret])
            .redact(true);
        let payload = format!("{}{}{}", "x".repeat(8190), secret, "y".repeat(20000));
        let mut line_buf = String::new();
        let mut pending: Vec<u8> = Vec::new();
        let mut sink = CollectingSink::default();
        for chunk in payload.as_bytes().chunks(STREAM_READ_BUF) {
            forward_stream_chunk(
                StreamKind::Stdout,
                chunk,
                &mut line_buf,
                &mut pending,
                &spec,
                &mut sink,
            )
            .await
            .unwrap();
            assert!(
                line_buf.len() <= STREAM_READ_BUF + 2 * secret.len(),
                "line_buf unbounded: {} bytes retained",
                line_buf.len()
            );
        }
        // Prefixes were emitted as chunks before EOF (no newline arrived).
        let pre_flush_chunks = collecting_chunk_bytes(&sink);
        assert!(
            pre_flush_chunks.len() > STREAM_READ_BUF,
            "expected chunk events before EOF, got {} bytes",
            pre_flush_chunks.len()
        );
        flush_stream_line(
            StreamKind::Stdout,
            &mut line_buf,
            &mut pending,
            &spec,
            &mut sink,
        )
        .await
        .unwrap();
        let chunks = collecting_chunk_bytes(&sink);
        let chunk_text = String::from_utf8_lossy(&chunks);
        assert!(
            !chunk_text.contains(secret),
            "split secret leaked in concatenated chunks"
        );
        assert!(
            chunk_text.contains("***"),
            "secret not redacted: {chunk_text:.80}..."
        );
    }

    /// A complete secret crossing the desired flush cut must not be split:
    /// the cut moves back to the secret start so the whole secret stays in
    /// the retained tail and is redacted at flush, never leaked in pieces.
    #[cfg(feature = "stream")]
    #[tokio::test]
    async fn stream_forward_flush_cut_does_not_split_secret() {
        let secret = "BOUNDARY-SECRET-0123456789";
        let spec = CommandSpec::new("tool")
            .args(["--token", secret])
            .redact(true);
        // Total length makes the desired cut (len - max_secret_len) land
        // five bytes inside the secret occurrence.
        let payload = format!("{}{}{}", "x".repeat(20095), secret, "y".repeat(5));
        let mut line_buf = String::new();
        let mut pending: Vec<u8> = Vec::new();
        let mut sink = CollectingSink::default();
        forward_stream_chunk(
            StreamKind::Stdout,
            payload.as_bytes(),
            &mut line_buf,
            &mut pending,
            &spec,
            &mut sink,
        )
        .await
        .unwrap();
        // Whole secret retained in the tail, not split across the prefix.
        assert_eq!(line_buf, format!("{secret}yyyyy"));
        flush_stream_line(
            StreamKind::Stdout,
            &mut line_buf,
            &mut pending,
            &spec,
            &mut sink,
        )
        .await
        .unwrap();
        let chunks = collecting_chunk_bytes(&sink);
        let chunk_text = String::from_utf8_lossy(&chunks);
        assert!(
            !chunk_text.contains(secret),
            "crossing secret leaked: {chunk_text:.80}..."
        );
        assert!(chunk_text.contains("***"));
        // The flushed prefix is emitted as a line segment as well as a
        // chunk, so concatenating line events yields the whole redacted
        // stream (the `x` prefix plus the retained, redacted tail).
        assert_eq!(
            collecting_lines(&sink),
            vec!["x".repeat(20095), "***yyyyy".to_owned()]
        );
        assert_eq!(collecting_lines(&sink).concat(), chunk_text);
    }

    /// Regression (B1): `redact(true)` with no scrubbable secret
    /// (`max_secret_len == 0`, here a 2-byte `--token` value below
    /// `MIN_SUBSTRING_SCRUB_LEN`) on a newline-free stream that is an
    /// exact multiple of `STREAM_READ_BUF` must preserve both event
    /// forms at EOF. Previously the bounded flush drained the whole
    /// buffer as a chunk only, so `flush_stream_line` saw an empty
    /// buffer and emitted zero line events.
    #[cfg(feature = "stream")]
    #[tokio::test]
    async fn stream_forward_redacted_no_scrubbable_secret_preserves_chunk_and_lines() {
        let spec = CommandSpec::new("tool")
            .args(["--token", "ab"])
            .redact(true);
        let payload = "x".repeat(2 * STREAM_READ_BUF);
        let mut line_buf = String::new();
        let mut pending: Vec<u8> = Vec::new();
        let mut sink = CollectingSink::default();
        for chunk in payload.as_bytes().chunks(STREAM_READ_BUF) {
            forward_stream_chunk(
                StreamKind::Stdout,
                chunk,
                &mut line_buf,
                &mut pending,
                &spec,
                &mut sink,
            )
            .await
            .unwrap();
        }
        flush_stream_line(
            StreamKind::Stdout,
            &mut line_buf,
            &mut pending,
            &spec,
            &mut sink,
        )
        .await
        .unwrap();
        assert_eq!(
            collecting_chunk_bytes(&sink),
            payload.as_bytes(),
            "concatenated chunks must equal the full payload exactly once"
        );
        let lines = collecting_lines(&sink);
        assert!(
            !lines.is_empty(),
            "no StdoutLine events emitted for the newline-free stream"
        );
        assert_eq!(
            lines.concat(),
            payload,
            "concatenated line events must equal the full payload"
        );
    }

    /// Regression (B1): a secret longer than `STREAM_READ_BUF`
    /// (`max_secret_len > STREAM_READ_BUF`) on a newline-free stream
    /// exceeding `STREAM_READ_BUF + max_secret_len` must be redacted in
    /// both chunk and line events, with `line_buf` staying bounded.
    #[cfg(feature = "stream")]
    #[tokio::test]
    async fn stream_forward_redacted_long_secret_redacts_chunk_and_lines_bounded() {
        let secret = "S".repeat(9 * 1024);
        assert!(secret.len() > STREAM_READ_BUF);
        let spec = CommandSpec::new("tool")
            .args(["--token", secret.as_str()])
            .redact(true);
        let payload = format!("{}{}{}", "x".repeat(9000), secret, "y".repeat(9000));
        let expected = format!("{}***{}", "x".repeat(9000), "y".repeat(9000));
        let mut line_buf = String::new();
        let mut pending: Vec<u8> = Vec::new();
        let mut sink = CollectingSink::default();
        for chunk in payload.as_bytes().chunks(STREAM_READ_BUF) {
            forward_stream_chunk(
                StreamKind::Stdout,
                chunk,
                &mut line_buf,
                &mut pending,
                &spec,
                &mut sink,
            )
            .await
            .unwrap();
            assert!(
                line_buf.len() <= STREAM_READ_BUF + 2 * secret.len(),
                "line_buf unbounded: {} bytes retained",
                line_buf.len()
            );
        }
        flush_stream_line(
            StreamKind::Stdout,
            &mut line_buf,
            &mut pending,
            &spec,
            &mut sink,
        )
        .await
        .unwrap();
        let chunk_text = String::from_utf8(collecting_chunk_bytes(&sink)).unwrap();
        assert_eq!(chunk_text, expected, "concatenated chunks mismatch");
        assert!(
            !chunk_text.contains(secret.as_str()),
            "long secret leaked in chunk events"
        );
        let lines = collecting_lines(&sink);
        assert!(!lines.is_empty(), "no StdoutLine events emitted");
        assert_eq!(
            lines.concat(),
            expected,
            "concatenated line events mismatch"
        );
        assert!(
            !lines.concat().contains(secret.as_str()),
            "long secret leaked in line events"
        );
    }

    /// A sink that discards events, to exercise the configured streaming path.
    #[cfg(feature = "stream")]
    struct NullSink;

    #[cfg(feature = "stream")]
    #[async_trait::async_trait]
    impl CommandEventSink for NullSink {
        async fn on_event(&mut self, _event: CommandEvent) -> Result<()> {
            Ok(())
        }
    }

    #[cfg(feature = "stream")]
    #[tokio::test]
    async fn streaming_configured_default_timeout_times_out() {
        let runner = TokioRunner::builder()
            .default_timeout(Duration::from_millis(50))
            .build();
        let spec = CommandSpec::new("sleep").arg("10");
        let mut sink = NullSink;
        let result = runner.run_streaming(&spec, &mut sink).await;

        assert!(
            matches!(result, Err(Error::CommandTimeout { .. })),
            "expected CommandTimeout from configured streaming default timeout"
        );
    }

    #[cfg(feature = "stream")]
    #[tokio::test]
    async fn streaming_no_default_timeout_runs_to_completion() {
        let runner = TokioRunner::builder().no_default_timeout().build();
        let spec = CommandSpec::new("bash").args(["-c", "sleep 0.05; echo done"]);
        let mut sink = NullSink;
        let output = runner.run_streaming(&spec, &mut sink).await.unwrap();

        assert_eq!(output.stdout_trimmed(), "done");
    }

    #[cfg(feature = "stream")]
    #[tokio::test]
    async fn streaming_stdin_bytes_piped_non_utf8() {
        // The streaming path wires stdin from the same payload resolution:
        // raw bytes `stdin: Option<String>` cannot express must arrive intact.
        let runner = TokioRunner::builder().no_default_timeout().build();
        let spec = CommandSpec::new("cat").stdin_bytes([0xff, 0xfe]);
        let mut sink = NullSink;
        let output = runner.run_streaming(&spec, &mut sink).await.unwrap();

        assert!(output.success);
        assert_eq!(output.stdout, "\u{FFFD}\u{FFFD}");
    }

    #[cfg(feature = "stream")]
    #[tokio::test]
    async fn streaming_stdin_write_failure_maps_to_stdin_failed() {
        // Parity with the captured paths (and DuctRunner): a payload far
        // larger than the OS pipe buffer with a child that exits without
        // reading stdin must classify as StdinFailed, with the child killed
        // and reaped first via the shared write_stdin helper.
        let runner = TokioRunner;
        let spec = CommandSpec::new("bash")
            .args(["-c", "exit 0"])
            .stdin_bytes(vec![b'x'; 512 * 1024]);
        let mut sink = NullSink;
        let result = runner.run_streaming(&spec, &mut sink).await;
        assert!(
            matches!(result, Err(Error::StdinFailed { .. })),
            "expected StdinFailed, got {result:?}"
        );
    }

    #[cfg(feature = "stream")]
    #[tokio::test]
    async fn streaming_timeout_policy_never_ignores_default_timeout() {
        // The streaming path resolves timeouts through the same policy: the
        // 50ms runner default would kill this command, `Never` must not.
        let runner = TokioRunner::builder()
            .default_timeout(Duration::from_millis(50))
            .build();
        let spec = CommandSpec::new("bash")
            .args(["-c", "sleep 0.1; echo done"])
            .timeout_policy(crate::policy::TimeoutPolicy::Never);
        let mut sink = NullSink;
        let output = runner.run_streaming(&spec, &mut sink).await.unwrap();

        assert_eq!(output.stdout_trimmed(), "done");
    }

    /// 5.2 on the streaming path: the execution span wraps streaming runs
    /// too, carrying the program and the log-redacted display.
    #[cfg(feature = "stream")]
    #[tokio::test]
    async fn streaming_execution_span_wraps_runs() {
        let cap = crate::display::diag_capture::install();
        let runner = TokioRunner;
        let spec = CommandSpec::new("bash").args(["-c", "echo done", "--token", "secret-value"]);
        let mut sink = NullSink;
        runner.run_streaming(&spec, &mut sink).await.unwrap();
        let spans = cap.spans();
        drop(cap);
        assert_eq!(spans.len(), 1, "streaming spans: {spans:?}");
        assert!(
            spans[0].starts_with("command program=bash command=bash -c echo done --token ***"),
            "span: {}",
            spans[0]
        );
        assert!(
            !spans[0].contains("secret-value"),
            "span display must be redacted: {}",
            spans[0]
        );
    }
}
