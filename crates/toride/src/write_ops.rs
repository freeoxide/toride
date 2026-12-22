//! System write operations from the Setup, Templates, and Firewall
//! sections: one op enum, one App-driven executor, one toast/error path.
//! The TUI threads ops through queues (the SSH pattern); this module owns
//! the actual mutation, off the UI thread.

use ufw_kit::RuleSpec;
use ufw_kit::cloudflare::{
    CloudflareRanges, RangeSource, cloudflare_proxy, cloudflare_ssh_lockdown,
    fetch_cloudflare_ranges_with_defaults,
};

use crate::setup_bundles::InstallAction;
use crate::ui::helpers::abbreviate_home;
use crate::user_templates::{
    ExecDeps, ExecPaths, RollbackOptions, TemplateError, UserTemplate,
    apply_managed_firewall_rules, apply_setup_row, rollback_template, uses_cloudflare,
};

/// One system mutation requested by a TUI section.
#[derive(Debug, Clone)]
pub enum WriteOp {
    /// Execute a curated setup row's actions (installs, hints, firewall
    /// ports, units, manual steps).
    SetupRow {
        /// The recommendation id, for the manifest-attributable comments.
        row_id: String,
        /// The row's actions in display order.
        actions: Vec<InstallAction>,
    },
    /// Apply a validated user template end to end.
    TemplateApply {
        /// The parsed template.
        template: Box<UserTemplate>,
        /// Fresh apply, checkpoint resume or authorized repair.
        mode: crate::user_templates::workflow::Mode,
        /// Optional step subset for targeted repair or resume.
        only_steps: Vec<String>,
    },
    /// Bootstrap missing macOS package managers and apply the template in a
    /// child CLI process (never replacing the TUI process with `exec`).
    TemplateBootstrapApply {
        /// Template id for toast routing.
        template_id: String,
        /// Absolute path to the reviewed `.toml` template file.
        template_path: String,
    },
    /// Roll a previously applied template back (rules + services, plus the
    /// recorded packages when `uninstall_packages` is set — a destructive
    /// opt-in the confirm dialog must disclose).
    TemplateRollback {
        /// The template id whose apply state to replay.
        template_id: String,
        /// Also uninstall the packages the apply installed.
        uninstall_packages: bool,
    },
    /// Ensure a prebuilt managed rule set (label names it for the toast).
    FirewallRules {
        /// `(comment, spec)` pairs to ensure.
        rules: Vec<(String, RuleSpec)>,
        /// Comment prefixes deleted before the ensure.
        wipe_prefixes: Vec<String>,
        /// Human label for the toast.
        label: String,
    },
    /// Delete managed rules by exact comment.
    FirewallDeleteRules {
        /// Exact comments to delete.
        comments: Vec<String>,
        /// Human label for the toast.
        label: String,
    },
    /// Fetch live Cloudflare ranges, then apply the SSH lockdown preset
    /// (and optionally the proxy preset) against them.
    CloudflareSsh {
        /// Admin escape CIDRs allowed on port 22 alongside Cloudflare.
        admin: Vec<ipnet::IpNet>,
        /// Also apply the 80/443 proxy preset.
        include_proxy: bool,
        /// Human label for the toast.
        label: String,
    },
    /// Fetch live Cloudflare ranges, then apply the 80/443 proxy preset.
    CloudflareProxy {
        /// Human label for the toast.
        label: String,
    },
}

/// Why a write op failed; the message surfaces in the section toast and the
/// tag routes the failure back to the originating row.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct WriteOpError {
    /// Human-readable failure text.
    pub message: String,
    /// The failed op's [`WriteOp::tag`].
    pub tag: String,
}

/// What a completed write op tells the user.
#[derive(Debug, Clone)]
pub struct WriteOutcome {
    /// One-line summary for the toast.
    pub summary: String,
    /// Whether every step of the op succeeded. `false` when a setup row or
    /// template apply/rollback recorded per-step failures: the caller
    /// surfaces an error toast and routes the outcome as a failure instead
    /// of marking the row installed.
    pub ok: bool,
}

impl WriteOp {
    fn needs_live_ranges(&self) -> bool {
        match self {
            Self::CloudflareSsh { .. } | Self::CloudflareProxy { .. } => true,
            Self::TemplateApply { template, .. } => uses_cloudflare(template),
            _ => false,
        }
    }

    /// Stable identity routed back to the originating UI row on completion.
    #[must_use]
    pub fn tag(&self) -> String {
        match self {
            Self::SetupRow { row_id, .. } => row_id.clone(),
            Self::TemplateApply { template, .. } => format!("template:{}", template.id),
            Self::TemplateBootstrapApply { template_id, .. } => {
                format!("template:{template_id}")
            }
            Self::TemplateRollback { template_id, .. } => {
                format!("template-rollback:{template_id}")
            }
            Self::FirewallRules { label, .. }
            | Self::FirewallDeleteRules { label, .. }
            | Self::CloudflareSsh { label, .. }
            | Self::CloudflareProxy { label } => format!("firewall:{label}"),
        }
    }
}

/// Execute one write op off the UI thread: live Cloudflare ranges are
/// fetched when the op needs them, and the blocking work runs on the
/// blocking pool.
///
/// # Errors
///
/// [`WriteOpError`] wrapping the executor's failure text.
pub async fn execute_write_op(op: WriteOp) -> Result<WriteOutcome, WriteOpError> {
    let tag = op.tag();
    let ranges = if op.needs_live_ranges() {
        fetch_cloudflare_ranges_with_defaults(ranges_cache_dir().as_deref()).await
    } else {
        ufw_kit::cloudflare::embedded_fallback()
    };
    tokio::task::spawn_blocking(move || execute_blocking(op, &ranges))
        .await
        .map_err(|e| WriteOpError {
            message: format!("write task failed: {e}"),
            tag,
        })?
}

fn ranges_cache_dir() -> Option<std::path::PathBuf> {
    toride_fs::xdg::cache_dir().map(|cache| cache.join("toride").join("cloudflare"))
}

fn execute_blocking(op: WriteOp, ranges: &CloudflareRanges) -> Result<WriteOutcome, WriteOpError> {
    let tag = op.tag();
    let deps = ExecDeps::system();
    let Some(paths) = ExecPaths::system() else {
        return Err(WriteOpError {
            message: "data directory unavailable; cannot record apply state".into(),
            tag: tag.clone(),
        });
    };
    let cloudflare_wipe = cloudflare_wipe_flags_for_op(&op);
    let result = match op {
        WriteOp::SetupRow { row_id, actions } => {
            let outcome = apply_setup_row(&row_id, &actions, &deps, &paths)
                .map_err(write_error(&tag, &row_id))?;
            summarize_setup_row(
                &row_id,
                &outcome.installed,
                &outcome.present,
                &outcome.failed,
                &outcome.hints_written,
                &outcome.hints_skipped,
            )
        }
        WriteOp::TemplateApply {
            template,
            mode,
            only_steps,
        } => run_template_apply(&tag, &template, ranges, &deps, &paths, mode, only_steps)?,
        WriteOp::TemplateBootstrapApply {
            template_id,
            template_path,
        } => run_template_bootstrap_apply(&tag, &template_id, &template_path)?,
        WriteOp::TemplateRollback {
            template_id,
            uninstall_packages,
        } => {
            let outcome = rollback_template(
                &template_id,
                &deps,
                &paths,
                RollbackOptions { uninstall_packages },
            )
            .map_err(write_error(&tag, &template_id))?;
            summarize_template_rollback(&template_id, &outcome, uninstall_packages)
        }
        WriteOp::FirewallRules {
            rules,
            wipe_prefixes,
            label,
        } => {
            let (wiped, actions, backup) =
                apply_managed_firewall_rules(&rules, &wipe_prefixes, &deps, &paths)
                    .map_err(write_error(&tag, &label))?;
            WriteOutcome {
                summary: format!(
                    "{label}: {} rule(s) ensured, {wiped} stale removed (backup: {})",
                    actions.len(),
                    backup.display()
                ),
                ok: true,
            }
        }
        WriteOp::FirewallDeleteRules { comments, label } => {
            let mut deleted = 0u32;
            for comment in &comments {
                deleted += deps
                    .ufw
                    .delete_rules_by_comment(comment)
                    .map_err(ufw_error(&tag, &label))?;
            }
            WriteOutcome {
                summary: format!("{label}: {deleted} rule(s) deleted"),
                ok: true,
            }
        }
        WriteOp::CloudflareSsh {
            admin,
            include_proxy,
            label,
        } => {
            let rules = cloudflare_ssh_rules(ranges, &admin, include_proxy, &tag, &label)?;
            let wipe = cloudflare_wipe.expect("a Cloudflare SSH op carries its wipe flags");
            cloudflare_apply(&rules, wipe, &label, &tag, ranges, &deps, &paths)?
        }
        WriteOp::CloudflareProxy { label } => {
            let rules = cloudflare_rules(ranges, &tag, &label)?;
            let wipe = cloudflare_wipe.expect("a Cloudflare proxy op carries its wipe flags");
            cloudflare_apply(&rules, wipe, &label, &tag, ranges, &deps, &paths)?
        }
    };
    Ok(result)
}

fn cloudflare_rules(
    ranges: &CloudflareRanges,
    tag: &str,
    label: &str,
) -> Result<Vec<(String, RuleSpec)>, WriteOpError> {
    Ok(cloudflare_proxy(ranges)
        .map_err(ufw_error(tag, label))?
        .rules
        .into_iter()
        .map(|rule| (rule.comment.clone().unwrap_or_default(), rule))
        .collect())
}

/// The `(wipe_ssh, wipe_proxy)` flags a Cloudflare op applies with: an SSH
/// lockdown wipes only SSH rules unless it also (re-)applies the proxy
/// preset, and a proxy apply wipes only proxy rules. Deriving the proxy
/// wipe from `include_proxy` is load-bearing: wiping `toride:cf-proxy:`
/// without re-adding those rules would silently drop every 80/443 rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CloudflareWipe {
    wipe_ssh: bool,
    wipe_proxy: bool,
}

fn cloudflare_wipe_flags_for_op(op: &WriteOp) -> Option<CloudflareWipe> {
    match op {
        WriteOp::CloudflareSsh { include_proxy, .. } => Some(CloudflareWipe {
            wipe_ssh: true,
            wipe_proxy: *include_proxy,
        }),
        WriteOp::CloudflareProxy { .. } => Some(CloudflareWipe {
            wipe_ssh: false,
            wipe_proxy: true,
        }),
        _ => None,
    }
}

/// Comment prefixes a Cloudflare apply wipes before ensuring its rules,
/// in wipe order: SSH first (when `wipe_ssh`), then proxy (when
/// `wipe_proxy`). A flag left `false` leaves that namespace untouched.
fn cloudflare_wipe_prefixes(wipe: CloudflareWipe) -> Vec<String> {
    let mut prefixes = Vec::new();
    if wipe.wipe_ssh {
        prefixes.push(ufw_kit::cloudflare::CF_SSH_COMMENT_PREFIX.to_string());
    }
    if wipe.wipe_proxy {
        prefixes.push(ufw_kit::cloudflare::CF_PROXY_COMMENT_PREFIX.to_string());
    }
    prefixes
}

/// The rules a Cloudflare SSH lockdown apply ensures: the SSH lockdown
/// preset always, plus the proxy preset when `include_proxy` is set (the
/// only case where the apply also wipes the proxy namespace).
fn cloudflare_ssh_rules(
    ranges: &CloudflareRanges,
    admin: &[ipnet::IpNet],
    include_proxy: bool,
    tag: &str,
    label: &str,
) -> Result<Vec<(String, RuleSpec)>, WriteOpError> {
    let mut rules = cloudflare_ssh_lockdown(ranges, admin)
        .map_err(ufw_error(tag, label))?
        .rules
        .into_iter()
        .map(|rule| (rule.comment.clone().unwrap_or_default(), rule))
        .collect::<Vec<_>>();
    if include_proxy {
        rules.extend(cloudflare_rules(ranges, tag, label)?);
    }
    Ok(rules)
}

fn cloudflare_apply(
    rules: &[(String, RuleSpec)],
    wipe: CloudflareWipe,
    label: &str,
    tag: &str,
    ranges: &CloudflareRanges,
    deps: &ExecDeps,
    paths: &ExecPaths,
) -> Result<WriteOutcome, WriteOpError> {
    let prefixes = cloudflare_wipe_prefixes(wipe);
    let (wiped, actions, backup) = apply_managed_firewall_rules(rules, &prefixes, deps, paths)
        .map_err(write_error(tag, label))?;
    let source = match ranges.source {
        RangeSource::Live => "live",
        RangeSource::Embedded => "EMBEDDED 2024 SNAPSHOT — refresh the fetch",
    };
    Ok(WriteOutcome {
        summary: format!(
            "{label}: {} rule(s) ensured from {} ranges, {wiped} stale removed (backup: {})",
            actions.len(),
            source,
            backup.display()
        ),
        ok: true,
    })
}

fn write_error<'a>(tag: &'a str, owner: &'a str) -> impl Fn(TemplateError) -> WriteOpError + 'a {
    move |error| WriteOpError {
        message: format!("{owner}: {error}"),
        tag: tag.to_string(),
    }
}

fn ufw_error<'a>(tag: &'a str, owner: &'a str) -> impl Fn(ufw_kit::Error) -> WriteOpError + 'a {
    move |error| WriteOpError {
        message: format!("{owner}: {error}"),
        tag: tag.to_string(),
    }
}

/// One footer line for a setup row: install counts, then the first failure,
/// then what became of the row's config hint. A hint whose file already
/// exists is never merged on purpose, so the toast is the only place the
/// user learns there is a snippet to add by hand.
fn summarize_setup_row(
    row_id: &str,
    installed: &[String],
    present: &[String],
    failed: &[String],
    hints_written: &[std::path::PathBuf],
    hints_skipped: &[std::path::PathBuf],
) -> WriteOutcome {
    use std::fmt::Write as _;

    let mut summary = format!(
        "{row_id}: {} installed, {} already present",
        installed.len(),
        present.len()
    );
    if let Some(first) = failed.first() {
        summary.push_str(", FAILED: ");
        summary.push_str(first);
        if failed.len() > 1 {
            let _ = write!(summary, " (+{} more)", failed.len() - 1);
        }
    }
    if let Some(path) = hints_written.first() {
        let _ = write!(
            summary,
            ", config hint written to {}",
            abbreviate_home(path)
        );
    }
    if let Some(path) = hints_skipped.first() {
        let _ = write!(
            summary,
            ", {} exists: merge the config hint by hand",
            abbreviate_home(path)
        );
    }
    WriteOutcome {
        summary,
        ok: failed.is_empty(),
    }
}

fn run_template_apply(
    tag: &str,
    template: &UserTemplate,
    ranges: &CloudflareRanges,
    deps: &ExecDeps,
    paths: &ExecPaths,
    mode: crate::user_templates::workflow::Mode,
    only_steps: Vec<String>,
) -> Result<WriteOutcome, WriteOpError> {
    let subset: Option<std::collections::BTreeSet<String>> = if only_steps.is_empty() {
        None
    } else {
        Some(only_steps.into_iter().collect())
    };
    let outcome = crate::user_templates::exec::recovery::run_template_selected(
        template,
        ranges,
        deps,
        paths,
        mode,
        subset.as_ref(),
    )
    .map_err(write_error(tag, &template.id))?;
    Ok(summarize_template_apply(&template.id, &outcome))
}

fn run_template_bootstrap_apply(
    tag: &str,
    template_id: &str,
    template_path: &str,
) -> Result<WriteOutcome, WriteOpError> {
    if !cfg!(target_os = "macos") {
        return Err(WriteOpError {
            message: format!("{template_id}: manager bootstrap is only available on macOS"),
            tag: tag.to_string(),
        });
    }
    let exe = std::env::current_exe().map_err(|e| WriteOpError {
        message: format!("{template_id}: cannot locate toride binary: {e}"),
        tag: tag.to_string(),
    })?;
    let output = std::process::Command::new(exe)
        .args(["apply", template_path, "--yes", "--bootstrap"])
        .output()
        .map_err(|e| WriteOpError {
            message: format!("{template_id}: bootstrap failed to start: {e}"),
            tag: tag.to_string(),
        })?;
    if output.status.success() {
        Ok(WriteOutcome {
            summary: format!("{template_id}: bootstrapped managers and applied"),
            ok: true,
        })
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr
            .lines()
            .rev()
            .find(|line| !line.trim().is_empty())
            .unwrap_or("bootstrap exited unsuccessfully");
        Ok(WriteOutcome {
            summary: format!("{template_id}: bootstrap FAILED: {detail}"),
            ok: false,
        })
    }
}

fn summarize_template_apply(
    id: &str,
    outcome: &crate::user_templates::ApplyOutcome,
) -> WriteOutcome {
    use std::fmt::Write as _;

    let mut summary = format!(
        "{id}: {} package(s), {} rule(s), {} file(s), {} service step(s)",
        outcome.packages_installed.len() + outcome.packages_present.len(),
        outcome.firewall_actions.len(),
        outcome.files_written.len(),
        outcome.service_actions.len()
    );
    if !outcome.blocked.is_empty() {
        summary.push_str(", blocked: ");
        summary.push_str(&outcome.blocked.join(", "));
    }
    if !outcome.warnings.is_empty() {
        summary.push_str(", warnings: ");
        summary.push_str(&outcome.warnings.join("; "));
    }
    if let Some(first) = outcome.packages_failed.first() {
        let mut failed = format!("package FAILED: {first}");
        if outcome.packages_failed.len() > 1 {
            let _ = write!(failed, " (+{} more)", outcome.packages_failed.len() - 1);
        }
        summary = format!("{failed} ({summary})");
    }
    WriteOutcome {
        summary,
        ok: outcome.packages_failed.is_empty() && outcome.blocked.is_empty(),
    }
}

fn summarize_template_rollback(
    id: &str,
    outcome: &crate::user_templates::RollbackOutcome,
    uninstall_packages: bool,
) -> WriteOutcome {
    use std::fmt::Write as _;
    let mut summary = format!(
        "rolled back {id}: {} rule(s) deleted, {} service action(s)",
        outcome.rules_deleted.len(),
        outcome.service_actions.len()
    );
    if uninstall_packages {
        let _ = write!(
            summary,
            ", {} package(s) uninstalled",
            outcome.packages_uninstalled.len()
        );
        if let Some(first) = outcome.packages_failed.first() {
            summary.push_str(", uninstall FAILED: ");
            summary.push_str(first);
        }
    } else {
        let _ = write!(
            summary,
            ", {} package(s) left installed",
            outcome.packages_left.len()
        );
    }
    if let Some(first) = outcome.service_failures.first() {
        summary.push_str(", service FAILED: ");
        summary.push_str(first);
        if outcome.service_failures.len() > 1 {
            let _ = write!(summary, " (+{} more)", outcome.service_failures.len() - 1);
        }
    }
    WriteOutcome {
        summary,
        ok: outcome.service_failures.is_empty() && outcome.packages_failed.is_empty(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn row(hints_written: &[&str], hints_skipped: &[&str]) -> String {
        let written: Vec<PathBuf> = hints_written.iter().map(PathBuf::from).collect();
        let skipped: Vec<PathBuf> = hints_skipped.iter().map(PathBuf::from).collect();
        summarize_setup_row(
            "qol-direnv",
            &["direnv".to_string()],
            &[],
            &[],
            &written,
            &skipped,
        )
        .summary
    }

    #[test]
    fn a_written_hint_names_its_file() {
        let _guard = crate::test_env::lock_blocking();
        let home = dirs::home_dir().expect("home dir known in tests");
        let rc = home.join(".zshrc");
        assert_eq!(
            row(&[rc.to_str().expect("a UTF-8 home")], &[]),
            "qol-direnv: 1 installed, 0 already present, config hint written to ~/.zshrc"
        );
    }

    #[test]
    fn a_skipped_hint_says_the_file_exists() {
        let _guard = crate::test_env::lock_blocking();
        let home = dirs::home_dir().expect("home dir known in tests");
        let rc = home.join(".bashrc");
        assert_eq!(
            row(&[], &[rc.to_str().expect("a UTF-8 home")]),
            "qol-direnv: 1 installed, 0 already present, ~/.bashrc exists: merge the config hint by hand"
        );
    }

    #[test]
    fn a_row_without_hints_keeps_its_short_summary() {
        assert_eq!(row(&[], &[]), "qol-direnv: 1 installed, 0 already present");
    }

    fn ssh_op(include_proxy: bool) -> WriteOp {
        WriteOp::CloudflareSsh {
            admin: Vec::new(),
            include_proxy,
            label: "Cloudflare SSH lockdown".to_string(),
        }
    }

    fn wipe_prefixes_for(op: &WriteOp) -> Vec<String> {
        let wipe = cloudflare_wipe_flags_for_op(op).expect("cloudflare ops carry wipe flags");
        cloudflare_wipe_prefixes(wipe)
    }

    /// Regression: an SSH-only lockdown must wipe `toride:cf-ssh:*` and
    /// must NEVER delete existing `toride:cf-proxy:*` (80/443) rules.
    #[test]
    fn cloudflare_ssh_without_proxy_never_wipes_proxy_rules() {
        let op = ssh_op(false);
        let prefixes = wipe_prefixes_for(&op);
        assert_eq!(
            prefixes,
            vec![ufw_kit::cloudflare::CF_SSH_COMMENT_PREFIX.to_string()]
        );
        assert!(
            !prefixes
                .iter()
                .any(|p| p == ufw_kit::cloudflare::CF_PROXY_COMMENT_PREFIX)
        );

        let ranges = ufw_kit::cloudflare::embedded_fallback();
        let admin = vec!["203.0.113.7/32".parse::<ipnet::IpNet>().unwrap()];
        let rules = cloudflare_ssh_rules(&ranges, &admin, false, "tag", "label").unwrap();
        assert_eq!(rules.len(), ranges.v4.len() + admin.len());
        assert!(rules.iter().all(|(comment, _)| comment
            .starts_with(ufw_kit::cloudflare::CF_SSH_COMMENT_PREFIX)));
        assert!(
            !rules
                .iter()
                .any(|(comment, _)| comment
                    .starts_with(ufw_kit::cloudflare::CF_PROXY_COMMENT_PREFIX))
        );
    }

    /// With the proxy preset included, the SSH lockdown wipes and
    /// re-adds BOTH namespaces.
    #[test]
    fn cloudflare_ssh_with_proxy_wipes_and_readds_both() {
        let op = ssh_op(true);
        let prefixes = wipe_prefixes_for(&op);
        assert_eq!(
            prefixes,
            vec![
                ufw_kit::cloudflare::CF_SSH_COMMENT_PREFIX.to_string(),
                ufw_kit::cloudflare::CF_PROXY_COMMENT_PREFIX.to_string(),
            ]
        );

        let ranges = ufw_kit::cloudflare::embedded_fallback();
        let admin = vec!["203.0.113.7/32".parse::<ipnet::IpNet>().unwrap()];
        let rules = cloudflare_ssh_rules(&ranges, &admin, true, "tag", "label").unwrap();
        let ssh_rules = rules
            .iter()
            .filter(|(comment, _)| comment.starts_with(ufw_kit::cloudflare::CF_SSH_COMMENT_PREFIX))
            .count();
        let proxy_rules = rules
            .iter()
            .filter(|(comment, _)| {
                comment.starts_with(ufw_kit::cloudflare::CF_PROXY_COMMENT_PREFIX)
            })
            .count();
        assert_eq!(ssh_rules, ranges.v4.len() + admin.len());
        assert_eq!(proxy_rules, ranges.v4.len() * 2);
    }

    #[test]
    fn cloudflare_proxy_op_wipes_only_proxy_rules() {
        let op = WriteOp::CloudflareProxy {
            label: "Cloudflare proxy".to_string(),
        };
        assert_eq!(
            wipe_prefixes_for(&op),
            vec![ufw_kit::cloudflare::CF_PROXY_COMMENT_PREFIX.to_string()]
        );
    }

    #[test]
    fn setup_row_outcome_is_not_ok_when_a_package_failed() {
        let outcome = summarize_setup_row("row", &[], &[], &["direnv: boom".to_string()], &[], &[]);
        assert!(!outcome.ok, "a failed package must not read as success");
    }

    #[test]
    fn setup_row_outcome_is_not_ok_when_a_hint_failed() {
        let outcome = summarize_setup_row(
            "row",
            &["direnv".to_string()],
            &[],
            &["hint ~/.zshrc: No such file or directory".to_string()],
            &[],
            &[],
        );
        assert!(!outcome.ok, "a failed hint must not read as success");
    }

    #[test]
    fn setup_row_outcome_is_ok_when_nothing_failed() {
        let outcome = summarize_setup_row("row", &["direnv".to_string()], &[], &[], &[], &[]);
        assert!(outcome.ok);
    }

    #[test]
    fn template_apply_outcome_is_not_ok_when_a_package_failed() {
        let outcome = crate::user_templates::ApplyOutcome {
            packages_failed: vec!["ripgrep: boom".to_string()],
            ..crate::user_templates::ApplyOutcome::default()
        };
        assert!(!summarize_template_apply("tpl", &outcome).ok);
    }

    #[test]
    fn template_rollback_outcome_is_not_ok_when_a_service_failed() {
        let outcome = crate::user_templates::RollbackOutcome {
            service_failures: vec!["stop fake.service: boom".to_string()],
            ..crate::user_templates::RollbackOutcome::default()
        };
        assert!(!summarize_template_rollback("tpl", &outcome, false).ok);
    }

    #[test]
    fn template_rollback_outcome_is_not_ok_when_a_package_uninstall_failed() {
        let outcome = crate::user_templates::RollbackOutcome {
            packages_failed: vec!["ripgrep: boom".to_string()],
            ..crate::user_templates::RollbackOutcome::default()
        };
        assert!(!summarize_template_rollback("tpl", &outcome, true).ok);
    }

    #[test]
    fn summarize_template_rollback_includes_service_failures_and_count() {
        let outcome = crate::user_templates::RollbackOutcome {
            service_failures: vec!["stop a: boom".to_string(), "stop b: denied".to_string()],
            ..crate::user_templates::RollbackOutcome::default()
        };
        let res = summarize_template_rollback("tpl", &outcome, false);
        assert!(!res.ok);
        assert!(res.summary.contains("service FAILED: stop a: boom (+1 more)"));
    }

    #[test]
    fn summarize_template_apply_includes_warnings_and_extra_failed_count() {
        let outcome = crate::user_templates::ApplyOutcome {
            packages_failed: vec!["a: boom".to_string(), "b: timeout".to_string()],
            warnings: vec!["embedded ranges".to_string()],
            ..crate::user_templates::ApplyOutcome::default()
        };
        let res = summarize_template_apply("tpl", &outcome);
        assert!(!res.ok);
        assert!(res.summary.contains("package FAILED: a: boom (+1 more)"));
        assert!(res.summary.contains("warnings: embedded ranges"));
    }

    #[test]
    fn summarize_setup_row_includes_extra_failed_count() {
        let res = summarize_setup_row(
            "row",
            &[],
            &[],
            &["a: boom".to_string(), "b: fail".to_string(), "c: err".to_string()],
            &[],
            &[],
        );
        assert!(!res.ok);
        assert!(res.summary.contains("FAILED: a: boom (+2 more)"));
    }
}
