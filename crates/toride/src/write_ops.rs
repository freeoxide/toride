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
    apply_managed_firewall_rules, apply_setup_row, apply_template, rollback_template,
    uses_cloudflare,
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
        template: UserTemplate,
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
}

impl WriteOp {
    fn needs_live_ranges(&self) -> bool {
        match self {
            Self::CloudflareSsh { .. } | Self::CloudflareProxy { .. } => true,
            Self::TemplateApply { template } => uses_cloudflare(template),
            _ => false,
        }
    }

    /// Stable identity routed back to the originating UI row on completion.
    #[must_use]
    pub fn tag(&self) -> String {
        match self {
            Self::SetupRow { row_id, .. } => row_id.clone(),
            Self::TemplateApply { template } => format!("template:{}", template.id),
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
        WriteOp::TemplateApply { template } => {
            let outcome = apply_template(&template, ranges, &deps, &paths)
                .map_err(write_error(&tag, &template.id))?;
            summarize_template_apply(&template.id, &outcome)
        }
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
            }
        }
        WriteOp::CloudflareSsh {
            admin,
            include_proxy,
            label,
        } => {
            let mut rules = cloudflare_ssh_lockdown(ranges, &admin)
                .map_err(ufw_error(&tag, &label))?
                .rules
                .into_iter()
                .map(|rule| (rule.comment.clone().unwrap_or_default(), rule))
                .collect::<Vec<_>>();
            if include_proxy {
                rules.extend(cloudflare_rules(ranges, &tag, &label)?);
            }
            cloudflare_apply(&rules, true, &label, &tag, ranges, &deps, &paths)?
        }
        WriteOp::CloudflareProxy { label } => {
            let rules = cloudflare_rules(ranges, &tag, &label)?;
            cloudflare_apply(&rules, false, &label, &tag, ranges, &deps, &paths)?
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

fn cloudflare_apply(
    rules: &[(String, RuleSpec)],
    ssh_too: bool,
    label: &str,
    tag: &str,
    ranges: &CloudflareRanges,
    deps: &ExecDeps,
    paths: &ExecPaths,
) -> Result<WriteOutcome, WriteOpError> {
    let mut prefixes = Vec::new();
    if ssh_too {
        prefixes.push(ufw_kit::cloudflare::CF_SSH_COMMENT_PREFIX.to_string());
    }
    prefixes.push(ufw_kit::cloudflare::CF_PROXY_COMMENT_PREFIX.to_string());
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
    WriteOutcome { summary }
}

fn summarize_template_apply(
    id: &str,
    outcome: &crate::user_templates::ApplyOutcome,
) -> WriteOutcome {
    let mut summary = format!(
        "{id}: {} package(s), {} rule(s), {} file(s), {} service step(s)",
        outcome.packages_installed.len() + outcome.packages_present.len(),
        outcome.firewall_actions.len(),
        outcome.files_written.len(),
        outcome.service_actions.len()
    );
    if let Some(first) = outcome.packages_failed.first() {
        summary.push_str(", package FAILED: ");
        summary.push_str(first);
    }
    WriteOutcome { summary }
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
    WriteOutcome { summary }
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
        let home = dirs::home_dir().expect("home dir known in tests");
        let rc = home.join(".zshrc");
        assert_eq!(
            row(&[rc.to_str().expect("a UTF-8 home")], &[]),
            "qol-direnv: 1 installed, 0 already present, config hint written to ~/.zshrc"
        );
    }

    #[test]
    fn a_skipped_hint_says_the_file_exists() {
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
}
