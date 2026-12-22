//! Template and setup-row execution: the only `user_templates` code that
//! mutates the system. Packages route through the toride-apps facade,
//! firewall rules through a sudo-wrapped ufw-kit client, systemd steps
//! through toride-service over a sudo-wrapped runner, and config files
//! through the setup-hint `O_EXCL` contract.

pub mod recovery;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use toride_apps::{
    AppInstallOptions, AppUninstallOptions, Apps, AppsBlocking, AppsError, BackendId,
    EnsureAppOutcome, Error as AppsFacadeError, InstallMethod, InstallOptions, Target, TorideId,
    UninstallAppOutcome, backends::DirectBackend, plan_install,
};
use ufw_kit::cloudflare::CloudflareRanges;
use ufw_kit::paths::UfwPaths;
use ufw_kit::{Action, Address, Direction, Protocol, RuleSpec};

use super::model::{
    ServiceState, TemplateError, TemplatePackage, UserTemplate, cf_preset_wipe_prefixes,
    package_app, template_wipe_prefix, write_file_step,
};
use crate::setup_bundles::{ConfigHint, HintResult, InstallAction, registry_app};
use crate::ssh_data::{SshdSetting, apply_sshd_setting, guard_sshd_auth_lockout};

/// Injected execution seams: the real constructors live in
/// [`ExecDeps::system`]; tests substitute runners and the manifest path.
pub struct ExecDeps {
    /// Command seam for the toride-apps facade.
    pub apps_runner: toride_apps::CommandRunner,
    /// Firewall write client (sudo-elevating in production).
    pub ufw: ufw_kit::Ufw,
    /// ufw config paths the pre-apply backup reads (`/etc/ufw` in
    /// production, a temp root in tests).
    pub ufw_paths: UfwPaths,
    /// Source of the systemd runner.
    pub service_runner: ServiceRunner,
    /// Unit-file root override for tests (`None` = `/etc/systemd/system`).
    pub units_root: Option<PathBuf>,
    /// Manifest store override for tests (`None` = the platform default).
    pub manifest_path: Option<String>,
    /// Direct-download install dir override for tests (`None` = the
    /// detected default `~/.local/bin`, which tests must not write to).
    pub direct_install_dir: Option<PathBuf>,
}

/// Where the systemd runner comes from.
#[derive(Clone)]
pub enum ServiceRunner {
    /// `systemctl` under `sudo -n`.
    System,
    /// A shared runner for tests.
    Shared(Arc<dyn toride_runner::Runner>),
}

impl ExecDeps {
    /// The production seam set: sudo-wrapped ufw and systemctl clients and
    /// the default apps runner.
    #[must_use]
    pub fn system() -> Self {
        Self {
            apps_runner: toride_apps::CommandRunner::builder().build(),
            ufw: ufw_kit::Ufw::with_runner(ufw_kit::sudo::SudoCommandRunner::wrap(
                ufw_kit::command::DuctRunner::new(),
            )),
            ufw_paths: UfwPaths::default(),
            service_runner: ServiceRunner::System,
            units_root: None,
            manifest_path: None,
            direct_install_dir: None,
        }
    }

    fn apps(&self) -> Result<AppsBlocking, TemplateError> {
        let mut builder = Apps::builder().runner(self.apps_runner.clone());
        if let Some(path) = &self.manifest_path {
            builder = builder.manifest_path(path.clone());
        }
        let mut builder = builder.detect_backends().map_err(TemplateError::from)?;
        if let Some(dir) = &self.direct_install_dir {
            let utf8 = dir
                .to_str()
                .ok_or_else(|| TemplateError::Io("direct install dir is not UTF-8".into()))?;
            builder = builder.direct(DirectBackend::at(utf8));
        }
        let apps = builder.build().map_err(TemplateError::from)?;
        Ok(AppsBlocking::new(apps))
    }

    fn service_manager(&self) -> toride_service::ServiceManager {
        let runner: Box<dyn toride_runner::Runner> = match &self.service_runner {
            ServiceRunner::System => {
                Box::new(toride_runner::SudoRunner::wrap(toride_runner::DuctRunner))
            }
            ServiceRunner::Shared(shared) => Box::new(SharedRunner(Arc::clone(shared))),
        };
        match &self.units_root {
            Some(root) => toride_service::ServiceManager::with_units_root(runner, root.clone()),
            None => toride_service::ServiceManager::new(runner),
        }
    }
}

struct SharedRunner(Arc<dyn toride_runner::Runner>);

impl toride_runner::Runner for SharedRunner {
    fn run(
        &self,
        spec: &toride_runner::CommandSpec,
    ) -> Result<toride_runner::CommandOutput, toride_runner::Error> {
        self.0.run(spec)
    }
}

/// Directory roots for firewall backups and template apply-state files.
#[derive(Debug, Clone)]
pub struct ExecPaths {
    /// Firewall config backups land under here, one `timestamp/` dir per
    /// mutating apply.
    pub backup_dir: PathBuf,
    /// `templates-state/<id>.json` apply records live here.
    pub state_dir: PathBuf,
}

impl ExecPaths {
    /// The platform roots under `data_dir/toride/`, when it resolves.
    #[must_use]
    pub fn system() -> Option<Self> {
        let data = toride_fs::xdg::data_dir()?;
        Some(Self {
            backup_dir: data.join("toride").join("ufw-backups"),
            state_dir: data.join("toride").join("templates-state"),
        })
    }

    /// Roots under an arbitrary data directory (tests).
    #[must_use]
    pub fn under(data_root: &Path) -> Self {
        Self {
            backup_dir: data_root.join("ufw-backups"),
            state_dir: data_root.join("templates-state"),
        }
    }
}

/// What one template apply did.
#[derive(Debug, Clone, Default)]
pub struct ApplyOutcome {
    /// Unfinished steps and their dependencies.
    pub blocked: Vec<String>,
    /// Completed steps reused on resume.
    pub reused: Vec<String>,
    /// Packages the facade installed, as `<name>: <backend>` lines.
    pub packages_installed: Vec<String>,
    /// Packages the facade found already satisfying the request.
    pub packages_present: Vec<String>,
    /// Packages that failed, as `<name>: <reason>` lines.
    pub packages_failed: Vec<String>,
    /// The ufw-kit apply reports, one line per rule.
    pub firewall_actions: Vec<String>,
    /// The pre-apply backup directory, when firewall rules were applied.
    pub firewall_backup_dir: Option<PathBuf>,
    /// Rules deleted because a re-apply superseded them.
    pub rules_deleted_on_reapply: u32,
    /// `sshd_config` directive writes, as `set <Directive> = "<value>"`.
    pub sshd_actions: Vec<String>,
    /// Config files written.
    pub files_written: Vec<PathBuf>,
    /// Config files skipped because they already existed.
    pub files_skipped: Vec<PathBuf>,
    /// Human descriptions of the systemd actions.
    pub service_actions: Vec<String>,
    /// Manual steps the user must perform, verbatim.
    pub manual: Vec<String>,
    /// Degraded-but-continued conditions.
    pub warnings: Vec<String>,
    /// The apply-state record persisted for rollback.
    pub state: Option<TemplateApplyState>,
}

/// The persisted apply record a rollback replays.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TemplateApplyState {
    /// Per-step recovery checkpoints, retained alongside rollback ownership.
    #[serde(default)]
    pub journal: super::workflow::Journal,
    /// Template the record belongs to.
    pub template_id: String,
    /// Unix seconds of the apply.
    pub applied_at: u64,
    /// Exact firewall comments the apply owns, in apply order.
    pub rule_comments: Vec<String>,
    /// `sshd_config` directives the apply wrote, as `set <Directive> =
    /// "<value>"`. Informational only: a rollback reports these left in
    /// place (no undo exists for `sshd_config` edits).
    #[serde(default)]
    pub sshd_applied: Vec<String>,
    /// The pre-apply backup directory, when one was made.
    pub backup_dir: Option<String>,
    /// Packages the facade installed (rollback reports them left-installed,
    /// or uninstalls them in uninstall mode).
    pub packages_installed: Vec<String>,
    /// Registry manifest keys of `packages_installed`, in the same order:
    /// the ids an uninstall-mode rollback replays through the facade.
    /// `#[serde(default)]` keeps records written before uninstall mode
    /// existed loadable (their ids re-derive from the package names).
    #[serde(default)]
    pub packages_installed_ids: Vec<String>,
    /// Units `deploy_unit` wrote (rollback stops and disables these).
    pub services_deployed: Vec<String>,
    /// Units the apply enabled (rollback disables these).
    pub services_enabled: Vec<String>,
    /// Units the apply started (rollback stops these).
    pub services_started: Vec<String>,
}

/// What one rollback did.
#[derive(Debug, Clone, Default)]
pub struct RollbackOutcome {
    /// `(comment, deleted count)` for every comment removal.
    pub rules_deleted: Vec<(String, u32)>,
    /// Human descriptions of the systemd undo actions.
    pub service_actions: Vec<String>,
    /// Undo actions that failed, with reasons.
    pub service_failures: Vec<String>,
    /// Packages reported left-installed (default mode).
    pub packages_left: Vec<String>,
    /// Packages an uninstall-mode rollback removed, as `<name>: <detail>`
    /// lines.
    pub packages_uninstalled: Vec<String>,
    /// Package uninstalls that failed, as `<name>: <reason>` lines
    /// (uninstall mode): a foreign or vanished install degrades here
    /// instead of aborting the rule/service undo.
    pub packages_failed: Vec<String>,
    /// `sshd_config` directives the apply wrote, reported left in place.
    pub sshd_left: Vec<String>,
    /// The backup directory from the apply, if recorded.
    pub backup_dir: Option<String>,
}

/// Which parts of an apply a rollback undoes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RollbackOptions {
    /// Also uninstall the packages the apply installed, through the
    /// toride-apps facade. Each uninstall replays the install manifest's
    /// own record (never re-planned); a failure — record gone, foreign
    /// install, elevation missing — degrades to a per-package failure
    /// line and never aborts the rule/service undo. Distro packages need
    /// root, same as the install path.
    pub uninstall_packages: bool,
}

/// Apply a validated template end to end: backup, wipe the template's
/// managed firewall comments, install packages, ensure rules, write files,
/// then drive services. The apply state is persisted immediately after
/// every rollback-relevant mutation — the package installs, backup
/// creation, each ensured rule, each unit deploy, each service state
/// change — so a failure partway through leaves an accurate on-disk record
/// of what already mutated instead of losing the apply to
/// [`TemplateError::NoApplyState`] on rollback.
///
/// Package failures do not abort the apply (each failure lands in
/// [`ApplyOutcome::packages_failed`]); a firewall or service failure does.
///
/// # Errors
///
/// [`TemplateError`] for any fatal step, with the ufw/app/fs/service
/// sources preserved.
pub fn apply_template(
    template: &UserTemplate,
    ranges: &CloudflareRanges,
    deps: &ExecDeps,
    paths: &ExecPaths,
) -> Result<ApplyOutcome, TemplateError> {
    recovery::run_template(template, ranges, deps, paths, super::workflow::Mode::Apply)
}

fn apply_policy(
    template: &UserTemplate,
    ranges: &CloudflareRanges,
    deps: &ExecDeps,
    paths: &ExecPaths,
    state: &mut TemplateApplyState,
    outcome: &mut ApplyOutcome,
) -> Result<(), TemplateError> {
    let rules = template
        .firewall_rules(ranges)
        .map_err(|e| TemplateError::Plan(template.id.clone(), Box::new(e)))?;
    if !rules.is_empty() || !cf_preset_wipe_prefixes(&template.presets).is_empty() {
        apply_firewall(
            &rules,
            &template_wipe_prefix(&template.id),
            &cf_preset_wipe_prefixes(&template.presets),
            deps,
            paths,
            outcome,
            state,
        )?;
    }

    apply_sshd_steps(
        &template.sshd,
        &template.id,
        state,
        outcome,
        paths,
        sshd_edit_blocking,
    )?;

    Ok(())
}

/// Push `item` unless the list already holds it: re-applies re-record the
/// same rule comments, units, and directives, and duplicates would make
/// a rollback delete or undo the same entry twice.
fn push_unique(list: &mut Vec<String>, item: String) {
    if !list.contains(&item) {
        list.push(item);
    }
}

/// Apply `[[sshd]]` steps in order through the injectable `edit` seam,
/// persisting the apply state after EACH successful edit: a failure on a
/// later step must not lose the earlier `sshd_config` writes from the
/// rollback record. Production passes [`sshd_edit_blocking`]; tests drive
/// a fake editor.
pub(crate) fn apply_sshd_steps(
    steps: &[SshdSetting],
    template_id: &str,
    state: &mut TemplateApplyState,
    outcome: &mut ApplyOutcome,
    paths: &ExecPaths,
    mut edit: impl FnMut(SshdSetting) -> Result<(), toride_ssh::Error>,
) -> Result<(), TemplateError> {
    for step in steps {
        edit(*step).map_err(|e| {
            TemplateError::Exec(template_id.to_string(), Box::new(TemplateError::Sshd(e)))
        })?;
        let description = step.description();
        push_unique(&mut state.sshd_applied, description.clone());
        outcome.sshd_actions.push(description);
        persist_state(state, paths)?;
    }
    Ok(())
}

/// Apply one curated setup row: installs through the facade, hints through
/// the `O_EXCL` writer, units through deploy, firewall ports through the
/// sudo-wrapped client, manual steps reported. The firewall portion records
/// `templates-state/<row_id>.json` at every rollback-relevant boundary (see
/// [`apply_template`]), so a firewall apply that fails partway — and the
/// completed one — can be rolled back with [`rollback_template`].
///
/// # Errors
///
/// [`TemplateError`] when a firewall step or a unit deploy fails; package
/// and hint failures are reported per step instead of aborting.
pub fn apply_setup_row(
    row_id: &str,
    actions: &[InstallAction],
    deps: &ExecDeps,
    paths: &ExecPaths,
) -> Result<SetupRowOutcome, TemplateError> {
    let mut outcome = SetupRowOutcome::default();
    let mut firewall_rules: Vec<(String, RuleSpec)> = Vec::new();

    if actions
        .iter()
        .any(|action| matches!(action, InstallAction::Install(_)))
    {
        let mut apps = deps.apps()?;
        for action in actions {
            if let InstallAction::Install(spec) = action {
                match install_inner(spec.name, &spec.method, &mut apps) {
                    PackageResult::Installed(line) => outcome.installed.push(line),
                    PackageResult::Present(line) => outcome.present.push(line),
                    PackageResult::Failed(line)
                    | PackageResult::Retryable(line)
                    | PackageResult::Unverified(line) => outcome.failed.push(line),
                }
            }
        }
    }

    for (idx, action) in actions.iter().enumerate() {
        match action {
            InstallAction::Install(_) => {}
            InstallAction::Hint(hint) => match apply_hint_step(hint) {
                Ok(HintResult::Written { path }) => outcome.hints_written.push(path),
                Ok(HintResult::SkippedExisting { path }) => {
                    outcome.hints_skipped.push(path);
                }
                Err(error) => outcome
                    .failed
                    .push(format!("hint {} ({}): {error}", hint.id, hint.path)),
            },
            InstallAction::Manual { instructions } => {
                outcome.manual.push((*instructions).to_string());
            }
            InstallAction::Unit { name, contents } => {
                deps.service_manager()
                    .deploy_unit(name, contents)
                    .map_err(TemplateError::from)?;
                outcome
                    .units_deployed
                    .push(format!("{name} (reload, enable, start)"));
            }
            InstallAction::Firewall { spec } => {
                let comment = format!("toride:setup:{row_id}:{idx}:");
                let spec = build_setup_firewall_spec(spec, &comment).map_err(|e| {
                    TemplateError::Invalid {
                        id: row_id.to_string(),
                        detail: format!("firewall step {idx} failed validation: {e}"),
                    }
                })?;
                firewall_rules.push((comment, spec));
            }
        }
    }

    if !firewall_rules.is_empty() {
        let mut apply_outcome = ApplyOutcome::default();
        let mut state = TemplateApplyState {
            template_id: row_id.to_string(),
            applied_at: unix_now(),
            rule_comments: Vec::new(),
            sshd_applied: Vec::new(),
            backup_dir: None,
            packages_installed: Vec::new(),
            packages_installed_ids: Vec::new(),
            services_deployed: Vec::new(),
            services_enabled: Vec::new(),
            services_started: Vec::new(),
            journal: super::workflow::Journal::default(),
        };
        apply_firewall(
            &firewall_rules,
            &format!("toride:setup:{row_id}:"),
            &[],
            deps,
            paths,
            &mut apply_outcome,
            &mut state,
        )?;
        outcome.firewall_actions = apply_outcome.firewall_actions;
        outcome.warnings.extend(apply_outcome.warnings);
    }

    Ok(outcome)
}

/// What one curated setup row did.
#[derive(Debug, Clone, Default)]
pub struct SetupRowOutcome {
    /// Packages the facade installed.
    pub installed: Vec<String>,
    /// Packages already satisfying the request.
    pub present: Vec<String>,
    /// Packages that failed, with reasons.
    pub failed: Vec<String>,
    /// Config hints written.
    pub hints_written: Vec<PathBuf>,
    /// Config hints skipped (destination existed).
    pub hints_skipped: Vec<PathBuf>,
    /// Firewall apply reports.
    pub firewall_actions: Vec<String>,
    /// Units deployed.
    pub units_deployed: Vec<String>,
    /// Manual steps, verbatim.
    pub manual: Vec<String>,
    /// Degraded-but-continued conditions.
    pub warnings: Vec<String>,
}

enum PackageResult {
    Installed(String),
    Present(String),
    Failed(String),
    Retryable(String),
    Unverified(String),
}

/// Create links next to a recorded direct executable. Never replace another file.
///
/// # Errors
/// Refuses foreign installs, mismatched records, and occupied link names.
pub fn ensure_aliases(package: &TemplatePackage, apps: &mut AppsBlocking) -> std::io::Result<()> {
    if package.aliases.is_empty() {
        return Ok(());
    }
    #[cfg(unix)]
    return apps.ensure_command_links(&package_app(package, &apps.target()), &package.aliases);
    #[cfg(not(unix))]
    {
        let _ = apps;
        Err(std::io::Error::other("command links require Unix"))
    }
}

fn install_package(package: &TemplatePackage, apps: &mut AppsBlocking) -> PackageResult {
    let app = package_app(package, &Target::host());
    if let Some(bundle) = &package.mac_bundle {
        #[cfg(target_os = "macos")]
        match apps.ensure_mac_bundle(&app, bundle) {
            Ok(EnsureAppOutcome::Installed { .. }) => {
                PackageResult::Installed(format!("{}: installed {}", package.name, bundle.name))
            }
            Ok(EnsureAppOutcome::AlreadyPresent(_)) => PackageResult::Present(package.name.clone()),
            Err(error) => PackageResult::Failed(format!("{}: {error}", package.name)),
        }
        #[cfg(not(target_os = "macos"))]
        PackageResult::Failed(format!("{} requires macOS", bundle.name))
    } else {
        install_app(&app, &package.name, apps, true)
    }
}

fn retryable(error: &toride_installer::Error) -> bool {
    use toride_installer::Error;
    match error {
        Error::HttpStatus {
            status: 408 | 429 | 500 | 502 | 503 | 504,
            ..
        }
        | Error::DownloadStalled { .. } => true,
        Error::Download { source, .. } => source.is_timeout() || source.is_connect(),
        _ => false,
    }
}

/// Manager pins apply to the presence check as well as the install plan.
pub fn package_version(method: &InstallMethod) -> Option<toride_apps::Version> {
    match method {
        InstallMethod::Cargo { version, .. }
        | InstallMethod::Mise { version, .. }
        | InstallMethod::Npm { version, .. }
        | InstallMethod::Pnpm { version, .. }
        | InstallMethod::Bun { version, .. }
        | InstallMethod::Uv { version, .. } => version.clone().map(toride_apps::Version::new),
        _ => None,
    }
}

fn install_inner(name: &str, method: &InstallMethod, apps: &mut AppsBlocking) -> PackageResult {
    install_app(&registry_app(name, method), name, apps, false)
}

fn install_app(
    app: &toride_registry::App,
    name: &str,
    apps: &mut AppsBlocking,
    template: bool,
) -> PackageResult {
    let elevated = match plan_install(app, &Target::host(), &InstallOptions::new()) {
        Ok(plan) => plan.requires_elevation,
        Err(_) => matches!(app.install, InstallMethod::Distro { .. }),
    };
    if elevated && !process_is_root() {
        return PackageResult::Failed(format!(
            "{name}: requires root; run toride under sudo to install distro packages"
        ));
    }
    let mut options = AppInstallOptions::new().elevated(elevated);
    if template {
        options = options.version(package_version(&app.install));
    }
    match apps.ensure_installed(app, options) {
        Ok(EnsureAppOutcome::Installed {
            verified: false, ..
        }) if template => PackageResult::Unverified(format!(
            "{name}: manager reported success but verification failed"
        )),
        Err(AppsError::Backend(AppsFacadeError::Direct(error))) if retryable(&error) => {
            PackageResult::Retryable(format!("{name}: temporary download failure"))
        }
        Ok(EnsureAppOutcome::Installed { backend, .. }) => {
            PackageResult::Installed(format!("{name}: installed via {backend}"))
        }
        Ok(EnsureAppOutcome::AlreadyPresent(_)) => PackageResult::Present(name.to_string()),
        Err(AppsError::BackendUnavailable {
            backend: BackendId::Homebrew,
        }) => PackageResult::Failed(format!(
            "{name}: Homebrew unavailable. Install brew or add it to PATH."
        )),
        Err(AppsError::Backend(AppsFacadeError::ElevationRequired { .. })) => {
            PackageResult::Failed(format!(
                "{name}: requires root; run toride under sudo to install distro packages"
            ))
        }
        Err(error) => PackageResult::Failed(format!("{name}: {error}")),
    }
}

fn apply_hint_step(hint: &ConfigHint) -> Result<HintResult, TemplateError> {
    crate::setup_bundles::apply_hint(hint).map_err(TemplateError::from)
}

/// Backup the ufw config, wipe the managed comment prefixes, then ensure
/// every `(comment, spec)` rule. Returns `(rules deleted by the wipe, apply
/// reports, backup directory)`. Shared by template applies, setup rows, and
/// the firewall section's preset flows.
///
/// # Errors
///
/// [`TemplateError::Ufw`] when the backup, wipe, or any ensure fails.
pub fn apply_managed_firewall_rules(
    rules: &[(String, RuleSpec)],
    wipe_prefixes: &[String],
    deps: &ExecDeps,
    paths: &ExecPaths,
) -> Result<(u32, Vec<String>, PathBuf), TemplateError> {
    apply_managed_firewall_rules_with_progress(rules, wipe_prefixes, deps, paths, |_| Ok(()))
}

enum FirewallProgress<'a> {
    Backup(&'a Path),
    Ensured(&'a str),
}

/// [`apply_managed_firewall_rules`] with a callback fired right after each
/// rollback-relevant mutation (backup created, rule ensured) so callers can
/// record progress incrementally and a mid-apply failure still leaves the
/// completed part on disk.
///
/// # Errors
///
/// [`TemplateError::Ufw`] when the backup, wipe, or any ensure fails;
/// [`TemplateError`] verbatim when the callback fails.
fn apply_managed_firewall_rules_with_progress(
    rules: &[(String, RuleSpec)],
    wipe_prefixes: &[String],
    deps: &ExecDeps,
    paths: &ExecPaths,
    mut on_progress: impl FnMut(FirewallProgress<'_>) -> Result<(), TemplateError>,
) -> Result<(u32, Vec<String>, PathBuf), TemplateError> {
    deps.ufw.find_ufw().map_err(TemplateError::from)?;

    let bundle = ufw_kit::backup::create_backup(&deps.ufw_paths).map_err(TemplateError::from)?;
    let backup_dir = paths.backup_dir.join(&bundle.timestamp);
    ufw_kit::backup::write_backup(&bundle, &backup_dir).map_err(TemplateError::from)?;
    on_progress(FirewallProgress::Backup(&backup_dir))?;

    let mut wiped = 0u32;
    for prefix in wipe_prefixes {
        wiped += deps
            .ufw
            .delete_rules_by_comment(prefix)
            .map_err(TemplateError::from)?;
    }

    let mut actions = Vec::with_capacity(rules.len());
    for (comment, spec) in rules {
        let report = deps.ufw.ensure_rule(spec).map_err(TemplateError::from)?;
        actions.push(report.action);
        on_progress(FirewallProgress::Ensured(comment))?;
    }
    Ok((wiped, actions, backup_dir))
}

fn apply_firewall(
    rules: &[(String, RuleSpec)],
    wipe_prefix: &str,
    extra_wipe_prefixes: &[&str],
    deps: &ExecDeps,
    paths: &ExecPaths,
    outcome: &mut ApplyOutcome,
    state: &mut TemplateApplyState,
) -> Result<(), TemplateError> {
    let mut prefixes = Vec::with_capacity(extra_wipe_prefixes.len() + 1);
    prefixes.push(wipe_prefix.to_string());
    prefixes.extend(extra_wipe_prefixes.iter().map(|p| (*p).to_string()));
    let (wiped, actions, backup_dir) =
        apply_managed_firewall_rules_with_progress(rules, &prefixes, deps, paths, |progress| {
            match progress {
                FirewallProgress::Backup(dir) => {
                    state.backup_dir = Some(dir.display().to_string());
                }
                FirewallProgress::Ensured(comment) => {
                    push_unique(&mut state.rule_comments, comment.to_string());
                }
            }
            persist_state(state, paths)
        })?;

    outcome.rules_deleted_on_reapply = wiped;
    if wiped > 0 {
        outcome.warnings.push(format!(
            "removed {wiped} stale managed rule(s) before re-applying"
        ));
    }
    outcome.firewall_actions = actions;
    outcome.firewall_backup_dir = Some(backup_dir);
    Ok(())
}

fn apply_service_state(
    manager: &toride_service::ServiceManager,
    svc: &super::model::TemplateService,
    state: &mut TemplateApplyState,
    outcome: &mut ApplyOutcome,
    paths: &ExecPaths,
) -> Result<(), TemplateError> {
    let name = svc.name.as_str();
    match svc.state {
        ServiceState::Enabled => {
            manager.enable(name).map_err(TemplateError::from)?;
            push_unique(&mut state.services_enabled, name.to_string());
            outcome.service_actions.push(format!("enabled {name}"));
            persist_state(state, paths)?;
        }
        ServiceState::Disabled => {
            manager.disable(name).map_err(TemplateError::from)?;
            outcome.service_actions.push(format!("disabled {name}"));
        }
        ServiceState::Started => {
            manager.start(name).map_err(TemplateError::from)?;
            push_unique(&mut state.services_started, name.to_string());
            outcome.service_actions.push(format!("started {name}"));
            persist_state(state, paths)?;
        }
        ServiceState::Stopped => {
            manager.stop(name).map_err(TemplateError::from)?;
            outcome.service_actions.push(format!("stopped {name}"));
        }
        ServiceState::Restarted => {
            manager.restart(name).map_err(TemplateError::from)?;
            outcome.service_actions.push(format!("restarted {name}"));
        }
    }
    Ok(())
}

fn persist_state(state: &TemplateApplyState, paths: &ExecPaths) -> Result<(), TemplateError> {
    std::fs::create_dir_all(&paths.state_dir).map_err(|e| TemplateError::Io(e.to_string()))?;
    let body = serde_json::to_string_pretty(state).map_err(|e| TemplateError::Io(e.to_string()))?;
    toride_fs::atomic_write(&state_path(paths, &state.template_id), &body)
        .map_err(TemplateError::from)
}

fn state_path(paths: &ExecPaths, template_id: &str) -> PathBuf {
    paths.state_dir.join(format!("{template_id}.json"))
}

/// Roll back a previously applied template: delete its firewall comments,
/// undo enabled/started/deployed services, and remove the apply record.
/// When a service or package undo fails the record is instead rewritten
/// with only the remaining work, so a retry replays just the failures.
/// Packages stay installed and `sshd_config` edits stay in place; the record
/// names both instead. With [`RollbackOptions::uninstall_packages`] the
/// recorded packages are additionally uninstalled through the facade —
/// each failure degrades to [`RollbackOutcome::packages_failed`], never
/// aborting the rule/service undo.
///
/// # Errors
///
/// [`TemplateError::NoApplyState`] when no apply was recorded;
/// [`TemplateError::Ufw`] when a firewall deletion fails.
pub fn rollback_template(
    template_id: &str,
    deps: &ExecDeps,
    paths: &ExecPaths,
    options: RollbackOptions,
) -> Result<RollbackOutcome, TemplateError> {
    let _lock = recovery::lock(paths)?;
    let path = state_path(paths, template_id);
    let body = std::fs::read_to_string(&path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            TemplateError::NoApplyState(template_id.to_string())
        } else {
            TemplateError::Io(e.to_string())
        }
    })?;
    let state: TemplateApplyState = serde_json::from_str(&body)
        .map_err(|e| TemplateError::Io(format!("corrupt apply state: {e}")))?;

    let mut outcome = RollbackOutcome {
        backup_dir: state.backup_dir.clone(),
        packages_left: if options.uninstall_packages {
            Vec::new()
        } else {
            state.packages_installed.clone()
        },
        sshd_left: state.sshd_applied.clone(),
        ..RollbackOutcome::default()
    };

    for comment in &state.rule_comments {
        let deleted = deps
            .ufw
            .delete_rules_by_comment(comment)
            .map_err(TemplateError::from)?;
        outcome.rules_deleted.push((comment.clone(), deleted));
    }

    let manager = deps.service_manager();
    let mut failed_deployed = std::collections::HashSet::new();
    let mut failed_enabled = std::collections::HashSet::new();
    let mut failed_started = std::collections::HashSet::new();
    for unit in &state.services_deployed {
        undo_service(
            &manager,
            unit,
            true,
            true,
            &mut outcome,
            &mut failed_deployed,
        );
    }
    for unit in &state.services_enabled {
        undo_service(
            &manager,
            unit,
            false,
            true,
            &mut outcome,
            &mut failed_enabled,
        );
    }
    for unit in &state.services_started {
        undo_service(
            &manager,
            unit,
            true,
            false,
            &mut outcome,
            &mut failed_started,
        );
    }

    let mut failed_packages = std::collections::HashSet::new();
    if options.uninstall_packages {
        uninstall_recorded_packages(&state, deps, &mut outcome, &mut failed_packages);
    }

    if outcome.service_failures.is_empty() && outcome.packages_failed.is_empty() {
        std::fs::remove_file(&path).map_err(|e| TemplateError::Io(e.to_string()))?;
    } else {
        // Something could not be undone: keep a record of ONLY the
        // remaining work so a retry (e.g. under sudo) replays just the
        // failures instead of erroring `NoApplyState`. The firewall
        // rules were deleted above (a deletion failure aborts via `?`
        // before reaching here), so their comments and backup clear;
        // `sshd_applied` notes stay (they are never undone). Packages
        // in uninstall mode shrink to the failures; in default mode
        // they were intentionally left installed and stay recorded.
        let mut remaining = state.clone();
        remaining.rule_comments.clear();
        remaining.backup_dir = None;
        remaining
            .services_deployed
            .retain(|unit| failed_deployed.contains(unit));
        remaining
            .services_enabled
            .retain(|unit| failed_enabled.contains(unit));
        remaining
            .services_started
            .retain(|unit| failed_started.contains(unit));
        if options.uninstall_packages {
            let mut names = Vec::new();
            let mut ids = Vec::new();
            for (idx, name) in state.packages_installed.iter().enumerate() {
                if failed_packages.contains(name) {
                    names.push(name.clone());
                    if let Some(id) = state.packages_installed_ids.get(idx) {
                        ids.push(id.clone());
                    }
                }
            }
            remaining.packages_installed = names;
            remaining.packages_installed_ids = ids;
        }
        persist_state(&remaining, paths)?;
    }
    Ok(outcome)
}

/// Uninstall every recorded package through the facade's record-replay
/// arm: the plan comes from the install manifest's own record, never
/// re-planned, and nothing toride did not record is ever touched (no
/// `force`, so a foreign install is refused, not removed). Every failure —
/// including the facade failing to build — lands as a per-package line in
/// [`RollbackOutcome::packages_failed`].
fn uninstall_recorded_packages(
    state: &TemplateApplyState,
    deps: &ExecDeps,
    outcome: &mut RollbackOutcome,
    failed_packages: &mut std::collections::HashSet<String>,
) {
    if state.packages_installed.is_empty() {
        return;
    }
    let Ok(mut apps) = deps.apps() else {
        for name in &state.packages_installed {
            outcome
                .packages_failed
                .push(format!("{name}: the toride-apps facade failed to build"));
            failed_packages.insert(name.clone());
        }
        return;
    };
    let distro_backed: std::collections::HashSet<String> = apps
        .records()
        .into_iter()
        .filter(|(_, record)| matches!(record.backend, BackendId::Distro(_)))
        .map(|(id, _)| id.as_str().to_owned())
        .collect();
    for (idx, name) in state.packages_installed.iter().enumerate() {
        let id = match state.packages_installed_ids.get(idx) {
            Some(id) => TorideId::parse(id)
                .unwrap_or_else(|_| TorideId::slugify(&state.packages_installed[idx])),
            None => TorideId::slugify(name),
        };
        let elevated = distro_backed.contains(id.as_str());
        if elevated && !process_is_root() {
            outcome.packages_failed.push(format!(
                "{name}: requires root; run toride under sudo to uninstall distro packages"
            ));
            failed_packages.insert(name.clone());
            continue;
        }
        match apps.uninstall(&id, AppUninstallOptions::new().elevated(elevated)) {
            Ok(UninstallAppOutcome::Removed { backend, .. }) => {
                outcome
                    .packages_uninstalled
                    .push(format!("{name}: removed via {backend}"));
            }
            Ok(UninstallAppOutcome::AlreadyAbsent) => {
                outcome.packages_uninstalled.push(name.clone());
            }
            Err(error) => {
                outcome.packages_failed.push(format!("{name}: {error}"));
                failed_packages.insert(name.clone());
            }
        }
    }
}

fn undo_service(
    manager: &toride_service::ServiceManager,
    unit: &str,
    stop: bool,
    disable: bool,
    outcome: &mut RollbackOutcome,
    failed_units: &mut std::collections::HashSet<String>,
) {
    let mut ok = true;
    if stop {
        match manager.stop(unit) {
            Ok(()) => outcome.service_actions.push(format!("stopped {unit}")),
            Err(e) => {
                outcome.service_failures.push(format!("stop {unit}: {e}"));
                ok = false;
            }
        }
    }
    if disable {
        match manager.disable(unit) {
            Ok(()) => outcome.service_actions.push(format!("disabled {unit}")),
            Err(e) => {
                outcome
                    .service_failures
                    .push(format!("disable {unit}: {e}"));
                ok = false;
            }
        }
    }
    if !ok {
        failed_units.insert(unit.to_string());
    }
}

fn build_setup_firewall_spec(
    rule: &crate::setup_bundles::FirewallRule,
    comment: &str,
) -> Result<RuleSpec, ufw_kit::Error> {
    let action = if rule.allow {
        Action::Allow
    } else {
        Action::Deny
    };
    let mut builder = RuleSpec::builder(action)
        .direction(Direction::In)
        .from(Address::Any)
        .to_port(rule.port)
        .comment(comment);
    builder = match rule.protocol {
        crate::setup_bundles::FirewallProtocol::Tcp => builder.proto(Protocol::Tcp),
        crate::setup_bundles::FirewallProtocol::Udp => builder.proto(Protocol::Udp),
        crate::setup_bundles::FirewallProtocol::Both => builder.any_proto(),
    };
    builder.build()
}

/// Whether this process runs as root (the distro-install precondition).
#[must_use]
pub fn process_is_root() -> bool {
    toride_ssh::is_root()
}

/// Run one `sshd::edit` (flock → load → mutate → `sshd -t` install) to
/// completion on the calling thread, with the auth-lockout guard ahead of the
/// setter. Template applies run on the runtime's blocking pool, where the
/// entered handle drives the future; tests call this without a runtime, so a
/// dedicated current-thread runtime is built there.
///
/// # Errors
///
/// The edit path's own errors: lockout-guard/setter refusals
/// (`SshdConfigInvalid`), lock, load, `sshd -t`, or privileged-install
/// failures. The AST (and thus the live config) is untouched on refusals.
fn sshd_edit_blocking(setting: SshdSetting) -> Result<(), toride_ssh::Error> {
    let is_root = process_is_root();
    let edit = toride_ssh::config::sshd::edit(is_root, move |ast| {
        guard_sshd_auth_lockout(ast, setting)?;
        apply_sshd_setting(ast, setting)
    });
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => handle.block_on(edit),
        Err(_) => tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| {
                toride_ssh::Error::Io(std::io::Error::other(format!(
                    "tokio runtime for the sshd_config edit unavailable: {e}"
                )))
            })?
            .block_on(edit),
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or_default(|d| d.as_secs())
}
