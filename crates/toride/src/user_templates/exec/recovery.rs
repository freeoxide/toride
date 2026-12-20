//! Local workflow execution and durable step boundaries.
use super::{
    ApplyOutcome, AppsBlocking, ExecDeps, ExecPaths, PackageResult, ServiceRunner,
    TemplateApplyState, TemplateError, UserTemplate, apply_policy, apply_service_state,
    ensure_aliases, install_package, package_app, persist_state, process_is_root, push_unique,
    state_path, unix_now, write_file_step,
};
use crate::user_templates::workflow::{
    Check, Event, Journal, Kind, Mode, OnFailure, Report, Status, Step, Verification,
};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    time::Duration,
};
use toride_apps::{InstallMethod, NativeIds, Target};
use ufw_kit::cloudflare::CloudflareRanges;

#[expect(
    clippy::needless_pass_by_value,
    reason = "map_err consumes the original error"
)]
fn io(e: impl ToString) -> TemplateError {
    TemplateError::Io(e.to_string())
}

pub(super) fn lock(paths: &ExecPaths) -> Result<fs::File, TemplateError> {
    fs::create_dir_all(&paths.state_dir).map_err(io)?;
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(paths.state_dir.join(".workflow.lock"))
        .map_err(io)?;
    file.try_lock()
        .map_err(|e| io(format!("cannot lock template workflows: {e}")))?;
    Ok(file)
}

/// Load a checkpoint without making changes or swallowing corruption.
///
/// # Errors
/// Rejects an unreadable journal or a different template with the same ID.
pub fn checkpoint(
    template: &UserTemplate,
    paths: &ExecPaths,
) -> Result<Option<TemplateApplyState>, TemplateError> {
    match fs::read(state_path(paths, &template.id)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io(e)),
        Ok(body) => {
            let state: TemplateApplyState = serde_json::from_slice(&body).map_err(io)?;
            if state.template_id != template.id {
                return Err(io("template ID does not match saved state"));
            }
            Ok(Some(state))
        }
    }
}

fn begin(
    t: &UserTemplate,
    paths: &ExecPaths,
    mode: Mode,
) -> Result<TemplateApplyState, TemplateError> {
    let mut state = checkpoint(t, paths)?.unwrap_or_else(|| TemplateApplyState {
        template_id: t.id.clone(),
        applied_at: 0,
        rule_comments: vec![],
        sshd_applied: vec![],
        backup_dir: None,
        packages_installed: vec![],
        packages_installed_ids: vec![],
        services_deployed: vec![],
        services_enabled: vec![],
        services_started: vec![],
        journal: Journal::default(),
    });
    if mode != Mode::Apply && state.journal.revision != t.workflow.revision {
        return Err(io(
            "no matching checkpoint. Review the template and run apply first",
        ));
    }
    if mode != Mode::Apply
        && t.workflow.steps.iter().any(|s| {
            matches!(s.kind, Kind::System | Kind::Service(_))
                && state
                    .journal
                    .steps
                    .get(&s.key)
                    .is_some_and(|r| r.status == Status::Running)
        })
    {
        return Err(io(
            "privileged operation interrupted. Inspect its state and review a new apply",
        ));
    }
    if mode == Mode::Apply {
        state.journal.steps.clear();
        state.journal.revision.clone_from(&t.workflow.revision);
    }
    state.applied_at = unix_now();
    Ok(state)
}

fn manager(method: &InstallMethod) -> Option<&'static str> {
    match method {
        InstallMethod::Homebrew { .. } => Some("brew"),
        InstallMethod::Mise { .. } => Some("mise"),
        InstallMethod::Cargo { .. } => Some("cargo"),
        InstallMethod::Npm { .. } => Some("npm"),
        InstallMethod::Pnpm { .. } => Some("pnpm"),
        InstallMethod::Bun { .. } => Some("bun"),
        InstallMethod::Pipx { .. } => Some("pipx"),
        InstallMethod::Uv { .. } => Some("uv"),
        _ => None,
    }
}

/// Local planning only. Never starts an installer or a package manager.
pub fn blockers(t: &UserTemplate) -> Vec<String> {
    let mut problems = BTreeSet::new();
    if process_is_root()
        && t.workflow
            .steps
            .iter()
            .any(|s| s.health.as_ref().is_some_and(|h| h.check == Check::Version))
    {
        problems.insert("version checks cannot run as root".into());
    }
    let mut ids = BTreeSet::new();
    let mut commands = BTreeSet::new();
    let target = Target::host();
    for pkg in &t.packages {
        let app = package_app(pkg, &target);
        for command in pkg.binary.iter().chain(&pkg.aliases) {
            if !commands.insert(command) {
                problems.insert(format!("conflicting command {command}"));
            }
        }
        if !ids.insert(app.id.clone()) {
            problems.insert(format!("duplicate package ID {}", app.id.as_str()));
        }
        match toride_apps::plan_install(&app, &target, &toride_apps::InstallOptions::new()) {
            Err(e) => {
                problems.insert(format!("{}: {e}", pkg.name));
            }
            Ok(plan) if plan.requires_elevation && !process_is_root() => {
                problems.insert(format!("{} requires root", pkg.name));
            }
            _ => {}
        }
        if let Some(binary) = manager(&pkg.method)
            && toride_runner::discovery::find_binary(binary).is_err()
        {
            problems.insert(format!("missing manager {binary} on PATH"));
        }
        if pkg.mac_bundle.is_some() && !cfg!(target_os = "macos") {
            problems.insert(format!("{} needs macOS", pkg.name));
        }
    }
    let mut files = BTreeSet::new();
    for file in &t.files {
        let path = toride_fs::expand_path(&file.path);
        if !files.insert(path.clone()) {
            problems.insert(format!("duplicate file {}", path.display()));
        }
        if path.is_symlink() && !path.is_file() {
            problems.insert(format!("broken file link {}", path.display()));
        }
        if path.exists() && !path.is_file() {
            problems.insert(format!("{} is not a regular file", path.display()));
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.is_dir()
        {
            problems.insert(format!("missing directory {}", parent.display()));
        } else if !path.exists()
            && path
                .parent()
                .is_some_and(|p| p.metadata().is_ok_and(|m| m.permissions().readonly()))
        {
            problems.insert(format!("read-only parent directory for {}", path.display()));
        }
    }
    for (required, name) in [
        (!t.services.is_empty(), "systemctl"),
        (!t.presets.is_empty() || !t.rules.is_empty(), "ufw"),
        (!t.sshd.is_empty(), "sshd"),
    ] {
        if required && toride_runner::discovery::find_binary(name).is_err() {
            problems.insert(format!("missing system tool {name}"));
        }
    }
    problems.into_iter().collect()
}

fn classify(detail: &str) -> Status {
    let text = detail.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|word| text.contains(word));
    if has(&["checksum", "signature", "digest", "sha256 mismatch"]) {
        Status::Integrity
    } else if has(&["permission denied", "requires root", "not authorized"]) {
        Status::Permission
    } else if has(&["unavailable", "not found", "unsupported"]) {
        Status::Unavailable
    } else {
        Status::Failed
    }
}

fn executable(path: &Path) -> bool {
    let Ok(meta) = path.metadata() else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return false;
        }
    }
    meta.is_file() && meta.len() > 0
}

fn tracked_binary(apps: &AppsBlocking, id: &toride_apps::TorideId) -> Option<PathBuf> {
    apps.records()
        .into_iter()
        .find_map(|(key, r)| match &r.ids {
            NativeIds::Direct { bin_path, .. } if key == id => Some(PathBuf::from(bin_path)),
            _ => None,
        })
}

fn matches_digest(path: &Path, expected: &str) -> bool {
    use sha2::{Digest, Sha256};
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let mut hash = Sha256::new();
    std::io::copy(&mut file, &mut hash).is_ok() && format!("{:x}", hash.finalize()) == expected
}

#[derive(Debug, thiserror::Error)]
enum ProbeFailure {
    #[error("{0}")]
    Damaged(String),
    #[error("{0}")]
    Unhealthy(String),
}
impl From<&str> for ProbeFailure {
    fn from(detail: &str) -> Self {
        Self::Unhealthy(detail.into())
    }
}

fn probe(
    t: &UserTemplate,
    step: &Step,
    apps: &AppsBlocking,
    deps: &ExecDeps,
    mode: Mode,
) -> Result<(), ProbeFailure> {
    let Kind::Package(i) = step.kind else {
        return Ok(());
    };
    let pkg = &t.packages[i];
    let id = toride_apps::TorideId::slugify(&pkg.name);
    let binary = tracked_binary(apps, &id);
    let level = t.workflow.policy.verification;
    let explicit = step.health.as_ref();
    if level == Verification::Minimal && mode != Mode::Heal && explicit.is_none() {
        return Ok(());
    }
    if level == Verification::Thorough
        && apps.records().iter().any(|(key, _)| **key == id)
        && !matches!(
            apps.status(&id),
            Ok(toride_apps::AppStatus::Installed { .. })
        )
    {
        return Err("backend cannot confirm installation".into());
    }
    if binary.is_none() && explicit.is_none() {
        return Ok(());
    }
    let path = if let Some(path) = binary {
        path
    } else {
        if matches!(pkg.method, InstallMethod::Direct { .. })
            || !pkg
                .name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(&c))
        {
            return Err("no unambiguous tracked executable".into());
        }
        toride_runner::discovery::find_binary(&pkg.name).map_err(|_| "command missing from PATH")?
    };
    if !executable(&path) {
        return Err(ProbeFailure::Damaged(format!(
            "missing or non-executable {}",
            path.display()
        )));
    }
    if let InstallMethod::Direct {
        url,
        checksum: Some(checksum),
        ..
    } = &pkg.method
        && (mode == Mode::Heal
            || level == Verification::Thorough
            || explicit.is_some_and(|h| h.check == Check::Version))
        && !url.split(['?', '#']).next().is_some_and(|p| {
            [".tar.gz", ".tar.xz", ".tgz", ".txz"]
                .iter()
                .any(|suffix| p.ends_with(suffix))
        })
        && !matches_digest(&path, &checksum.digest)
    {
        return Err(ProbeFailure::Damaged(
            "local artifact differs from its pinned checksum".into(),
        ));
    }
    if let Some(check) = explicit
        && check.check == Check::Version
    {
        if process_is_root() {
            return Err("version checks cannot run as root".into());
        }
        let spec = toride_apps::command(path.to_string_lossy(), ["--version"])
            .output_limit(8192)
            .timeout(Duration::from_secs(u64::from(check.timeout.unwrap_or(3))));
        let output = deps
            .apps_runner
            .run_checked_sync(spec)
            .map_err(|_| "version check failed or timed out")?;
        if output.stdout.trim().is_empty() && output.stderr.trim().is_empty() {
            return Err("version check returned no output".into());
        }
        if let Some(expected) = &check.contains
            && !output.stdout.contains(expected)
            && !output.stderr.contains(expected)
        {
            return Err("version check returned unexpected output".into());
        }
    }
    Ok(())
}

struct Run<'a> {
    t: &'a UserTemplate,
    paths: &'a ExecPaths,
    deps: &'a ExecDeps,
    ranges: &'a CloudflareRanges,
    state: TemplateApplyState,
    out: ApplyOutcome,
    apps: Option<AppsBlocking>,
    mode: Mode,
}

impl Run<'_> {
    fn record(&mut self, step: &Step, status: Status, attempts: u8) -> Result<(), TemplateError> {
        let version = match (step.kind, &self.apps) {
            (Kind::Package(i), Some(apps)) => {
                let id = toride_apps::TorideId::slugify(&self.t.packages[i].name);
                apps.records()
                    .into_iter()
                    .find(|(key, _)| **key == id)
                    .and_then(|(_, r)| r.version.clone())
            }
            _ => None,
        };
        let report = Report {
            status,
            attempts,
            time: unix_now(),
            version,
        };
        let journal = &mut self.state.journal;
        journal.steps.insert(step.key.clone(), report.clone());
        if matches!(step.kind, Kind::Package(_))
            && !matches!(status, Status::Running | Status::Blocked)
        {
            journal.history.push(Event {
                key: step.key.clone(),
                report,
            });
            if journal.history.len() > 128 {
                journal.history.remove(0);
            }
        }
        persist_state(&self.state, self.paths)
    }

    fn package(&mut self, step: &Step, i: usize) -> Result<Status, TemplateError> {
        let pkg = &self.t.packages[i];
        let app = package_app(pkg, &Target::host());
        let apps = self
            .apps
            .as_mut()
            .ok_or_else(|| io("missing application facade"))?;
        let result = install_package(pkg, apps);
        let existing = matches!(result, PackageResult::Present(_));
        let unverified = matches!(result, PackageResult::Unverified(_));
        match result {
            PackageResult::Retryable(line) => {
                self.out.packages_failed.push(line);
                return Ok(Status::Transient);
            }
            PackageResult::Installed(line) | PackageResult::Unverified(line) => {
                if !self.state.packages_installed.contains(&pkg.name) {
                    self.state.packages_installed.push(pkg.name.clone());
                    self.state
                        .packages_installed_ids
                        .push(app.id.as_str().to_owned());
                }
                persist_state(&self.state, self.paths)?;
                if unverified {
                    self.out.packages_failed.push(line);
                    return Ok(Status::Unhealthy);
                }
                self.out.packages_installed.push(line);
            }
            PackageResult::Present(line) => self.out.packages_present.push(line),
            PackageResult::Failed(line) => {
                let status = classify(&line);
                self.out.packages_failed.push(line);
                return Ok(status);
            }
        }
        if let Err(e) = ensure_aliases(pkg, apps) {
            self.out
                .packages_failed
                .push(format!("{}: alias setup failed: {e}", pkg.name));
            return Ok(Status::Unhealthy);
        }
        let mut health = probe(self.t, step, apps, self.deps, self.mode);
        if matches!(health, Err(ProbeFailure::Damaged(_)))
            && self.mode == Mode::Heal
            && existing
            && pkg.mac_bundle.is_none()
            && matches!(pkg.method, InstallMethod::Direct { .. })
        {
            health = apps
                .repair_direct(&app)
                .map_err(|e| ProbeFailure::Unhealthy(e.to_string()))
                .and_then(|()| probe(self.t, step, apps, self.deps, self.mode));
        }
        if let Err(error) = health {
            self.out.packages_failed.push(format!(
                "{}: unhealthy: {error}. Review the version pin or configuration before retrying",
                pkg.name
            ));
            return Ok(Status::Unhealthy);
        }
        Ok(Status::Complete)
    }

    fn execute(&mut self, step: &Step) -> Result<Status, TemplateError> {
        match step.kind {
            Kind::Package(i) => return self.package(step, i),
            Kind::System => apply_policy(
                self.t,
                self.ranges,
                self.deps,
                self.paths,
                &mut self.state,
                &mut self.out,
            )?,
            Kind::File(i) => {
                let file = &self.t.files[i];
                let written = write_file_step(&file.path, &file.content)?;
                if written.written {
                    self.out.files_written.push(written.path);
                } else {
                    self.out.files_skipped.push(written.path);
                }
            }
            Kind::Service(i) => {
                let manager = self.deps.service_manager();
                let svc = &self.t.services[i];
                if let Some(contents) = &svc.contents {
                    manager.deploy_unit(&svc.name, contents)?;
                    push_unique(&mut self.state.services_deployed, svc.name.clone());
                    self.out
                        .service_actions
                        .push(format!("deployed {} (reload, enable, start)", svc.name));
                    persist_state(&self.state, self.paths)?;
                }
                apply_service_state(&manager, svc, &mut self.state, &mut self.out)?;
            }
        }
        Ok(Status::Complete)
    }

    fn run_step(&mut self, step: &Step) -> Result<Status, TemplateError> {
        let previous = self.state.journal.steps.get(&step.key).map(|r| r.status);
        if previous == Some(Status::Complete) {
            let reuse = match step.kind {
                Kind::File(i) => toride_fs::expand_path(&self.t.files[i].path).is_file(),
                Kind::Package(_) => false,
                _ => true,
            };
            if reuse {
                self.out.reused.push(step.key.clone());
                return Ok(Status::Complete);
            }
        }
        if previous == Some(Status::Running) && matches!(step.kind, Kind::System | Kind::Service(_))
        {
            return Err(io(format!(
                "{} interrupted during privileged work; inspect and approve a new apply",
                step.key
            )));
        }
        let mut attempts = 0;
        loop {
            attempts += 1;
            self.record(step, Status::Running, attempts)?;
            let status = match self.execute(step) {
                Ok(status) => status,
                Err(error) => {
                    self.record(step, classify(&error.to_string()), attempts)?;
                    return Err(error);
                }
            };
            if status == Status::Transient
                && attempts <= self.t.workflow.policy.retries
                && matches!(step.kind,Kind::Package(i) if matches!(self.t.packages[i].method,InstallMethod::Direct{..}))
            {
                self.out.packages_failed.pop();
                std::thread::sleep(Duration::from_millis(200_u64 << (attempts - 1)));
                continue;
            }
            self.record(step, status, attempts)?;
            return Ok(status);
        }
    }
}

fn authorize_local(t: &UserTemplate) -> Result<(), TemplateError> {
    let problems = blockers(t);
    if !problems.is_empty() {
        return Err(io(problems.join("; ")));
    }
    if !process_is_root()
        && t.workflow
            .steps
            .iter()
            .any(|s| matches!(s.kind, Kind::Service(_) | Kind::System))
    {
        let spec = toride_apps::command("sudo", ["-n", "-v"]).timeout(Duration::from_secs(3));
        toride_apps::CommandRunner::builder().build().run_checked_sync(spec)
            .map_err(|_|io("privileged steps need noninteractive sudo access. Authorize in this terminal before applying"))?;
    }
    Ok(())
}

/// Run, resume, or repair a reviewed workflow. Only a fresh apply accepts a new revision.
///
/// # Errors
/// Fails closed on stale checkpoints, concurrent workflows, or a failed system operation.
pub fn run_template(
    t: &UserTemplate,
    ranges: &CloudflareRanges,
    deps: &ExecDeps,
    paths: &ExecPaths,
    mode: Mode,
) -> Result<ApplyOutcome, TemplateError> {
    let mut ast = toride_ssh::config::ast::parse("");
    for &setting in &t.sshd {
        crate::ssh_data::apply_sshd_setting(&mut ast, setting)
            .map_err(|e| TemplateError::Exec(t.id.clone(), Box::new(TemplateError::Sshd(e))))?;
    }
    if matches!(deps.service_runner, ServiceRunner::System) {
        authorize_local(t)?;
    }
    let _lock = lock(paths)?;
    let state = begin(t, paths, mode)?;
    let apps = if t.packages.is_empty() {
        None
    } else {
        Some(deps.apps()?)
    };
    if let Some(apps) = &apps
        && matches!(deps.service_runner, ServiceRunner::System)
    {
        for pkg in &t.packages {
            apps.check_install(&package_app(pkg, &Target::host()))?;
        }
    }
    let mut run = Run {
        t,
        paths,
        deps,
        ranges,
        state,
        out: ApplyOutcome::default(),
        apps,
        mode,
    };
    let mut complete = BTreeSet::new();
    let mut stop = false;
    for step in &t.workflow.steps {
        if stop || step.needs.iter().any(|key| !complete.contains(key)) {
            run.record(step, Status::Blocked, 0)?;
            run.out.blocked.push(step.key.clone());
            continue;
        }
        if run.run_step(step)? == Status::Complete {
            complete.insert(step.key.clone());
        } else if t.workflow.policy.on_failure == OnFailure::Stop {
            stop = true;
        }
    }
    run.out.manual.clone_from(&t.manual);
    persist_state(&run.state, paths)?;
    run.out.state = Some(run.state);
    Ok(run.out)
}
