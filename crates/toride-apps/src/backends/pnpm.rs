//! # pnpm backend (`pnpm`)
//!
//! [`PnpmBackend`] executes the planner's [`Operation::PnpmInstall`] /
//! [`Operation::PnpmUninstall`] / [`Operation::PnpmUpdate`] operations through
//! the shared [`CommandRunner`] seam and answers list/version queries from
//! pnpm's own output. The backend manages the **global** scope (`-g`);
//! project-local dependencies belong to a project's package manager runs,
//! not to an app layer.
//!
//! A package that is not spelled like an npm package name and a version that
//! is not an exact spelling are refused here too: a hand-built plan or a
//! manifest record can carry one past the planner, and pnpm would read it as
//! a flag (`--allow-build`, `--registry=…`), a tarball, or a `file:` source.
//!
//! `pnpm ls -g --json --depth 0` prints a JSON array with one object whose
//! `dependencies` map holds the global packages; an empty array or missing
//! `dependencies` reads as an empty listing. When `PNPM_HOME` is not on
//! `PATH`, pnpm exits 1 for every `-g` command: that is a command failure
//! reported with its stderr, never an empty listing.
//!
//! [`Operation::PnpmInstall`]: crate::Operation::PnpmInstall
//! [`Operation::PnpmUninstall`]: crate::Operation::PnpmUninstall
//! [`Operation::PnpmUpdate`]: crate::Operation::PnpmUpdate

use async_trait::async_trait;

use crate::backend::{
    Backend, BackendId, InstallOutcome, InstallRequest, InstalledApp, ListQuery, UninstallOutcome,
    UninstallRequest, UpdateRequest, Version, ensure_install_allowed, ensure_uninstall_allowed,
    ensure_update_allowed,
};
use crate::error::{Error, Result};
use crate::plan::{Operation, Target, is_exact_version, is_npm_package_name};
use crate::runner::{CommandRunner, command};

const PNPM: &str = "pnpm";

/// pnpm [`Backend`]: runs global pnpm installs/uninstalls/updates and parses
/// pnpm's `ls -g --json --depth 0` array and `view` output.
pub struct PnpmBackend {
    runner: CommandRunner,
}

impl PnpmBackend {
    /// Create the backend over an explicit seam, with no host assumptions:
    /// the test-friendly constructor.
    #[must_use]
    pub fn new(runner: CommandRunner) -> Self {
        Self { runner }
    }

    /// Create the backend after verifying `pnpm` is on the host `$PATH` (no
    /// command is executed).
    ///
    /// # Errors
    ///
    /// [`Error::Command`] wrapping `BinaryNotFound` when `pnpm` is not on the
    /// PATH.
    pub fn detect(runner: CommandRunner) -> Result<Self> {
        let _path = toride_runner::discovery::find_binary(PNPM)?;
        Ok(Self::new(runner))
    }

    async fn installed_apps(&self) -> Result<Vec<InstalledApp>> {
        let spec = command(PNPM, ["ls", "-g", "--json", "--depth", "0"]);
        let output = self.runner.run_checked(spec).await?;
        parse_pnpm_list(&output.stdout)
    }

    fn installed_apps_sync(&self) -> Result<Vec<InstalledApp>> {
        let spec = command(PNPM, ["ls", "-g", "--json", "--depth", "0"]);
        let output = self.runner.run_checked_sync(spec)?;
        parse_pnpm_list(&output.stdout)
    }
}

#[async_trait]
impl Backend for PnpmBackend {
    fn id(&self) -> BackendId {
        BackendId::Pnpm
    }

    fn supports(&self, _target: &Target) -> bool {
        true
    }

    async fn install(&self, request: InstallRequest<'_>) -> Result<InstallOutcome> {
        ensure_install_allowed(&request)?;
        let Operation::PnpmInstall {
            package,
            version,
            global,
        } = &request.plan.operation
        else {
            return Err(misrouted_operation(&request.plan.operation));
        };
        ensure_global(&request.plan.operation, *global)?;
        ensure_package_name(package)?;
        if let Some(version) = version {
            ensure_exact_version(version)?;
        }
        self.runner
            .run_checked(request.plan.operation.command_spec())
            .await?;
        Ok(InstallOutcome {
            version: None,
            detail: request.plan.operation.description(),
        })
    }

    async fn uninstall(&self, request: UninstallRequest<'_>) -> Result<UninstallOutcome> {
        ensure_uninstall_allowed(&request)?;
        let Operation::PnpmUninstall { package, global } = &request.plan.operation else {
            return Err(misrouted_operation(&request.plan.operation));
        };
        ensure_global(&request.plan.operation, *global)?;
        ensure_package_name(package)?;
        self.runner
            .run_checked(request.plan.operation.command_spec())
            .await?;
        Ok(UninstallOutcome {
            detail: request.plan.operation.description(),
        })
    }

    async fn update(&self, request: UpdateRequest<'_>) -> Result<()> {
        ensure_update_allowed(&request)?;
        let Operation::PnpmUpdate { package, global } = &request.plan.operation else {
            return Err(misrouted_operation(&request.plan.operation));
        };
        ensure_global(&request.plan.operation, *global)?;
        ensure_package_name(package)?;
        self.runner
            .run_checked(request.plan.operation.command_spec())
            .await?;
        Ok(())
    }

    async fn list_installed(&self, query: ListQuery) -> Result<Vec<InstalledApp>> {
        Ok(self
            .installed_apps()
            .await?
            .into_iter()
            .filter(|app| query.ids.is_empty() || query.ids.contains(&app.id))
            .collect())
    }

    async fn available_versions(&self, id: &str) -> Result<Vec<Version>> {
        ensure_package_name(id)?;
        let spec = command(PNPM, ["view", id, "versions", "--json"]);
        let output = self.runner.run_checked(spec).await?;
        parse_pnpm_versions(&output.stdout)
    }

    async fn available_version(&self, id: &str) -> Result<Option<Version>> {
        ensure_package_name(id)?;
        let spec = command(PNPM, ["view", id, "version"]);
        let output = self.runner.run_checked(spec).await?;
        parse_pnpm_latest(&output.stdout)
    }

    fn install_sync(&self, request: InstallRequest<'_>) -> Result<InstallOutcome> {
        ensure_install_allowed(&request)?;
        let Operation::PnpmInstall {
            package,
            version,
            global,
        } = &request.plan.operation
        else {
            return Err(misrouted_operation(&request.plan.operation));
        };
        ensure_global(&request.plan.operation, *global)?;
        ensure_package_name(package)?;
        if let Some(version) = version {
            ensure_exact_version(version)?;
        }
        self.runner
            .run_checked_sync(request.plan.operation.command_spec())?;
        Ok(InstallOutcome {
            version: None,
            detail: request.plan.operation.description(),
        })
    }

    fn uninstall_sync(&self, request: UninstallRequest<'_>) -> Result<UninstallOutcome> {
        ensure_uninstall_allowed(&request)?;
        let Operation::PnpmUninstall { package, global } = &request.plan.operation else {
            return Err(misrouted_operation(&request.plan.operation));
        };
        ensure_global(&request.plan.operation, *global)?;
        ensure_package_name(package)?;
        self.runner
            .run_checked_sync(request.plan.operation.command_spec())?;
        Ok(UninstallOutcome {
            detail: request.plan.operation.description(),
        })
    }

    fn update_sync(&self, request: UpdateRequest<'_>) -> Result<()> {
        ensure_update_allowed(&request)?;
        let Operation::PnpmUpdate { package, global } = &request.plan.operation else {
            return Err(misrouted_operation(&request.plan.operation));
        };
        ensure_global(&request.plan.operation, *global)?;
        ensure_package_name(package)?;
        self.runner
            .run_checked_sync(request.plan.operation.command_spec())?;
        Ok(())
    }

    fn list_installed_sync(&self, query: ListQuery) -> Result<Vec<InstalledApp>> {
        Ok(self
            .installed_apps_sync()?
            .into_iter()
            .filter(|app| query.ids.is_empty() || query.ids.contains(&app.id))
            .collect())
    }

    fn available_versions_sync(&self, id: &str) -> Result<Vec<Version>> {
        ensure_package_name(id)?;
        let spec = command(PNPM, ["view", id, "versions", "--json"]);
        let output = self.runner.run_checked_sync(spec)?;
        parse_pnpm_versions(&output.stdout)
    }

    fn available_version_sync(&self, id: &str) -> Result<Option<Version>> {
        ensure_package_name(id)?;
        let spec = command(PNPM, ["view", id, "version"]);
        let output = self.runner.run_checked_sync(spec)?;
        parse_pnpm_latest(&output.stdout)
    }
}

/// Parse `pnpm ls -g --json --depth 0`: a JSON array of project objects whose
/// `dependencies` map holds each installed package verbatim by name.
fn parse_pnpm_list(stdout: &str) -> Result<Vec<InstalledApp>> {
    if stdout.trim().is_empty() {
        return Ok(Vec::new());
    }
    let document: serde_json::Value = serde_json::from_str(stdout)
        .map_err(|error| output_parse_error("pnpm ls -g --json --depth 0", error))?;
    let serde_json::Value::Array(projects) = document else {
        return Err(output_parse_error(
            "pnpm ls -g --json --depth 0",
            format_args!("expected a JSON array, got {document}"),
        ));
    };
    let mut apps = Vec::new();
    for project in projects {
        let Some(object) = project.as_object() else {
            return Err(output_parse_error(
                "pnpm ls -g --json --depth 0",
                format_args!("expected a JSON object in array, got {project}"),
            ));
        };
        let Some(dependencies) = object
            .get("dependencies")
            .and_then(serde_json::Value::as_object)
        else {
            continue;
        };
        for (name, entry) in dependencies {
            apps.push(InstalledApp {
                id: name.clone(),
                version: entry
                    .get("version")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned),
            });
        }
    }
    Ok(apps)
}

fn parse_pnpm_versions(stdout: &str) -> Result<Vec<Version>> {
    let document: serde_json::Value = serde_json::from_str(stdout)
        .map_err(|error| output_parse_error("pnpm view versions --json", error))?;
    match document {
        serde_json::Value::Array(items) => Ok(items
            .into_iter()
            .filter_map(|item| item.as_str().map(Version::new))
            .collect()),
        serde_json::Value::String(version) => Ok(vec![Version::new(version)]),
        other => Err(output_parse_error(
            "pnpm view versions --json",
            format_args!("expected a JSON array of versions, got {other}"),
        )),
    }
}

fn parse_pnpm_latest(stdout: &str) -> Result<Option<Version>> {
    stdout
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(|line| Some(Version::new(line)))
        .ok_or_else(|| {
            output_parse_error(
                "pnpm view version",
                format_args!("no version line in {stdout:?}"),
            )
        })
}

fn misrouted_operation(operation: &Operation) -> Error {
    Error::Command(toride_runner::Error::Other(format!(
        "pnpm backend cannot execute non-pnpm operation: {operation:?}"
    )))
}

/// Refuse a package that is not spelled like an npm package name before it
/// reaches argv. The planner refuses these first, but a hand-built plan or
/// a manifest record can still carry one.
fn ensure_package_name(package: &str) -> Result<()> {
    if is_npm_package_name(package) {
        return Ok(());
    }
    Err(Error::Command(toride_runner::Error::Other(format!(
        "pnpm backend refuses package `{package}`: not spelled like `name` or `@scope/name`, so on a command line it could be read as a flag, a path, an archive or several words"
    ))))
}

/// Refuse an operation outside the global scope: `pnpm add` without `-g`
/// writes a `package.json`, a lockfile and `node_modules` into whatever
/// directory the process runs in. The planner only spells global ones.
fn ensure_global(operation: &Operation, global: bool) -> Result<()> {
    if global {
        return Ok(());
    }
    Err(Error::Command(toride_runner::Error::Other(format!(
        "pnpm backend manages the global scope only and refuses {operation:?}"
    ))))
}

/// Refuse a version that is not an exact spelling: pnpm reads a range, a tag
/// or a `file:`/`https:` specifier where a version belongs.
fn ensure_exact_version(version: &Version) -> Result<()> {
    if is_exact_version(version.as_str()) {
        return Ok(());
    }
    Err(Error::Command(toride_runner::Error::Other(format!(
        "pnpm backend refuses version `{}`: not an exact spelling such as `1.5.0`, so on a command line it could be read as a flag, a range, a tag or a `file:`/`https:` source",
        version.as_str()
    ))))
}

fn output_parse_error(pnpm_command: &str, cause: impl std::fmt::Display) -> Error {
    Error::Command(toride_runner::Error::OutputParse(format!(
        "{pnpm_command}: {cause}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use toride_registry::TorideId;
    use toride_runner::CommandOutput;
    use toride_runner::fake::FakeRunner;

    /// A `pnpm ls -g --json --depth 0` document as pnpm 10 prints it.
    const LISTING: &str = r#"[
  {
    "path": "/home/u/.local/share/pnpm/global/5",
    "private": false,
    "dependencies": {
      "@anthropic-ai/claude-code": {
        "from": "@anthropic-ai/claude-code",
        "version": "2.1.247"
      },
      "cowsay": {
        "from": "cowsay",
        "version": "1.6.0"
      }
    }
  }
]"#;

    /// What pnpm prints on stderr when `PNPM_HOME` is not on `PATH`.
    const NOT_IN_PATH_STDERR: &str = "ERROR The configured global bin directory \"/home/u/.local/share/pnpm\" is not in PATH\n\
         For help, run: pnpm help list\n";

    fn backend(fake: &FakeRunner) -> PnpmBackend {
        PnpmBackend::new(CommandRunner::new(Arc::new(fake.clone())))
    }

    fn list_spec() -> toride_runner::CommandSpec {
        command(PNPM, ["ls", "-g", "--json", "--depth", "0"])
    }

    fn versions_spec() -> toride_runner::CommandSpec {
        command("pnpm", ["view", "typescript", "versions", "--json"])
    }

    fn latest_spec() -> toride_runner::CommandSpec {
        command("pnpm", ["view", "typescript", "version"])
    }

    fn install_operation() -> Operation {
        Operation::PnpmInstall {
            package: "typescript".to_owned(),
            version: None,
            global: true,
        }
    }

    fn uninstall_operation() -> Operation {
        Operation::PnpmUninstall {
            package: "typescript".to_owned(),
            global: true,
        }
    }

    fn update_operation() -> Operation {
        Operation::PnpmUpdate {
            package: "typescript".to_owned(),
            global: true,
        }
    }

    fn install_plan(operation: Operation) -> crate::plan::InstallPlan {
        crate::plan::InstallPlan {
            app: TorideId::slugify("typescript"),
            backend: BackendId::Pnpm,
            operation,
            dry_run: false,
            requires_elevation: false,
        }
    }

    fn update_plan(operation: Operation) -> crate::plan::UpdatePlan {
        crate::plan::UpdatePlan {
            app: TorideId::slugify("typescript"),
            backend: BackendId::Pnpm,
            operation,
            dry_run: false,
            requires_elevation: false,
        }
    }

    fn uninstall_plan(operation: Operation) -> crate::plan::UninstallPlan {
        crate::plan::UninstallPlan {
            app: TorideId::slugify("typescript"),
            backend: BackendId::Pnpm,
            operation,
            dry_run: false,
            requires_elevation: false,
        }
    }

    fn target() -> Target {
        Target::host()
    }

    #[test]
    fn parse_pnpm_list_reads_plain_and_scoped_dependencies_from_the_array() {
        assert_eq!(
            parse_pnpm_list(LISTING).unwrap(),
            [
                InstalledApp {
                    id: "@anthropic-ai/claude-code".to_owned(),
                    version: Some("2.1.247".to_owned())
                },
                InstalledApp {
                    id: "cowsay".to_owned(),
                    version: Some("1.6.0".to_owned())
                }
            ],
            "scoped and plain keys arrive sorted from the dependencies map"
        );
    }

    #[test]
    fn parse_pnpm_list_maps_a_missing_version_cell_to_none() {
        let apps = parse_pnpm_list(
            r#"[{"path":"/x/global/5","dependencies":{"broken":{"from":"broken"}}}]"#,
        )
        .unwrap();
        assert_eq!(
            apps,
            [InstalledApp {
                id: "broken".to_owned(),
                version: None
            }]
        );
    }

    #[test]
    fn parse_pnpm_list_takes_an_empty_array_or_dependencies_free_object_as_empty() {
        assert_eq!(parse_pnpm_list("[]").unwrap(), Vec::new());
        assert_eq!(
            parse_pnpm_list(r#"[{"path":"/x/global/5","private":false}]"#).unwrap(),
            Vec::new()
        );
        assert_eq!(
            parse_pnpm_list(r#"[{"dependencies":{}}]"#).unwrap(),
            Vec::new()
        );
        assert_eq!(parse_pnpm_list("").unwrap(), Vec::new());
    }

    #[test]
    fn parse_pnpm_list_errors_on_non_array_and_unparseable_output() {
        for document in ["not json at all", "{}", "[42]"] {
            let error = parse_pnpm_list(document).unwrap_err();
            assert!(
                matches!(error, Error::Command(toride_runner::Error::OutputParse(_))),
                "{document}: {error:?}"
            );
        }
    }

    #[tokio::test]
    async fn list_installed_parses_and_filters_the_global_listing() {
        let fake = FakeRunner::new()
            .strict()
            .respond(list_spec(), CommandOutput::from_stdout(LISTING))
            .respond(list_spec(), CommandOutput::from_stdout(LISTING));
        let backend = backend(&fake);
        assert_eq!(
            backend
                .list_installed(ListQuery::all())
                .await
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            backend
                .list_installed(ListQuery::id("cowsay"))
                .await
                .unwrap(),
            [InstalledApp {
                id: "cowsay".to_owned(),
                version: Some("1.6.0".to_owned())
            }]
        );
        fake.assert_called_with(&list_spec());
    }

    #[tokio::test]
    async fn list_installed_reports_not_in_path_as_a_command_error_never_empty() {
        let fake = FakeRunner::new()
            .strict()
            .respond(
                list_spec(),
                CommandOutput::from_stderr(NOT_IN_PATH_STDERR, 1),
            )
            .respond(
                list_spec(),
                CommandOutput::from_stderr(NOT_IN_PATH_STDERR, 1),
            );
        let backend = backend(&fake);
        for error in [
            backend.list_installed(ListQuery::all()).await.unwrap_err(),
            backend.list_installed_sync(ListQuery::all()).unwrap_err(),
        ] {
            assert!(matches!(error, Error::Command(_)), "{error:?}");
            assert!(
                error.to_string().contains("is not in PATH"),
                "stderr must reach the caller verbatim: {error}"
            );
        }
        fake.assert_called_with(&list_spec());
    }

    #[test]
    fn parse_pnpm_versions_accepts_array_and_bare_string_shapes_and_rejects_others() {
        assert_eq!(
            parse_pnpm_versions(r#"["5.3.3","5.4.5"]"#).unwrap(),
            [Version::new("5.3.3"), Version::new("5.4.5")]
        );
        assert_eq!(
            parse_pnpm_versions("\"5.4.5\"").unwrap(),
            [Version::new("5.4.5")]
        );
        for document in ["{\"5.4.5\":true}", "42", "not json"] {
            let error = parse_pnpm_versions(document).unwrap_err();
            assert!(
                matches!(error, Error::Command(toride_runner::Error::OutputParse(_))),
                "{document}: {error:?}"
            );
        }
    }

    #[test]
    fn parse_pnpm_latest_takes_the_first_non_empty_line() {
        assert_eq!(
            parse_pnpm_latest("1.6.0\n").unwrap(),
            Some(Version::new("1.6.0"))
        );
        assert!(parse_pnpm_latest("  \n").is_err());
    }

    #[tokio::test]
    async fn available_versions_and_version_probe_the_registry_view() {
        let fake = FakeRunner::new()
            .strict()
            .respond(
                versions_spec(),
                CommandOutput::from_stdout("[\n  \"5.3.3\",\n  \"5.4.5\"\n]\n"),
            )
            .respond(latest_spec(), CommandOutput::from_stdout("5.4.5\n"));
        let backend = backend(&fake);
        assert_eq!(
            backend.available_versions("typescript").await.unwrap(),
            [Version::new("5.3.3"), Version::new("5.4.5")]
        );
        assert_eq!(
            backend.available_version("typescript").await.unwrap(),
            Some(Version::new("5.4.5"))
        );
        fake.assert_called_with(&versions_spec());
        fake.assert_called_with(&latest_spec());
    }

    #[tokio::test]
    async fn install_executes_the_planned_argv_verbatim() {
        let spec = command("pnpm", ["add", "-g", "typescript@5.4.5"]);
        let fake = FakeRunner::new().strict().respond(
            spec.clone(),
            CommandOutput::from_stdout("+ typescript 5.4.5"),
        );
        let backend = backend(&fake);
        let operation = Operation::PnpmInstall {
            package: "typescript".to_owned(),
            version: Some(Version::new("5.4.5")),
            global: true,
        };
        let outcome = backend
            .install(InstallRequest::new(&install_plan(operation), &target()))
            .await
            .unwrap();
        fake.assert_called_with(&spec);
        assert_eq!(outcome.version, None);
        assert!(
            outcome.detail.contains("typescript@5.4.5"),
            "{}",
            outcome.detail
        );
    }

    #[tokio::test]
    async fn uninstall_and_update_run_the_planned_argv() {
        let uninstall_spec = command("pnpm", ["remove", "-g", "typescript"]);
        let update_spec = command("pnpm", ["update", "-g", "--latest", "typescript"]);
        let fake = FakeRunner::new()
            .strict()
            .respond(
                uninstall_spec.clone(),
                CommandOutput::from_stdout("- typescript 5.4.5"),
            )
            .respond(update_spec.clone(), CommandOutput::from_stdout(""));
        let backend = backend(&fake);
        let target = target();
        backend
            .uninstall(UninstallRequest::new(
                &uninstall_plan(uninstall_operation()),
                &target,
            ))
            .await
            .unwrap();
        backend
            .update(UpdateRequest::new(
                &update_plan(update_operation()),
                &target,
            ))
            .await
            .unwrap();
        fake.assert_called_with(&uninstall_spec);
        fake.assert_called_with(&update_spec);
    }

    #[tokio::test]
    async fn install_rejects_another_backends_operation() {
        let fake = FakeRunner::new().strict();
        let backend = backend(&fake);
        let plan = install_plan(Operation::NpmInstall {
            package: "typescript".to_owned(),
            version: None,
            global: true,
        });
        let error = backend
            .install(InstallRequest::new(&plan, &target()))
            .await
            .unwrap_err();
        assert!(
            matches!(error, Error::Command(toride_runner::Error::Other(_))),
            "{error:?}"
        );
        assert!(fake.calls().is_empty(), "no pnpm command may run");
    }

    #[tokio::test]
    async fn every_verb_refuses_a_dry_run_plan_before_dispatching() {
        let fake = FakeRunner::new().strict();
        let backend = backend(&fake);
        let target = target();
        let install = install_plan(install_operation()).dry_run(true);
        let uninstall = uninstall_plan(uninstall_operation()).dry_run(true);
        let update = update_plan(update_operation()).dry_run(true);
        for error in [
            backend
                .install(InstallRequest::new(&install, &target))
                .await
                .unwrap_err(),
            backend
                .uninstall(UninstallRequest::new(&uninstall, &target))
                .await
                .unwrap_err(),
            backend
                .update(UpdateRequest::new(&update, &target))
                .await
                .unwrap_err(),
        ] {
            assert!(matches!(error, Error::DryRun { .. }), "{error:?}");
        }
        assert!(fake.calls().is_empty(), "no refusal may dispatch");
    }

    #[tokio::test]
    async fn every_verb_refuses_an_elevation_requirement_without_a_grant() {
        let fake = FakeRunner::new().strict();
        let backend = backend(&fake);
        let target = target();
        let mut install = install_plan(install_operation());
        let mut uninstall = uninstall_plan(uninstall_operation());
        let mut update = update_plan(update_operation());
        install.requires_elevation = true;
        uninstall.requires_elevation = true;
        update.requires_elevation = true;
        for error in [
            backend
                .install(InstallRequest::new(&install, &target))
                .await
                .unwrap_err(),
            backend
                .uninstall(UninstallRequest::new(&uninstall, &target))
                .await
                .unwrap_err(),
            backend
                .update(UpdateRequest::new(&update, &target))
                .await
                .unwrap_err(),
        ] {
            assert!(
                matches!(error, Error::ElevationRequired { .. }),
                "{error:?}"
            );
        }
        assert!(fake.calls().is_empty(), "no refusal may dispatch");
    }

    #[tokio::test]
    async fn every_verb_refuses_a_package_that_is_not_a_name_before_dispatching() {
        let fake = FakeRunner::new().strict();
        let backend = backend(&fake);
        let target = target();
        let install = install_plan(Operation::PnpmInstall {
            package: "--allow-build".to_owned(),
            version: None,
            global: true,
        });
        let uninstall = uninstall_plan(Operation::PnpmUninstall {
            package: "--registry=http://127.0.0.1:9/".to_owned(),
            global: true,
        });
        let update = update_plan(Operation::PnpmUpdate {
            package: "cowsay --allow-build".to_owned(),
            global: true,
        });
        let refused = [
            backend
                .install(InstallRequest::new(&install, &target))
                .await
                .unwrap_err(),
            backend
                .uninstall(UninstallRequest::new(&uninstall, &target))
                .await
                .unwrap_err(),
            backend
                .update(UpdateRequest::new(&update, &target))
                .await
                .unwrap_err(),
        ];
        for (error, package) in refused.iter().zip([
            "--allow-build",
            "--registry=http://127.0.0.1:9/",
            "cowsay --allow-build",
        ]) {
            assert!(
                matches!(error, Error::Command(toride_runner::Error::Other(_))),
                "{error:?}"
            );
            assert!(error.to_string().contains(package), "{error}");
        }
        let tarball = install_plan(Operation::PnpmInstall {
            package: "cowsay.tgz".to_owned(),
            version: None,
            global: true,
        });
        let error = backend
            .install(InstallRequest::new(&tarball, &target))
            .await
            .unwrap_err();
        assert!(
            matches!(error, Error::Command(toride_runner::Error::Other(_))),
            "pnpm would install cowsay.tgz from the working directory: {error:?}"
        );
        assert!(fake.calls().is_empty(), "no refusal may dispatch");
    }

    #[test]
    fn sync_twins_refuse_a_package_that_is_not_a_name_before_dispatching() {
        let fake = FakeRunner::new().strict();
        let backend = backend(&fake);
        let target = target();
        let install = install_plan(Operation::PnpmInstall {
            package: "--allow-build".to_owned(),
            version: None,
            global: true,
        });
        let uninstall = uninstall_plan(Operation::PnpmUninstall {
            package: "--allow-build".to_owned(),
            global: true,
        });
        let update = update_plan(Operation::PnpmUpdate {
            package: "--allow-build".to_owned(),
            global: true,
        });
        for error in [
            backend
                .install_sync(InstallRequest::new(&install, &target))
                .unwrap_err(),
            backend
                .uninstall_sync(UninstallRequest::new(&uninstall, &target))
                .unwrap_err(),
            backend
                .update_sync(UpdateRequest::new(&update, &target))
                .unwrap_err(),
        ] {
            assert!(
                matches!(error, Error::Command(toride_runner::Error::Other(_))),
                "{error:?}"
            );
            assert!(error.to_string().contains("--allow-build"), "{error}");
        }
        assert!(fake.calls().is_empty(), "no refusal may dispatch");
    }

    #[tokio::test]
    async fn install_refuses_a_version_that_is_not_an_exact_spelling_before_dispatching() {
        for version in [
            "1.5.0 --allow-build",
            "",
            "^1.5.0",
            "3.0.x",
            "1.5.X",
            "3.0",
            "3",
            "1.2.3-",
            "1.2.3+",
            "01.5.0",
            "latest",
            "file:/tmp/evil-pkg",
            "https://registry.example/cowsay-1.5.0.tgz",
            "npm:other@1.0.0",
        ] {
            let fake = FakeRunner::new().strict();
            let backend = backend(&fake);
            let plan = install_plan(Operation::PnpmInstall {
                package: "cowsay".to_owned(),
                version: Some(Version::new(version)),
                global: true,
            });
            for error in [
                backend
                    .install(InstallRequest::new(&plan, &target()))
                    .await
                    .unwrap_err(),
                backend
                    .install_sync(InstallRequest::new(&plan, &target()))
                    .unwrap_err(),
            ] {
                assert!(
                    matches!(error, Error::Command(toride_runner::Error::Other(_))),
                    "{version:?}: {error:?}"
                );
                assert!(error.to_string().contains(version), "{error}");
            }
            assert!(fake.calls().is_empty(), "no refusal may dispatch");
        }
    }

    #[tokio::test]
    async fn every_verb_refuses_an_operation_outside_the_global_scope() {
        let fake = FakeRunner::new().strict();
        let backend = backend(&fake);
        let target = target();
        let install = install_plan(Operation::PnpmInstall {
            package: "cowsay".to_owned(),
            version: None,
            global: false,
        });
        let uninstall = uninstall_plan(Operation::PnpmUninstall {
            package: "cowsay".to_owned(),
            global: false,
        });
        let update = update_plan(Operation::PnpmUpdate {
            package: "cowsay".to_owned(),
            global: false,
        });
        for error in [
            backend
                .install(InstallRequest::new(&install, &target))
                .await
                .unwrap_err(),
            backend
                .uninstall(UninstallRequest::new(&uninstall, &target))
                .await
                .unwrap_err(),
            backend
                .update(UpdateRequest::new(&update, &target))
                .await
                .unwrap_err(),
            backend
                .install_sync(InstallRequest::new(&install, &target))
                .unwrap_err(),
            backend
                .uninstall_sync(UninstallRequest::new(&uninstall, &target))
                .unwrap_err(),
            backend
                .update_sync(UpdateRequest::new(&update, &target))
                .unwrap_err(),
        ] {
            assert!(
                matches!(error, Error::Command(toride_runner::Error::Other(_))),
                "{error:?}"
            );
            assert!(error.to_string().contains("global scope only"), "{error}");
        }
        assert!(
            fake.calls().is_empty(),
            "`pnpm add` without -g writes into the working directory, so nothing may dispatch"
        );
    }

    fn assert_command_ran_and_failed(fake: &FakeRunner, error: &Error, expected_stderr: &str) {
        assert!(
            matches!(error, Error::Command(_)),
            "a non-zero exit is a command error: {error:?}"
        );
        assert!(error.to_string().contains(expected_stderr), "{error}");
        assert_eq!(fake.calls().len(), 1, "the command ran");
    }

    #[tokio::test]
    async fn a_failed_command_is_an_error_on_every_verb() {
        let target = target();
        let failed = || {
            CommandOutput::from_stderr(
                "ERR_PNPM_FETCH_404 GET https://registry.npmjs.org/typescript: Not Found - 404\n",
                1,
            )
        };
        let missing = || {
            CommandOutput::from_stderr(
                "ERR_PNPM_CANNOT_REMOVE_MISSING_DEPS Cannot remove 'typescript'\n",
                1,
            )
        };
        let install = install_plan(install_operation());
        let uninstall = uninstall_plan(uninstall_operation());
        let update = update_plan(update_operation());

        let fake = FakeRunner::new()
            .strict()
            .respond(command("pnpm", ["add", "-g", "typescript"]), failed());
        assert_command_ran_and_failed(
            &fake,
            &backend(&fake)
                .install(InstallRequest::new(&install, &target))
                .await
                .unwrap_err(),
            "ERR_PNPM_FETCH_404",
        );

        let fake = FakeRunner::new()
            .strict()
            .respond(command("pnpm", ["add", "-g", "typescript"]), failed());
        assert_command_ran_and_failed(
            &fake,
            &backend(&fake)
                .install_sync(InstallRequest::new(&install, &target))
                .unwrap_err(),
            "ERR_PNPM_FETCH_404",
        );

        let fake = FakeRunner::new()
            .strict()
            .respond(command("pnpm", ["remove", "-g", "typescript"]), missing());
        assert_command_ran_and_failed(
            &fake,
            &backend(&fake)
                .uninstall(UninstallRequest::new(&uninstall, &target))
                .await
                .unwrap_err(),
            "ERR_PNPM_CANNOT_REMOVE_MISSING_DEPS",
        );

        let fake = FakeRunner::new()
            .strict()
            .respond(command("pnpm", ["remove", "-g", "typescript"]), missing());
        assert_command_ran_and_failed(
            &fake,
            &backend(&fake)
                .uninstall_sync(UninstallRequest::new(&uninstall, &target))
                .unwrap_err(),
            "ERR_PNPM_CANNOT_REMOVE_MISSING_DEPS",
        );

        let fake = FakeRunner::new().strict().respond(
            command("pnpm", ["update", "-g", "--latest", "typescript"]),
            failed(),
        );
        assert_command_ran_and_failed(
            &fake,
            &backend(&fake)
                .update(UpdateRequest::new(&update, &target))
                .await
                .unwrap_err(),
            "ERR_PNPM_FETCH_404",
        );

        let fake = FakeRunner::new().strict().respond(
            command("pnpm", ["update", "-g", "--latest", "typescript"]),
            failed(),
        );
        assert_command_ran_and_failed(
            &fake,
            &backend(&fake)
                .update_sync(UpdateRequest::new(&update, &target))
                .unwrap_err(),
            "ERR_PNPM_FETCH_404",
        );
    }

    #[tokio::test]
    async fn version_probes_refuse_a_package_that_is_not_a_name_before_dispatching() {
        let fake = FakeRunner::new().strict();
        let backend = backend(&fake);
        for id in ["--registry=http://127.0.0.1:9/", "--json"] {
            for error in [
                backend.available_versions(id).await.unwrap_err(),
                backend.available_version(id).await.unwrap_err(),
                backend.available_versions_sync(id).unwrap_err(),
                backend.available_version_sync(id).unwrap_err(),
            ] {
                assert!(
                    matches!(error, Error::Command(toride_runner::Error::Other(_))),
                    "{id}: {error:?}"
                );
            }
        }
        assert!(fake.calls().is_empty(), "no refusal may dispatch");
    }

    #[test]
    fn sync_twins_run_the_planned_argv_and_refuse_a_dry_run() {
        let spec = command("pnpm", ["add", "-g", "typescript"]);
        let fake = FakeRunner::new()
            .strict()
            .respond(spec.clone(), CommandOutput::from_stdout("+ typescript"));
        let backend = backend(&fake);
        backend
            .install_sync(InstallRequest::new(
                &install_plan(install_operation()),
                &target(),
            ))
            .unwrap();
        fake.assert_called_with(&spec);

        let error = backend
            .install_sync(InstallRequest::new(
                &install_plan(install_operation()).dry_run(true),
                &target(),
            ))
            .unwrap_err();
        assert!(matches!(error, Error::DryRun { .. }), "{error:?}");

        for error in [
            backend
                .uninstall_sync(UninstallRequest::new(
                    &uninstall_plan(uninstall_operation()).dry_run(true),
                    &target(),
                ))
                .unwrap_err(),
            backend
                .update_sync(UpdateRequest::new(
                    &update_plan(update_operation()).dry_run(true),
                    &target(),
                ))
                .unwrap_err(),
        ] {
            assert!(matches!(error, Error::DryRun { .. }), "{error:?}");
        }
        assert_eq!(
            fake.calls().len(),
            1,
            "only the install ran; the dry-run refusals dispatched nothing"
        );
    }

    #[test]
    fn sync_listing_and_version_probes_mirror_the_async_ones() {
        let fake = FakeRunner::new()
            .strict()
            .respond(list_spec(), CommandOutput::from_stdout(LISTING))
            .respond(versions_spec(), CommandOutput::from_stdout("\"5.4.5\""))
            .respond(latest_spec(), CommandOutput::from_stdout("5.4.5\n"));
        let backend = backend(&fake);
        assert_eq!(
            backend
                .list_installed_sync(ListQuery::id("@anthropic-ai/claude-code"))
                .unwrap(),
            [InstalledApp {
                id: "@anthropic-ai/claude-code".to_owned(),
                version: Some("2.1.247".to_owned())
            }]
        );
        assert_eq!(
            backend.available_versions_sync("typescript").unwrap(),
            [Version::new("5.4.5")]
        );
        assert_eq!(
            backend.available_version_sync("typescript").unwrap(),
            Some(Version::new("5.4.5"))
        );
        fake.assert_called_with(&list_spec());
        fake.assert_called_with(&versions_spec());
        fake.assert_called_with(&latest_spec());
    }
}
