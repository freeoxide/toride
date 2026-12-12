//! # bun backend (`bun`)
//!
//! [`BunBackend`] executes the planner's [`Operation::BunInstall`] /
//! [`Operation::BunUninstall`] / [`Operation::BunUpdate`] operations through
//! the shared [`CommandRunner`] seam and answers list/version queries from
//! bun's own output. The backend manages the **global** scope (`-g`);
//! project-local dependencies belong to a project's package manager runs,
//! not to an app layer.
//!
//! A package that is not spelled like an npm package name is refused
//! here too: a hand-built plan or a manifest record can carry one past
//! the planner, and bun would read it as a flag.
//!
//! `bun pm -g ls` prints a text tree, not JSON: a header line, then one
//! `├── name@version` or `└── name@version` row per global package. On a bun
//! with nothing installed globally older bun exits 1 instead, while
//! bun 1.4+ exits 0 printing only a `node_modules (0 installed)` header;
//! both read as an empty listing. `bun info` runs with `--global` so it needs no project
//! directory, but it does need the global `package.json` the first
//! `bun add -g` writes.
//!
//! [`Operation::BunInstall`]: crate::Operation::BunInstall
//! [`Operation::BunUninstall`]: crate::Operation::BunUninstall
//! [`Operation::BunUpdate`]: crate::Operation::BunUpdate

use async_trait::async_trait;

use crate::backend::{
    Backend, BackendId, InstallOutcome, InstallRequest, InstalledApp, ListQuery, UninstallOutcome,
    UninstallRequest, UpdateRequest, Version, ensure_install_allowed, ensure_uninstall_allowed,
    ensure_update_allowed,
};
use crate::error::{Error, Result};
use crate::plan::{Operation, Target, is_exact_version, is_npm_package_name};
use crate::runner::{CommandRunner, command};

const BUN: &str = "bun";

/// The error lines `bun pm -g ls` exits 1 on when nothing is installed
/// globally: no global `package.json` yet, or one left empty by removing
/// the last package (its lockfile went with it).
const EMPTY_GLOBAL_ROOT: [&str; 2] = [
    "error: Lockfile not found",
    "error: No package.json was found for directory ",
];

/// bun [`Backend`]: runs global bun installs/uninstalls/updates and parses
/// bun's `pm -g ls` tree and `info --global` output.
pub struct BunBackend {
    runner: CommandRunner,
}

impl BunBackend {
    /// Create the backend over an explicit seam, with no host assumptions:
    /// the test-friendly constructor.
    #[must_use]
    pub fn new(runner: CommandRunner) -> Self {
        Self { runner }
    }

    /// Create the backend after verifying `bun` is on the host `$PATH` (no
    /// command is executed).
    ///
    /// # Errors
    ///
    /// [`Error::Command`] wrapping `BinaryNotFound` when `bun` is not on the
    /// PATH.
    pub fn detect(runner: CommandRunner) -> Result<Self> {
        let _path = toride_runner::discovery::find_binary(BUN)?;
        Ok(Self::new(runner))
    }

    async fn installed_apps(&self) -> Result<Vec<InstalledApp>> {
        let spec = command(BUN, ["pm", "-g", "ls"]);
        let output = self.runner.run(spec.clone()).await?;
        listing_from_bun_output(&spec, &output)
    }

    fn installed_apps_sync(&self) -> Result<Vec<InstalledApp>> {
        let spec = command(BUN, ["pm", "-g", "ls"]);
        let output = self.runner.run_sync(spec.clone())?;
        listing_from_bun_output(&spec, &output)
    }
}

#[async_trait]
impl Backend for BunBackend {
    fn id(&self) -> BackendId {
        BackendId::Bun
    }

    fn supports(&self, _target: &Target) -> bool {
        true
    }

    async fn install(&self, request: InstallRequest<'_>) -> Result<InstallOutcome> {
        ensure_install_allowed(&request)?;
        let Operation::BunInstall {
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
        let Operation::BunUninstall { package, global } = &request.plan.operation else {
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
        let Operation::BunUpdate { package, global } = &request.plan.operation else {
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
        let spec = command(BUN, ["info", "--global", id, "versions", "--json"]);
        let output = self.runner.run_checked(spec).await?;
        parse_bun_versions(&output.stdout)
    }

    async fn available_version(&self, id: &str) -> Result<Option<Version>> {
        ensure_package_name(id)?;
        let spec = command(BUN, ["info", "--global", id, "version"]);
        let output = self.runner.run_checked(spec).await?;
        parse_bun_latest(&output.stdout)
    }

    fn install_sync(&self, request: InstallRequest<'_>) -> Result<InstallOutcome> {
        ensure_install_allowed(&request)?;
        let Operation::BunInstall {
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
        let Operation::BunUninstall { package, global } = &request.plan.operation else {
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
        let Operation::BunUpdate { package, global } = &request.plan.operation else {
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
        let spec = command(BUN, ["info", "--global", id, "versions", "--json"]);
        let output = self.runner.run_checked_sync(spec)?;
        parse_bun_versions(&output.stdout)
    }

    fn available_version_sync(&self, id: &str) -> Result<Option<Version>> {
        ensure_package_name(id)?;
        let spec = command(BUN, ["info", "--global", id, "version"]);
        let output = self.runner.run_checked_sync(spec)?;
        parse_bun_latest(&output.stdout)
    }
}

fn listing_from_bun_output(
    spec: &toride_runner::CommandSpec,
    output: &toride_runner::CommandOutput,
) -> Result<Vec<InstalledApp>> {
    if output.success {
        return parse_bun_list(&output.stdout);
    }
    if global_root_is_empty(&output.stderr) {
        return Ok(Vec::new());
    }
    Err(Error::Command(toride_runner::Error::Other(format!(
        "bun pm -g ls exited {:?}: {}",
        output.exit_code,
        toride_runner::display::scrub_stderr(spec, output.stderr.trim())
    ))))
}

fn global_root_is_empty(stderr: &str) -> bool {
    stderr.lines().map(str::trim).any(|line| {
        EMPTY_GLOBAL_ROOT
            .iter()
            .any(|marker| line.starts_with(marker))
    })
}

/// The `bun pm -g ls` tree: a header line, then one row per global package.
/// A scoped name keeps its leading `@` (`@scope/name@1.0.0`), so the version
/// starts after the row's last `@`.
fn parse_bun_list(stdout: &str) -> Result<Vec<InstalledApp>> {
    let mut apps = Vec::new();
    for line in stdout.lines() {
        let Some(row) = line
            .strip_prefix("├── ")
            .or_else(|| line.strip_prefix("└── "))
        else {
            continue;
        };
        if let Some((name, version)) = row
            .rsplit_once('@')
            .filter(|(name, version)| !name.is_empty() && !version.is_empty())
        {
            apps.push(InstalledApp {
                id: name.to_owned(),
                version: Some(version.to_owned()),
            });
        }
    }
    if !stdout.trim().is_empty() && apps.is_empty() {
        if is_empty_global_listing(stdout) {
            return Ok(Vec::new());
        }
        return Err(output_parse_error(
            "bun pm -g ls",
            format_args!("no package rows in {stdout:?}"),
        ));
    }
    Ok(apps)
}

/// Whether every non-empty line is a Bun 1.4+ empty-global header:
/// a `node_modules (0 installed)` / `node_modules (0)` line with no tree
/// rows at all. Strict on purpose: a header claiming a non-zero count
/// (or any other banner) with zero parsed rows is a changed shape, not
/// an empty listing.
fn is_empty_global_listing(stdout: &str) -> bool {
    fn is_empty_global_header(line: &str) -> bool {
        let line = line.trim();
        line.ends_with("node_modules (0 installed)") || line.ends_with("node_modules (0)")
    }
    stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .all(is_empty_global_header)
}

fn parse_bun_versions(stdout: &str) -> Result<Vec<Version>> {
    let document: serde_json::Value = serde_json::from_str(stdout)
        .map_err(|error| output_parse_error("bun info versions --json", error))?;
    match document {
        serde_json::Value::Array(items) => Ok(items
            .into_iter()
            .filter_map(|item| item.as_str().map(Version::new))
            .collect()),
        serde_json::Value::String(version) if !version.is_empty() => {
            Ok(vec![Version::new(version)])
        }
        other => Err(output_parse_error(
            "bun info versions --json",
            format_args!("expected a JSON array of versions, got {other}"),
        )),
    }
}

fn parse_bun_latest(stdout: &str) -> Result<Option<Version>> {
    stdout
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(|line| Some(Version::new(line)))
        .ok_or_else(|| {
            output_parse_error(
                "bun info version",
                format_args!("no version line in {stdout:?}"),
            )
        })
}

fn misrouted_operation(operation: &Operation) -> Error {
    Error::Command(toride_runner::Error::Other(format!(
        "bun backend cannot execute non-bun operation: {operation:?}"
    )))
}

/// Refuse a package that is not spelled like an npm package name before it
/// reaches argv. The planner refuses these first, but a hand-built plan or
/// a manifest record can still bring one: `bun update -g --registry=…`
/// re-resolves the whole global tree against that registry, and
/// `bun add -g --trust` prints its usage and exits 0.
fn ensure_package_name(package: &str) -> Result<()> {
    if is_npm_package_name(package) {
        return Ok(());
    }
    Err(Error::Command(toride_runner::Error::Other(format!(
        "bun backend refuses package `{package}`: not spelled like `name` or `@scope/name`, so on a command line it could be read as a flag, a path, an archive or several words"
    ))))
}

/// Refuse an operation outside the global scope: `bun add` without `-g`
/// writes a `package.json`, a lockfile and `node_modules` into whatever
/// directory the process runs in. The planner only spells global ones.
fn ensure_global(operation: &Operation, global: bool) -> Result<()> {
    if global {
        return Ok(());
    }
    Err(Error::Command(toride_runner::Error::Other(format!(
        "bun backend manages the global scope only and refuses {operation:?}"
    ))))
}

/// Refuse a version that is not an exact spelling: bun writes
/// `pkg@1.5.0 --trust` into the global `package.json` as a range it cannot
/// resolve, and `pkg@file:/path` installs that directory.
fn ensure_exact_version(version: &Version) -> Result<()> {
    if is_exact_version(version.as_str()) {
        return Ok(());
    }
    Err(Error::Command(toride_runner::Error::Other(format!(
        "bun backend refuses version `{}`: not an exact spelling such as `1.5.0`, so on a command line it could be read as a flag, a range, a tag or a `file:`/`https:` source",
        version.as_str()
    ))))
}

fn output_parse_error(bun_command: &str, cause: impl std::fmt::Display) -> Error {
    Error::Command(toride_runner::Error::OutputParse(format!(
        "{bun_command}: {cause}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use toride_registry::TorideId;
    use toride_runner::CommandOutput;
    use toride_runner::fake::FakeRunner;

    /// A `bun pm -g ls` tree as bun 1.3 prints it: the header carries the
    /// global install dir and the total package count.
    const TREE: &str = "/home/u/.bun/install/global node_modules (99)\n\
                        ├── @anthropic-ai/claude-code@2.1.247\n\
                        └── claude-multi@0.10.0\n";

    /// What `bun pm -g ls` prints before the first `bun add -g` ever ran.
    const NO_GLOBAL_PACKAGE_JSON: &str = "error: No package.json was found for directory \
          \"/home/u/.bun/install/global\"\nnote: Run \"bun init\" to initialize a project\n";

    fn backend(fake: &FakeRunner) -> BunBackend {
        BunBackend::new(CommandRunner::new(Arc::new(fake.clone())))
    }

    fn list_spec() -> toride_runner::CommandSpec {
        command(BUN, ["pm", "-g", "ls"])
    }

    fn versions_spec() -> toride_runner::CommandSpec {
        command(
            "bun",
            ["info", "--global", "typescript", "versions", "--json"],
        )
    }

    fn latest_spec() -> toride_runner::CommandSpec {
        command("bun", ["info", "--global", "typescript", "version"])
    }

    fn install_operation() -> Operation {
        Operation::BunInstall {
            package: "typescript".to_owned(),
            version: None,
            global: true,
        }
    }

    fn uninstall_operation() -> Operation {
        Operation::BunUninstall {
            package: "typescript".to_owned(),
            global: true,
        }
    }

    fn update_operation() -> Operation {
        Operation::BunUpdate {
            package: "typescript".to_owned(),
            global: true,
        }
    }

    fn install_plan(operation: Operation) -> crate::plan::InstallPlan {
        crate::plan::InstallPlan {
            app: TorideId::slugify("typescript"),
            backend: BackendId::Bun,
            operation,
            dry_run: false,
            requires_elevation: false,
        }
    }

    fn update_plan(operation: Operation) -> crate::plan::UpdatePlan {
        crate::plan::UpdatePlan {
            app: TorideId::slugify("typescript"),
            backend: BackendId::Bun,
            operation,
            dry_run: false,
            requires_elevation: false,
        }
    }

    fn uninstall_plan(operation: Operation) -> crate::plan::UninstallPlan {
        crate::plan::UninstallPlan {
            app: TorideId::slugify("typescript"),
            backend: BackendId::Bun,
            operation,
            dry_run: false,
            requires_elevation: false,
        }
    }

    fn target() -> Target {
        Target::host()
    }

    #[test]
    fn parse_bun_list_reads_plain_and_scoped_rows() {
        assert_eq!(
            parse_bun_list(TREE).unwrap(),
            [
                InstalledApp {
                    id: "@anthropic-ai/claude-code".to_owned(),
                    version: Some("2.1.247".to_owned())
                },
                InstalledApp {
                    id: "claude-multi".to_owned(),
                    version: Some("0.10.0".to_owned())
                }
            ],
            "the name runs up to the LAST @, so a scoped name keeps its own"
        );
        assert_eq!(
            parse_bun_list("/x/install/global node_modules (1)\n└── cowsay@1.5.0\n").unwrap(),
            [InstalledApp {
                id: "cowsay".to_owned(),
                version: Some("1.5.0".to_owned())
            }]
        );
    }

    #[test]
    fn parse_bun_list_answers_empty_for_nothing_installed_and_errors_on_an_unknown_shape() {
        assert_eq!(parse_bun_list("").unwrap(), Vec::new());
        assert_eq!(
            parse_bun_list("/home/u/.bun/install/global node_modules (0 installed)\n").unwrap(),
            Vec::new(),
            "Bun 1.4+ exit-0 empty global header is an empty listing"
        );
        assert_eq!(
            parse_bun_list("/home/u/.bun/install/global node_modules (0)\n").unwrap(),
            Vec::new()
        );
        for stdout in [
            "some random banner\n",
            "/home/u/.bun/install/global node_modules (2 installed)\n",
            "/home/u/.bun/install/global node_modules (3 installed)\n",
        ] {
            let error = parse_bun_list(stdout).unwrap_err();
            assert!(
                matches!(error, Error::Command(toride_runner::Error::OutputParse(_))),
                "strict empty-global check: {stdout:?}: {error:?}"
            );
        }
        let error = parse_bun_list("bun pm ls: some future banner\n").unwrap_err();
        assert!(
            matches!(error, Error::Command(toride_runner::Error::OutputParse(_))),
            "output with no row at all is a changed shape, never an empty list: {error:?}"
        );
    }

    #[tokio::test]
    async fn list_installed_reads_a_failed_listing_of_an_empty_global_root_as_empty() {
        let fake = FakeRunner::new()
            .strict()
            .respond(
                list_spec(),
                CommandOutput::from_stderr("error: Lockfile not found\n", 1),
            )
            .respond(
                list_spec(),
                CommandOutput::from_stderr(NO_GLOBAL_PACKAGE_JSON, 1),
            );
        let backend = backend(&fake);
        assert!(
            backend
                .list_installed(ListQuery::all())
                .await
                .unwrap()
                .is_empty(),
            "removing the last package leaves no lockfile"
        );
        assert!(
            backend
                .list_installed_sync(ListQuery::id("cowsay"))
                .unwrap()
                .is_empty(),
            "a bun that never installed globally has no package.json either"
        );
        fake.assert_called_with(&list_spec());
    }

    #[tokio::test]
    async fn list_installed_reads_bun14_exit0_empty_global_header_as_empty_async_and_sync() {
        let header = "/home/u/.bun/install/global node_modules (0 installed)\n";
        let fake = FakeRunner::new()
            .strict()
            .respond(list_spec(), CommandOutput::from_stdout(header))
            .respond(list_spec(), CommandOutput::from_stdout(header));
        let backend = backend(&fake);
        assert_eq!(
            backend.list_installed(ListQuery::all()).await.unwrap(),
            Vec::<InstalledApp>::new()
        );
        assert_eq!(
            backend.list_installed_sync(ListQuery::all()).unwrap(),
            Vec::<InstalledApp>::new()
        );
        fake.assert_called_with(&list_spec());
    }

    #[tokio::test]
    async fn list_installed_rejects_unrecognized_and_nonzero_headers_async_and_sync() {
        for stdout in [
            "some random banner\n",
            "/home/u/.bun/install/global node_modules (2 installed)\n",
        ] {
            let fake = FakeRunner::new()
                .strict()
                .respond(list_spec(), CommandOutput::from_stdout(stdout))
                .respond(list_spec(), CommandOutput::from_stdout(stdout));
            let backend = backend(&fake);
            let error = backend.list_installed(ListQuery::all()).await.unwrap_err();
            assert!(
                matches!(error, Error::Command(toride_runner::Error::OutputParse(_))),
                "{stdout:?}: {error:?}"
            );
            let error = backend.list_installed_sync(ListQuery::all()).unwrap_err();
            assert!(
                matches!(error, Error::Command(toride_runner::Error::OutputParse(_))),
                "{stdout:?}: {error:?}"
            );
        }
    }

    #[tokio::test]
    async fn list_installed_caps_oversized_stderr_in_its_error() {
        let big = "x".repeat(8192);
        let fake = FakeRunner::new()
            .strict()
            .respond(list_spec(), CommandOutput::from_stderr(&big, 1));
        let backend = backend(&fake);
        let error = backend.list_installed(ListQuery::all()).await.unwrap_err();
        let text = error.to_string();
        assert!(
            text.len() < big.len(),
            "oversized stderr is capped: {}",
            text.len()
        );
        assert!(text.contains("...[stderr truncated]"), "{text}");
    }

    #[tokio::test]
    async fn list_installed_maps_every_other_failed_listing_to_command_error() {
        let fake = FakeRunner::new().strict().respond(
            list_spec(),
            CommandOutput::from_stderr(
                "error: An internal error occurred (No global directory found)",
                1,
            ),
        );
        let error = backend(&fake)
            .list_installed(ListQuery::all())
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Command(_)), "{error:?}");
        assert!(
            error.to_string().contains("No global directory found"),
            "the failure reaches the caller with bun's own words: {error}"
        );
    }

    #[tokio::test]
    async fn list_installed_parses_and_filters_the_global_tree() {
        let fake = FakeRunner::new()
            .strict()
            .respond(list_spec(), CommandOutput::from_stdout(TREE))
            .respond(list_spec(), CommandOutput::from_stdout(TREE));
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
                .list_installed(ListQuery::id("claude-multi"))
                .await
                .unwrap(),
            [InstalledApp {
                id: "claude-multi".to_owned(),
                version: Some("0.10.0".to_owned())
            }]
        );
        fake.assert_called_with(&list_spec());
    }

    #[test]
    fn parse_bun_versions_reads_the_json_array_and_rejects_other_shapes() {
        assert_eq!(
            parse_bun_versions("[\n  \"1.0.0\",\n  \"1.5.0\"\n]\n").unwrap(),
            [Version::new("1.0.0"), Version::new("1.5.0")],
            "bun prints one version per line, a single version included"
        );
        assert_eq!(
            parse_bun_versions("\"1.0.0\"").unwrap(),
            [Version::new("1.0.0")],
            "a bare JSON string is a single version, like pnpm/npm"
        );
        for document in ["\"\"", "{\"1.0.0\":true}", "not json"] {
            let error = parse_bun_versions(document).unwrap_err();
            assert!(
                matches!(error, Error::Command(toride_runner::Error::OutputParse(_))),
                "{document}: {error:?}"
            );
        }
    }

    #[test]
    fn parse_bun_latest_takes_the_first_non_empty_line() {
        assert_eq!(
            parse_bun_latest("1.6.0\n").unwrap(),
            Some(Version::new("1.6.0"))
        );
        assert!(parse_bun_latest("  \n").is_err());
    }

    #[tokio::test]
    async fn available_versions_and_version_probe_the_registry_through_global_info() {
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
        let spec = command("bun", ["add", "-g", "typescript@5.4.5"]);
        let fake = FakeRunner::new().strict().respond(
            spec.clone(),
            CommandOutput::from_stdout("installed typescript@5.4.5"),
        );
        let backend = backend(&fake);
        let operation = Operation::BunInstall {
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
        let uninstall_spec = command("bun", ["remove", "-g", "typescript"]);
        let update_spec = command("bun", ["update", "-g", "--latest", "typescript"]);
        let fake = FakeRunner::new()
            .strict()
            .respond(
                uninstall_spec.clone(),
                CommandOutput::from_stdout("1 package removed"),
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
        assert!(fake.calls().is_empty(), "no bun command may run");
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
        let install = install_plan(Operation::BunInstall {
            package: "--trust".to_owned(),
            version: None,
            global: true,
        });
        let uninstall = uninstall_plan(Operation::BunUninstall {
            package: "--registry=http://127.0.0.1:9/".to_owned(),
            global: true,
        });
        let update = update_plan(Operation::BunUpdate {
            package: "cowsay --trust".to_owned(),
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
            "--trust",
            "--registry=http://127.0.0.1:9/",
            "cowsay --trust",
        ]) {
            assert!(
                matches!(error, Error::Command(toride_runner::Error::Other(_))),
                "{error:?}"
            );
            assert!(error.to_string().contains(package), "{error}");
        }
        let tarball = install_plan(Operation::BunInstall {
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
            "bun would extract cowsay.tgz from the working directory: {error:?}"
        );
        assert!(fake.calls().is_empty(), "no refusal may dispatch");
    }

    #[test]
    fn sync_twins_refuse_a_package_that_is_not_a_name_before_dispatching() {
        let fake = FakeRunner::new().strict();
        let backend = backend(&fake);
        let target = target();
        let install = install_plan(Operation::BunInstall {
            package: "--trust".to_owned(),
            version: None,
            global: true,
        });
        let uninstall = uninstall_plan(Operation::BunUninstall {
            package: "--trust".to_owned(),
            global: true,
        });
        let update = update_plan(Operation::BunUpdate {
            package: "--trust".to_owned(),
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
            assert!(error.to_string().contains("--trust"), "{error}");
        }
        assert!(fake.calls().is_empty(), "no refusal may dispatch");
    }

    #[tokio::test]
    async fn install_refuses_a_version_that_is_not_an_exact_spelling_before_dispatching() {
        for version in [
            "1.5.0 --trust",
            "",
            "^1.5.0",
            "latest",
            "file:/tmp/evil-pkg",
            "https://registry.example/cowsay-1.5.0.tgz",
            "npm:other@1.0.0",
        ] {
            let fake = FakeRunner::new().strict();
            let backend = backend(&fake);
            let plan = install_plan(Operation::BunInstall {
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
        let install = install_plan(Operation::BunInstall {
            package: "cowsay".to_owned(),
            version: None,
            global: false,
        });
        let uninstall = uninstall_plan(Operation::BunUninstall {
            package: "cowsay".to_owned(),
            global: false,
        });
        let update = update_plan(Operation::BunUpdate {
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
            "`bun add` without -g writes into the working directory, so nothing may dispatch"
        );
    }

    fn assert_command_ran_and_failed(fake: &FakeRunner, error: &Error) {
        assert!(
            matches!(error, Error::Command(_)),
            "a non-zero exit is a command error: {error:?}"
        );
        assert!(error.to_string().contains("404"), "{error}");
        assert_eq!(fake.calls().len(), 1, "the command ran");
    }

    #[tokio::test]
    async fn a_failed_command_is_an_error_on_every_verb() {
        let target = target();
        let failed = || {
            CommandOutput::from_stderr(
                "error: GET https://registry.npmjs.org/typescript - 404\n",
                1,
            )
        };

        let fake = FakeRunner::new()
            .strict()
            .respond(command("bun", ["add", "-g", "typescript"]), failed());
        let bun = backend(&fake);
        assert_command_ran_and_failed(
            &fake,
            &bun.install(InstallRequest::new(
                &install_plan(install_operation()),
                &target,
            ))
            .await
            .unwrap_err(),
        );

        let fake = FakeRunner::new()
            .strict()
            .respond(command("bun", ["add", "-g", "typescript"]), failed());
        let bun = backend(&fake);
        assert_command_ran_and_failed(
            &fake,
            &bun.install_sync(InstallRequest::new(
                &install_plan(install_operation()),
                &target,
            ))
            .unwrap_err(),
        );

        let fake = FakeRunner::new()
            .strict()
            .respond(command("bun", ["remove", "-g", "typescript"]), failed());
        let bun = backend(&fake);
        assert_command_ran_and_failed(
            &fake,
            &bun.uninstall(UninstallRequest::new(
                &uninstall_plan(uninstall_operation()),
                &target,
            ))
            .await
            .unwrap_err(),
        );

        let fake = FakeRunner::new()
            .strict()
            .respond(command("bun", ["remove", "-g", "typescript"]), failed());
        let bun = backend(&fake);
        assert_command_ran_and_failed(
            &fake,
            &bun.uninstall_sync(UninstallRequest::new(
                &uninstall_plan(uninstall_operation()),
                &target,
            ))
            .unwrap_err(),
        );

        let fake = FakeRunner::new().strict().respond(
            command("bun", ["update", "-g", "--latest", "typescript"]),
            failed(),
        );
        let bun = backend(&fake);
        assert_command_ran_and_failed(
            &fake,
            &bun.update(UpdateRequest::new(
                &update_plan(update_operation()),
                &target,
            ))
            .await
            .unwrap_err(),
        );

        let fake = FakeRunner::new().strict().respond(
            command("bun", ["update", "-g", "--latest", "typescript"]),
            failed(),
        );
        let bun = backend(&fake);
        assert_command_ran_and_failed(
            &fake,
            &bun.update_sync(UpdateRequest::new(
                &update_plan(update_operation()),
                &target,
            ))
            .unwrap_err(),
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
        let spec = command("bun", ["add", "-g", "typescript"]);
        let fake = FakeRunner::new().strict().respond(
            spec.clone(),
            CommandOutput::from_stdout("installed typescript"),
        );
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
            .respond(list_spec(), CommandOutput::from_stdout(TREE))
            .respond(versions_spec(), CommandOutput::from_stdout("[\"5.4.5\"]"))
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
