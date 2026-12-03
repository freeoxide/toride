//! # toride-apps
//!
//! The app install/uninstall **execution** layer: it consumes the normalized
//! [`App`](toride_registry::App) model from `toride-registry` (which
//! deliberately stops at *describing* what to run) and turns each
//! [`InstallMethod`] into a concrete, backend-routed operation that is
//! actually executed on the host, closing the gap the registry crate
//! documents as out of scope.
//!
//! ## Design
//!
//! The crate is split into:
//!
//! - a pure **planner** ([`plan_install`], [`plan_uninstall`], carried types
//!   [`InstallPlan`], [`UninstallPlan`], [`Operation`]) that derives exact
//!   manager argv from a registry `App` plus a host [`Target`]: no I/O, no
//!   clock, no processes, fully fixture-testable;
//! - the [`Backend`] trait: the contract one install technology (homebrew,
//!   flatpak, snap, a distro manager) implements: install, uninstall,
//!   `list_installed`, status, plus an applicability probe;
//! - a thin **runner seam** ([`CommandRunner`]) over
//!   `toride_runner::Runner` so every backend command is constructed and
//!   executed through one injectable, fake-able choke point: backends never
//!   spawn processes directly;
//! - the [`Apps`] **facade** composing all of the above with a
//!   [`RecordStore`] (the default is the JSON install manifest) and the
//!   registry adapters into the user-facing operations (ensure-installed
//!   at a version, uninstall, update, adopt, status, search,
//!   available-version listing, pin/unpin);
//! - the multi-source **detection** layer ([`Detector`],
//!   [`MultiSourceDetector`]): every hit for one name across `$PATH`, mise
//!   shims, and the backends' own listing probes, merged by canonical path;
//! - the **sync execution path**: every [`Backend`] operation has a
//!   `_sync` twin executing on the calling thread through
//!   `toride-runner`'s DuctRunner-backed seam, and [`AppsBlocking`]
//!   (via [`Apps::blocking`]) drives the same lifecycle verbs
//!   synchronously with in-line manifest saves: the surface an all-sync
//!   embedder drives by default, with no tokio anywhere in the normal
//!   dependency graph. The non-default `tokio` feature adds runtime
//!   offloading (`spawn_blocking`) for the async facade's command
//!   dispatch and manifest saves; without it they run on the calling
//!   thread. The registry rides its parse half by default: the
//!   non-default `registry-http` feature opts its fetch engine (and its
//!   tokio) back in for callers registering concrete source adapters,
//!   and the non-default `direct` feature wires direct-download installs
//!   over toride-installer's verified pipeline (bringing its tokio and
//!   reqwest with it).
//!
//! ## Pipeline
//!
//! 1. **Resolve**: the [`Apps`] facade resolves the [`TorideId`] through
//!    the registered registry adapters (each asked to look up the slug
//!    under its own source kind; the first hit wins), yielding a
//!    normalized registry `App`. (`status` short-circuits this: a manifest
//!    record is answered from local state alone.)
//! 2. **Plan**: [`plan_install`] / [`plan_uninstall`] match the app's
//!    [`InstallMethod`] against the host [`Target`], check platform claims
//!    (empty claims are skipped, per the model's contract), refuse disabled
//!    apps, and produce a plan naming the concrete [`BackendId`], the exact
//!    [`Operation`] argv, a `dry_run` slot, and (for distro managers) an
//!    explicit `requires_elevation` requirement (toride never auto-sudoes).
//! 3. **Route**: the plan's backend id selects the [`Backend`] impl that
//!    executes it.
//! 4. **Execute**: the backend runs the operation's commands through the
//!    shared [`CommandRunner`] seam, honoring the plan's `dry_run` and
//!    elevation requirements.
//! 5. **Record & verify**: post-install state is recorded through the
//!    [`RecordStore`] seam (the default JSON manifest; a corrupt prior
//!    document is quarantined aside, never a fatal stop) and re-queried
//!    (status layers, built on top of this crate's
//!    [`Backend::list_installed`] / [`Backend::status`]). A detected
//!    install toride never recorded can be claimed with
//!    [`Apps::adopt`] instead of being refused as foreign.
//!
//! ## Quick start
//!
//! The [`Apps`] facade is the front door: registry adapters in, executed
//! operations out, every mutation recorded in the install manifest. This
//! example runs offline (no adapters, no backends attached) and still
//! exercises the real pipeline: a full build calls `.adapter(...)` per
//! registry source and `.detect_backends()` to wire whatever this host has:
//!
//! ```
//! use toride_apps::{AppInstallOptions, AppStatus, Apps, AppsError};
//!
//! # #[tokio::main]
//! # async fn main() -> Result<(), AppsError> {
//! // A scratch manifest for the example; a real CLI drops the override
//! // and uses the default data-dir location.
//! let scratch = std::env::temp_dir()
//!     .join(format!("toride-apps-quickstart-{}.json", std::process::id()));
//! let manifest_path = scratch
//!     .to_str()
//! .ok_or(AppsError::NoManifestPath)?
//!     .to_owned();
//!
//! let id = toride_registry::TorideId::slugify("firefox");
//! let mut apps = Apps::builder().manifest_path(manifest_path.as_str()).build()?;
//!
//! // status() is manifest-first: no record, no adapters, no backends:
//! // an honest NotInstalled, with nothing executed to learn it.
//! assert_eq!(apps.status(&id).await?, AppStatus::NotInstalled);
//!
//! // ensure_installed() resolves through the registered adapters; with
//! // none registered, the id is Unresolved, never guessed at.
//! assert!(matches!(
//!     apps.ensure_installed(&id, AppInstallOptions::new()).await,
//!     Err(AppsError::Unresolved { .. })
//! ));
//! # Ok(())
//! # }
//! ```
//!
//! ## `InstallMethod` coverage (wave 1)
//!
//! - [`InstallMethod::Homebrew`] → [`Operation::BrewInstall`] /
//!   [`Operation::BrewUninstall`] (`--cask` vs plain token, `--zap` on
//!   request)
//! - [`InstallMethod::Flatpak`] → [`Operation::FlatpakInstall`] (remote +
//!   derived `app/<id>/<arch>/stable` ref + user installation) /
//!   [`Operation::FlatpakUninstall`] (bare app id flatpak resolves against
//!   installed refs + user installation)
//! - [`InstallMethod::Distro`] → [`Operation::DistroInstall`] /
//!   [`Operation::DistroUninstall`] with the family's manager verbs (apt,
//!   dnf, pacman, apk) and a mandatory elevation requirement
//! - [`Operation::BrewUpgrade`] / [`Operation::FlatpakUpdate`] /
//!   [`Operation::DistroUpdate`] complete the lifecycle: update plans are
//!   derived from the manifest record's own identifiers
//!   ([`Apps::update`]), never re-resolved through the registry
//! - Snap rides the same surface with no registry method of its own:
//!   there is no `InstallMethod::Snap` to route yet (snapcraft.io
//!   source data is a later registry round), so
//!   [`Operation::SnapInstall`] / [`Operation::SnapUninstall`] /
//!   [`Operation::SnapUpdate`] are constructed at the operation seam
//!   directly. [`backends::SnapBackend`] executes them (`snap install`
//!   with the planned `--channel`, `snap remove`, `snap refresh`),
//!   auto-attaches through
//!   [`detect_backends`](AppsBuilder::detect_backends) when the snap
//!   CLI is on the PATH or through the builder's `snap` slot, and
//!   answers list / status / outdated from snapd's tables. Records
//!   carry the snap name ([`NativeIds::Snap`]), so uninstall and
//!   update replay the recorded identity exactly like brew and flatpak
//!   records.
//! - Language ecosystems: [`InstallMethod::Npm`] / [`InstallMethod::Cargo`] /
//!   [`InstallMethod::Pipx`] / [`InstallMethod::Uv`] (and
//!   [`InstallMethod::Mise`] under the non-default `mise` feature) route
//!   through the planner like every other method:
//!   [`Operation::NpmInstall`] / [`Operation::CargoInstall`] /
//!   [`Operation::PipxInstall`] / [`Operation::UvInstall`] with their
//!   uninstall and update verbs, executed by [`NpmBackend`],
//!   [`CargoBackend`], [`PipxBackend`], [`UvBackend`], and `MiseBackend`.
//!   Their backends auto-attach through
//!   [`detect_backends`](AppsBuilder::detect_backends) when the manager
//!   binary is discoverable (mise only under the `mise` feature), or
//!   per-instance through the builder's `npm`/`cargo`/`pipx`/`uv`/`mise`
//!   slots, and records carry their package/crate/tool names, so
//!   uninstall and update replay the recorded identity exactly like brew
//!   and flatpak records. npm, cargo, pipx, and uv stay default-feature
//!   and tokio-free; mise rides the `mise` feature because its client
//!   needs an async runtime.
//! - [`InstallMethod::Bun`] routes through the planner the same way:
//!   [`Operation::BunInstall`] / [`Operation::BunUninstall`] /
//!   [`Operation::BunUpdate`] run `bun add -g` / `bun remove -g` /
//!   `bun update -g --latest` (without `--latest`, bun leaves an exactly
//!   pinned package where it is), executed by [`BunBackend`]. It
//!   auto-attaches through
//!   [`detect_backends`](AppsBuilder::detect_backends) when `bun` is
//!   discoverable, or per-instance through the builder's `bun` slot, and
//!   records carry the package name ([`NativeIds::Bun`]).
//!   Default-feature and tokio-free like npm. Its listing is bun's text
//!   tree (`bun pm -g ls`), which exits 1 on a bun with nothing
//!   installed globally and reads as empty; versions come from
//!   `bun info --global`. The package has to be spelled like an npm
//!   package name (`name` or `@scope/name`) and the version like an exact
//!   version (`1.5.0`, `1.2.3-beta.1`): the planner refuses anything
//!   else, since bun reads `--trust` there as a flag, `x.tgz` as a
//!   tarball from the working directory and `file:…` as a directory to
//!   install, and so does the backend for a plan or a record that carries
//!   one. The backend manages the global scope only and refuses an
//!   operation that asks for less: `bun add` without `-g` writes a
//!   `package.json`, a lockfile and `node_modules` into the working
//!   directory.
//! - [`InstallMethod::Pnpm`] routes through the planner the same way:
//!   [`Operation::PnpmInstall`] / [`Operation::PnpmUninstall`] /
//!   [`Operation::PnpmUpdate`] run `pnpm add -g` / `pnpm remove -g` /
//!   `pnpm update -g --latest` (without `--latest`, pnpm leaves an exactly
//!   pinned package where it is), executed by [`PnpmBackend`]. It
//!   auto-attaches through
//!   [`detect_backends`](AppsBuilder::detect_backends) when `pnpm` is
//!   discoverable, or per-instance through the builder's `pnpm` slot, and
//!   records carry the package name ([`NativeIds::Pnpm`]).
//!   Default-feature and tokio-free like npm. Its listing is pnpm's JSON
//!   array (`pnpm ls -g --json --depth 0`), where an empty array or
//!   missing `dependencies` reads as empty and a `PNPM_HOME`-not-on-`PATH`
//!   exit stays a command failure with its stderr; versions come from
//!   `pnpm view`. The package has to be spelled like an npm package name
//!   (`name` or `@scope/name`) and the version like an exact version
//!   (`1.5.0`, `1.2.3-beta.1`): the planner refuses anything else, and so
//!   does the backend for a plan or a record that carries one, so nothing
//!   can put `--allow-build` or `--registry=` on pnpm's command line,
//!   extract a tarball from the working directory, or install a `file:`
//!   path. The backend manages the global scope only and refuses an
//!   operation that asks for less: `pnpm add` without `-g` writes into
//!   the working directory.
//! - [`InstallMethod::Direct`] → `DirectInstall` / `DirectUninstall`
//!   operations under the non-default `direct`
//!   feature: toride-installer's sha256-enforcing pipeline (`Strict` by
//!   default, `Lenient` only behind an explicit backend opt) installs
//!   into the direct backend's install dir, the manifest records the
//!   download provenance (URL, digest, binary path), and the uninstall
//!   deletes only that canonicalized install-dir binary. Without the
//!   feature the planner reports [`Error::UnsupportedMethod`].

#![deny(unsafe_code)]
#![allow(clippy::missing_errors_doc)]
#![allow(clippy::missing_panics_doc)]
#![allow(clippy::must_use_candidate)]
#![allow(clippy::module_name_repetitions)]
#![allow(clippy::return_self_not_must_use)]

pub mod apps;
pub mod backend;
pub mod backends;
pub mod detect;
pub mod error;
pub mod manifest;
pub mod plan;
pub mod runner;
pub mod status;
pub mod store;

// Re-exports: the public API surface.
pub use apps::{
    AdoptProvenance, AppInstallOptions, AppUninstallOptions, AppUpdateOptions, Apps, AppsBlocking,
    AppsBuilder, AppsError, AppsResult, BatchOutcome, EnsureAppOutcome, UninstallAppOutcome,
    UpdateOutcome, UpdatePreview,
};
pub use backend::{
    Backend, BackendId, BackendStatus, InstallOutcome, InstallRequest, InstalledApp, ListQuery,
    OutdatedEntry, StatusQuery, UninstallOutcome, UninstallRequest, UpdateRequest, Version,
};
pub use detect::{
    Detection, DetectionConfidence, DetectionSource, Detector, MultiSourceDetector,
    MultiSourceDetectorBuilder, merge_by_canonical_path,
};
pub use error::{Error, Result};
pub use manifest::{
    InstallManifest, InstallRecord, ManifestError, ManifestResult, NativeIds, RecordSnapshot,
};
pub use plan::{
    FlatpakInstallation, InstallOptions, InstallPlan, Operation, PackageManager, Target,
    UninstallOptions, UninstallPlan, UpdatePlan, plan_install, plan_uninstall,
};
pub use runner::{CommandRunner, CommandRunnerBuilder, command};
pub use status::{AppStatus, BackendSet, app_status};
pub use store::{JsonRecordStore, RecordStore, StoreLoad};

#[cfg(feature = "mise")]
pub use backends::MiseBackend;
pub use backends::{BunBackend, CargoBackend, NpmBackend, PipxBackend, PnpmBackend, UvBackend};

// Re-exported host-side contract types callers need beside the planner.
pub use toride_registry::{Arch, DistroFamily, InstallMethod, Os, TorideId};
