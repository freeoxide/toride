# Changelog

All notable changes to this crate are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the crate
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- With the `http` feature, the Homebrew catalog-index cache resolves its
  cache directory through `toride_fs::xdg::cache_dir`: an `XDG_CACHE_HOME`
  set to an absolute path is now honoured on macOS too. Linux behaviour is
  unchanged. The `http` feature now depends on `toride-fs` instead of
  `dirs`.
- `HomebrewClient::new()` / `HomebrewAdapter::new()` now store the Homebrew
  index cache under `<cache>/toride/homebrew/` instead of
  `<cache>/homebrew/`, avoiding the macOS case-insensitive directory name
  overlap with Homebrew's own cache. Old files there are harmless
  1-hour-TTL orphans. `with_cache_dir(dir)` still caches under
  `<dir>/homebrew/`.

## [0.2.0] - 2026-10-12

### Added

- `InstallMethod::Bun` for bun's global CLI-tool scope
  (`bun add -g <package>[@<version>]`): `Registry::plan`, `plan_update`,
  and `plan_uninstall` render its `add` / `update` / `remove` `-g` argv,
  mirroring toride-apps' `Operation::argv` spellings, and bun covers
  every OS like the other language managers.
- `InstallMethod::Pnpm` for pnpm's global CLI-tool scope
  (`pnpm add -g <package>[@<version>]`): `Registry::plan`, `plan_update`,
  and `plan_uninstall` render its `add -g` / `update -g --latest` /
  `remove -g` argv, mirroring toride-apps' `Operation::argv` spellings,
  and pnpm covers every OS like the other language managers.

## [0.1.0] - 2026-10-02

Initial crates.io release.

### Added

- Lifecycle argv renders beside `Registry::plan`: `plan_update` and
  `plan_uninstall` mirror toride-apps' `Operation::argv` spellings
  (`brew upgrade/uninstall [--cask]`, `flatpak update/uninstall --user`,
  the per-family distro update/uninstall verbs, and the language
  managers' own verbs); updates keep install's gates minus the
  direct-download fallback, uninstalls skip the install-only claim gate,
  and `Direct` methods render `Unsupported` for both.
- The alias index (DESIGN.md §5, offline subset): `AliasIndex` maps the
  canonical id to per-source `SourceRef` rows (JSON-serializable,
  preloadable via `RegistryBuilder::with_alias_index`); `search` merges
  same-app hits across adapters: never within one adapter's own hits:
  into one row carrying every source's refs and records it, suffixed
  per DESIGN.md §5 when a same-slug row conflicts (`notes` →
  `notes-flathub`) so no two rows share one id, and `resolve` consults
  the index when every primary lookup misses.
- Normalized `App` model with `TorideId`, `SourceRef`, platform claims,
  checksummed `Artifact`s, and `InstallMethod` descriptors.
- `Adapter` trait with a strict parse/fetch split: pure `&str` → `App`
  parsers (fixture-tested offline) and thin fetch clients.
- Source adapters for Homebrew (formula + cask, with a cached catalog
  index for search), Flathub, AppStream/DEP-11, and a parse-only
  Repology alias oracle.
- `Registry` facade: search fan-out with per-source error tolerance,
  resolve merging `SourceRef` rows, and per-platform `PlannedOp`
  rendering.
- Alias layer deriving the canonical `TorideId` and mapping it to
  per-source ids through the Repology-backed alias index.
- Sha256 and sha512 checksum modeling plus per-source verification
  policies marking unverifiable artifacts explicitly.
- The `http` feature carrying the fetch engine (reqwest, gzip, tokio) is
  off the default feature set; the default build is the pure parse half.

### Changed

- `Registry::plan` (and the new lifecycle renders) refuse Homebrew
  casks on non-macOS hosts: casks are macOS-only, matching
  toride-apps' planner: routing the install to the checksummed
  direct-download fallback (or `Unsupported`) instead of rendering a
  `brew --cask` argv Linuxbrew would reject.

[Unreleased]: https://github.com/freeoxide/toride/compare/toride-registry-v0.2.0...HEAD
[0.2.0]: https://github.com/freeoxide/toride/releases/tag/toride-registry-v0.2.0
[0.1.0]: https://github.com/freeoxide/toride/releases/tag/toride-registry-v0.1.0
