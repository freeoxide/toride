# Changelog

All notable changes to this crate are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the crate
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- XDG base directory resolution (`xdg::config_dir`, `xdg::data_dir`,
  `xdg::cache_dir`, `xdg::state_dir`). An `XDG_*` variable set to an
  absolute path is honoured on every platform, so setting
  `XDG_CONFIG_HOME` now redirects toride on macOS too, where the `dirs`
  crate alone ignores it. `xdg::xdg_config_home` and friends resolve the
  same variables to the specification's defaults instead of the platform
  convention.
- Home directory audit (`home_audit`): a read-only listing of a home
  directory's dot-entries, each classified against a built-in table of
  relocation rules after [xdg-ninja](https://github.com/b3nj5m1n/xdg-ninja)
  (MIT). The table now holds 127 rules (105 relocatable, 22 keep) and is
  generated from a pinned xdg-ninja revision by
  `dev/home_audit/generate_rules.py` (full MIT notice in the generated
  region); the latest reviewed batch adds common developer and CLI tools
  such as `.deno`, `.fnm`, `.volta`, `.lein`, `.helm`, `.colima`, `.boto`,
  `.rclone.conf`, `.pylintrc`, `.screen` and `.mpv`. Nothing is moved or
  written.

### Changed

- `expand_path` now also expands `${HOME}` and the four `$XDG_*` variables
  (brace forms included). Other variables still pass through untouched.

## [0.2.0] - 2026-10-12

No crate changes; the version advances with the workspace's lockstep
release cadence.

## [0.1.0] - 2026-10-02

Initial crates.io release.

### Added

- Atomic file writes (`atomic_write`, `atomic_write_bytes`,
  `atomic_write_with_perms`) with temp-file-plus-rename semantics and
  explicit POSIX modes on Unix.
- Cross-process file locking over `fd-lock` (`with_lock`,
  `with_lock_path`).
- Optional reads (`read_optional`, `read_optional_bytes`) where a missing
  file is `None` rather than an error.
- Path expansion (`expand_tilde`, `expand_path`).
- Unix permission audits (`check_not_world_writable`,
  `check_owner_is_root`).

[Unreleased]: https://github.com/freeoxide/toride/compare/toride-fs-v0.2.0...HEAD
[0.2.0]: https://github.com/freeoxide/toride/releases/tag/toride-fs-v0.2.0
[0.1.0]: https://github.com/freeoxide/toride/releases/tag/toride-fs-v0.1.0
