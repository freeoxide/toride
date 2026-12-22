# Toride: Remaining Work

Single consolidated list of open items across the active plans and test logs.
All prior product/design decisions from [home-hygiene-plan.md](home-hygiene-plan.md)
are resolved and implemented.

Completed in this pass:
- Fixed the 3 clippy lint errors in `crates/toride-monitor/src/ports.rs`.
- Added `scripts/macos-sdk-build.sh` for reproducible macOS SDK `/usr/lib/liblzma.5.dylib` linking.
- Added read-only downgrade/backend/direct-artifact migration planning (`migration_plan()` and `toride migrate FILE`).
- Coordinated standalone macOS `toride install` with the shared `.workflow.lock`.

Closed work and historical test notes remain in their original documents:

- [workflow-recovery.md](workflow-recovery.md) — workflow recovery design, CLI/TUI usage, and verification notes
- [templates.md](templates.md) — user template format, privileges, and rollback semantics
- [home-hygiene-plan.md](home-hygiene-plan.md) — XDG and `$HOME` audit plan (items 2–12 and 14 completed)
- [macos-chrome-test.md](macos-chrome-test.md) — macOS Homebrew/Chrome cask test record
- [macos-herdr-test.md](macos-herdr-test.md) — macOS Herdr Core signed bundle test record
- [publishing.md](publishing.md) — crates.io release procedure
- [setup-bundles-plan.md](setup-bundles-plan.md) — closed out (all deferred items resolved)
- [runner-remaining-work.md](runner-remaining-work.md) — closed out (section 6 deferred by decision)

---

## 1. Deeper engineering follow-ups (optional future phases)

- **Managed app reinstall & smoke tests:** Add per-backend smoke tests and verified reinstall support for managed apps beyond direct binaries.
- **Discovery and lifecycle:** Add signed release discovery, additional archive formats (direct DMG artifacts remain unsupported by the planner), and lifecycle commands. Consider curated advisories later.

## 2. Live hardware, platform, and release verification (external environments)

- **Fresh macOS machines & authorization:** Combined clean-machine test with both Xcode Command Line Tools and Homebrew missing in one authorization flow, plus SSH desktop authorization.
- **Homebrew cold-start & rollback:** Fresh uninitialized Homebrew Ruby download and Chrome cask rollback on a disposable host.
- **Intel macOS & manager chains:** Test Intel (`x86_64`) builds and live installs across every manager chain (`brew`, `cask`, `mise`, `cargo`, `npm`, `bun`, `pnpm`, `pipx`, `uv`).
- **Interactive macOS XDG check:** With and without the four `XDG_*` variables exported, confirm config, apps manifest, and log paths; mise fallback (`~/.config/mise/config.toml`); Settings *Home directory* block; and the `direnv` zsh hint targeting `$ZDOTDIR/.zshrc`.

## 3. Release housekeeping

- Move `## [Unreleased]` changelog entries into the release version section and publish crates per [publishing.md](publishing.md).

## 4. Deferred by decision

- **Centralized telemetry:** Deferred (local-only journal and history under `data_dir/toride/templates-state/`).
- **Direct DMG planner support:** Unsupported by design today.
- **Runner deferred items:** See section 6 of [runner-remaining-work.md](runner-remaining-work.md).
