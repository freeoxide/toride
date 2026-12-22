# Home directory hygiene: XDG base directories and the home audit

**Status:** PR #28 (`feat/home-hygiene-xdg`) merged into `master` at
`957ba36`. The small contained follow-ups (items 3–9 in
[section 8](#8-next-steps) and item 14) were completed on branch
`feat/home-hygiene-followups`, based on `master` at `957ba36`;
[section 2.4](#24-toride_fshome_audit-a-read-only-audit-of-home),
[section 7](#7-found-along-the-way) and
[section 8](#8-next-steps) record what that branch resolved, and
[section 8](#8-next-steps) lists what remains genuinely open (items 1, 2
and 10–13). Nothing in either branch moves, edits or deletes a file under
`$HOME`.

This file is the record of the clean-home work: what shipped, why it has
this shape, what was left out and why, how far verification reaches, and
what is still open. The user-facing documentation stays with the features
([section 2.8](#28-documentation-and-changelogs)); this file is the plan.
Sections 1–6 and the commit map in [section 9](#9-commit-map) keep the
historical PR #28 record (implemented on `feat/home-hygiene-xdg`, on top
of `master` at `c1a5441`, 2026-12-11) accurate; follow-up resolutions
are called out explicitly where they changed a finding or a next step.
This file now lives at `docs/home-hygiene-plan.md`, next to
`docs/runner-remaining-work.md` (item 14, moved from the repository
root).

## Contents

1. [The problem](#1-the-problem)
2. [What shipped](#2-what-shipped)
3. [Behaviour changes](#3-behaviour-changes)
4. [Decisions](#4-decisions)
5. [Not built](#5-not-built)
6. [Verification](#6-verification)
7. [Found along the way](#7-found-along-the-way)
8. [Next steps](#8-next-steps)
9. [Commit map](#9-commit-map)

## 1. The problem

`$HOME` collects a dotfile per tool. The XDG Base Directory specification
gives every tool four places to put things instead (`~/.config`,
`~/.local/share`, `~/.cache`, `~/.local/state`), but most tools only use them
when the user exports the four `XDG_*_HOME` variables and, per tool, one more
variable of its own (`CARGO_HOME`, `GOPATH`, `NPM_CONFIG_USERCONFIG`, …).
[xdg-ninja](https://github.com/b3nj5m1n/xdg-ninja) polices the result: it
lists `$HOME`, names each dot-entry that has a known relocation setting, and
prints that setting.

Before this branch toride had three gaps against that workflow:

- It resolved its own base directories through the `dirs` crate, which ignores
  the `XDG_*` variables on macOS. A user who exported the variables on a Mac
  redirected every other tool and left toride behind.
- It had no view of `$HOME`, so nothing in toride could say which dot-entries
  have a known fix.
- Templates and config hints could only name a file under `$HOME` by literal
  path or `~`. Neither could say "under the config directory", and a hint
  could not follow an rc file that the shell reads from somewhere else.

## 2. What shipped

### 2.1 `toride_fs::xdg`: two layers

A new module, `crates/toride-fs/src/xdg.rs`, with eight functions. All of them
ignore a variable that is unset, empty or relative, as the specification
requires.

| Layer | Function | Variable set to an absolute path | Otherwise |
| --- | --- | --- | --- |
| specification | `xdg_config_home()` | the variable | `~/.config` |
| specification | `xdg_data_home()` | the variable | `~/.local/share` |
| specification | `xdg_cache_home()` | the variable | `~/.cache` |
| specification | `xdg_state_home()` | the variable | `~/.local/state` |
| toride's files | `config_dir()` | the variable | `dirs::config_dir()` |
| toride's files | `data_dir()` | the variable | `dirs::data_dir()` |
| toride's files | `cache_dir()` | the variable | `dirs::cache_dir()` |
| toride's files | `state_dir()` | the variable | `dirs::state_dir()` |

The toride layer answers *where does toride keep its own files*: the variable
when it is set, otherwise the platform convention (`~/.config` on Linux,
`~/Library/Application Support` on macOS, `AppData` on Windows). The
specification layer answers *where does a tool that follows the convention
look*: always the specification's default. On Linux the two coincide. On macOS
they differ exactly when the variables are unset.

The specification layer exists for paths meant for other tools, which read
the convention's default locations on every platform. `toride-mise` is the
motivating case: it looked for mise's config at
`dirs::config_dir()/mise/config.toml`, which on macOS is
`~/Library/Application Support/mise/config.toml`. mise reads `~/.config/mise`
on every platform, so on macOS toride never found the file. The fallback now
uses `xdg_config_home()`.

`state_dir()` is exported for symmetry with the other three and has no caller
yet.

### 2.2 Base directories across the workspace

Every config, data and cache directory outside `toride-fs` now resolves
through `toride_fs::xdg`. No crate besides `toride-fs` calls
`dirs::config_dir`, `dirs::data_dir`, `dirs::cache_dir` or `dirs::state_dir`
any more; the remaining direct `dirs` calls are `home_dir()`, which the
specification does not cover.

| Crate | Call site | Resolves |
| --- | --- | --- |
| `toride-apps` | `InstallManifest::default_path` | data |
| `toride-backup` | `BackupPaths::resolve` | config, data, cache |
| `toride-cloud` | `CloudPaths::discover` | config |
| `toride-fail2ban` | `Fail2BanPaths::resolve` | config, data |
| `toride-mise` | `fallback_config_path` | specification config |
| `toride-monitor` | `MonitorConfig::default_config` | config |
| `toride-registry` (`http`) | `HomebrewClient::default_cache_dir` | cache |
| `toride-status` | `default_restart_count_path` | data |
| `toride-users` (`config`) | `UsersConfig::default_path` | config |
| `toride` | `persistence` (config file), `user_templates::loader`, `user_templates::exec`, `write_ops` (ranges cache), `about_convert`, `settings_convert` | config, data, cache |

Dependency changes that came with it:

| Crate | `dirs` | `toride-fs` |
| --- | --- | --- |
| `toride-backup`, `toride-cloud`, `toride-monitor`, `toride-users` | removed | already a dependency |
| `toride-registry` | removed (was behind `http`) | added behind `http` |
| `toride-apps`, `toride-mise` | kept, still used for `home_dir()` | added |

Three copies of "where is toride's log file" (`main.rs`, `about_convert`,
`logs_data`) collapsed into one, `about_convert::log_file_path`, with four
callers: the tracing appender, the About screen, the Settings screen and the
Logs sources.

**Follow-up (items 3–4, `feat/home-hygiene-followups`):** two cache roots
moved under toride's own cache directory without changing the resolution
layer above. `toride-registry`'s default Homebrew index cache moved to
`<cache>/toride/homebrew/` (`with_cache_dir` unchanged, commit
`b7914ef`). `toride-cloud`'s `CloudPaths::discover()` now resolves cache
from `<cache>/toride/cloud` (`with_dirs` added; `with_config_dir` keeps
legacy single-root semantics, commit `c6790fa`).

### 2.3 `toride_fs::expand_path`

Besides the leading `~`, `expand_path` now replaces `$HOME` and the four
`$XDG_*` variables, brace forms included. An XDG variable resolves through the
specification layer, so it always has a value: the variable when set,
otherwise the default under the home directory. A template therefore reads
the same on a host that exports the variables and one that does not. `$HOME`
is replaced only when the environment has it; every other `$VAR` passes
through untouched.

### 2.4 `toride_fs::home_audit`: a read-only audit of `$HOME`

A new module, `crates/toride-fs/src/home_audit.rs`. The idea and the
relocation knowledge come from xdg-ninja (MIT, credited in the module docs).

- `audit(home)` makes one `read_dir` of the directory's own entries, sorts
  them by name and classifies each by name against a static table. Nothing is
  opened, recursed into, moved or written, and a symlink is reported as one.
- It lists dot-entries only and skips `.cache`, `.config` and `.local`, which
  are the XDG defaults themselves. A name that is not valid UTF-8 is still
  listed.
- A `Rule` is `{ path, tool, verdict, fix, note }`. `fix` is the setting that
  moves the entry, or for a `Keep` rule the reason the entry stays. `path`
  may end in `*`, so `.zcompdump*` covers versioned dumps.
- `Report` splits the entries into `relocatable()`, `fixed()` and
  `unknown()`.

As merged in PR #28, the table held 104 rules, 82 of them relocatable
(the follow-up branch expanded it; see below):

| Group | Relocatable | Must stay | Examples |
| --- | --- | --- | --- |
| Shells and terminals | 16 | 8 | `.zshrc`, `.bash_history`, `.tmux.conf` · `.bashrc`, `.profile`, `.zshenv` |
| Version control, keys and secrets | 8 | 4 | `.gitconfig`, `.gnupg`, `.aws` · `.ssh`, `.netrc` |
| Toolchains and package managers | 13 | 0 | `.cargo`, `.rustup`, `.npm`, `.bun`, `.nvm`, `.gradle` |
| Python, Ruby and R | 14 | 0 | `.pip`, `.pyenv`, `.gemrc`, `.Rprofile` |
| Cloud, containers and infrastructure | 7 | 3 | `.docker`, `.kube`, `.ansible` · `.android`, `.terraform.d` |
| Editors | 6 | 0 | `.vimrc`, `.emacs.d` |
| Network clients | 3 | 0 | `.curlrc`, `.wgetrc` |
| Databases and their shells | 8 | 0 | `.psql_history`, `.pgpass`, `.mysql_history` |
| Desktop, AI tools and the OS | 7 | 7 | `.claude`, `.fonts`, `.themes` · `.DS_Store`, `.Trash`, `.Xauthority` |
| **Total** | **82** | **22** | **104 rules** |

Three tests hold the table together: every rule names exactly one top-level
dot-entry and no name appears twice; every rule carries a fix or a reason;
`rule_for` prefers an exact match over a trailing `*`.

**Follow-up (item 9, `feat/home-hygiene-followups`):** a stdlib-only Python
generator now lives under `dev/home_audit/` (`generate_rules.py`,
`overrides.json`, its README, and 37 offline tests). It generates the
rules region of `home_audit.rs` between explicit markers from a pinned
xdg-ninja clone plus the curated `overrides.json` allowlist; runtime stays
a static Rust table and the upstream JSON is never parsed or shipped at runtime.
The generated region carries the full xdg-ninja MIT attribution and the
pinned upstream revision `ebf481aee21326cacb87bcb628b19be53b00db82`. Commits
`a9d737e`, `1db38a9` and `de884d4` added the generator, expanded the
table in a reviewed batch from 104 rules (82 relocatable / 22 keep) to
**127 rules (105 relocatable / 22 keep)**, and addressed audit findings in
the generator and rules. The per-group table above is the PR #28 state;
the total now stands at 127, with the 22 `Keep` rules unchanged.

### 2.5 The Settings *Home directory* block

The Settings section ends with a block fed by the audit. It is collected in
the section's existing `spawn_blocking` closure (`settings_convert::convert_home`),
so no collector, thread or refresh cadence was added. Rendering is covered by
two reviewed `insta` snapshots, one of them new
(`settings_home_snapshot_110x40`).

```
Home directory (/home/user)
  2 to relocate · 1 that must stay · 4 unknown
  xdg  config ~/.config · data ~/.local/share · state ~/.local/state · cache ~/.cache
  ! .cargo/
      → CARGO_HOME="$XDG_DATA_HOME/cargo"
        `registry/` is a cache you can delete
  ! .gitconfig
      → move to $XDG_CONFIG_HOME/git/config
  = .ssh/  (OpenSSH)
      assumed by every ssh client and daemon
  ? .mystery, .other, .third +1 more
```

- `!` marks an entry a documented setting can move, then the setting and any
  caveat.
- `=` marks an entry that has to stay, then the reason.
- `?` lists entries the table does not know. Three are named and the rest are
  counted, because a real home directory can carry hundreds of them.
- The `xdg` line shows the four specification roots the settings above refer
  to, so it is visible whether the variables are exported on this host.
- A home directory that cannot be resolved or read shows the reason instead
  of a list.

### 2.6 Templates

A `[[files]]` path may name `~`, `$HOME` and the four `$XDG_*` variables
(brace forms included), resolved through `expand_path`. The create-only
contract is unchanged: a file is created with `O_EXCL` at mode 0600, an
existing file is never touched and is reported as skipped, and parent
directories are not created.

`docs/templates.md` gained the variables in its format reference and a *Home
directory hygiene* section that says what a template can and cannot do about
an untidy `$HOME`.

### 2.7 Setup bundles: config hints follow the login shell

- `ConfigHint.path` is a `String`, and a hint carries an optional `shell`
  (`zsh` or `bash`).
- The two direnv rows (`qol-direnv`, `qol-direnv-linux`) each list one hook
  per shell. Before, the macOS/brew row offered the zsh hook to everybody and
  the Linux/mise row offered the bash hook to everybody.
- `setup_bundles::shell::login_shell()` reads `$SHELL` and `$ZDOTDIR` and
  nothing else. The Setup collector keeps, in every offered row, the hooks
  that match the login shell; hints without a shell are untouched. A zsh hook
  targets `$ZDOTDIR/.zshrc` when `ZDOTDIR` is set to an absolute path, because
  zsh then never reads `~/.zshrc`. A `ZDOTDIR` that is set but relative offers
  no hook rather than one that may land where the shell does not look.
- The dry-run action for a hint shows the exact bytes it would write on one
  line, in place of the hint's title.
- A row's result names where its hint went: `config hint written to <path>`,
  or `<path> exists: merge the config hint by hand` when the file was there
  and the hint was skipped.

### 2.8 Documentation and changelogs

- `README.md`: the `toride-fs` row and one paragraph on the Settings audit.
- `CLAUDE.md`: the base-directory rule under *Persistence*, `shell.rs` under
  *Setup Bundles*, the project-structure line.
- `docs/templates.md`: variables in the format reference, the hygiene section.
- `docs/setup-bundles-plan.md`: divergence D7 (why the registry lists one hook
  per shell) and the direnv paragraph. `scripts/check_plan_citations.sh` passes
  (84 citations, 42 license rows).
- Changelogs: `toride-fs` (Added `xdg`, `home_audit`; Changed `expand_path`),
  `toride-apps` (Changed), `toride-registry` (Changed), `toride-mise` (Fixed).
  These are the only touched crates that keep a changelog.

## 3. Behaviour changes

| Situation | Before | After |
| --- | --- | --- |
| Linux, `XDG_*` unset | platform directories (`~/.config`, `~/.local/share`, `~/.cache`) | unchanged |
| Linux, `XDG_*` set to absolute paths | the variables | unchanged |
| macOS, `XDG_*` unset | `~/Library/Application Support`, `~/Library/Caches` | unchanged |
| macOS, `XDG_*` set to absolute paths | ignored: the platform directories | the variables |
| Any platform, `XDG_*` empty or relative | ignored | ignored |
| macOS, mise config fallback | `~/Library/Application Support/mise/config.toml`, which mise does not read | `~/.config/mise/config.toml` |
| Any platform, log path shown in Settings | `<data dir>/toride/toride.log`, which is not where the log is written | `<cache dir>/toride/toride.log` |

Two consequences a macOS user should know:

- **No migration.** Setting the variables after toride has written state
  starts toride on empty directories. What stays behind in the platform
  directories: toride's own `config.toml` (theme, animations, dismissed setup
  rows), the apps manifest that records what toride installed, the per-feature
  configs and data (`toride/cloud`, `toride/fail2ban`, `toride/users`,
  `toride/monitor.toml`, `toride/backup`), template state, and the log file.
  None of it is moved or cleaned up. Unset the variables to get it back.
- **The log file follows `XDG_CACHE_HOME`** everywhere toride resolves paths,
  so the Logs and Settings screens keep showing the file the appender writes.

## 4. Decisions

- **Audit first, no mover.** The branch tells the user which setting moves
  which entry and stops there. A move is the first write in toride that
  rearranges files the user did not create through toride, and it needs a
  design of its own (see [5](#5-not-built)).
- **A static Rust table, not xdg-ninja's JSON.** The rules are static data
  with no parser and no embedded asset; three tests keep the table
  well-formed. The cost is coverage: 104 rules against xdg-ninja's 655.
- **Two layers in one module.** One function per question keeps callers from
  having to know how `dirs` behaves on each platform; the module docs say
  which layer to reach for.
- **`dirs` stays** as the source of the platform conventions and of
  `home_dir()`, which several crates still call directly. Base directories are
  the only thing that moved behind `toride-fs`; reimplementing the rest would
  trade a maintained dependency for platform tables of our own.
- **XDG variables in paths always resolve.** A template that says
  `$XDG_CONFIG_HOME/git/config` should not fail on a host that never exported
  the variable; the specification defines the default.
- **The audit lives in the Settings collector.** One `read_dir` per refresh
  needs no collector, cache or TTL of its own, and the section and collector
  counts do not change.
- **Unknown entries are collapsed.** The developer's own home directory held
  447 dot-entries: 9 relocatable, 4 that must stay, 434 unknown, 409 of them
  test litter. Listing them would push everything useful off screen.
- **One hook per shell in the registry.** The registry is static data; the
  login shell is a property of the host. Listing both keeps the registry
  honest and lets the collector drop what does not apply.
- **Exact bytes instead of the title in the dry run.** The bytes now depend on
  the host, and they are what the user has to merge by hand when the file
  exists. The cost is that `ConfigHint.title` is no longer rendered anywhere
  ([8](#8-next-steps)).

## 5. Not built

As at PR #28. Three rows at the foot of the table (the `toride-registry`
and `toride-cloud` cache moves and the unused `dirs` drops) and the
"More than 104 rules" row were since resolved on
`feat/home-hygiene-followups` (items 3-5 and 9 in
[section 8](#8-next-steps)); they are kept here as the historical
not-built record. Everything above them remains not built.

| Item | Why not | What it would take |
| --- | --- | --- |
| Moving a dot-entry (from the audit or as a template step) | First toride write that rearranges files it did not create. Needs consent per entry, a backup location, a rollback record, and an answer for running tools that hold the old path open. It would also be a second write contract next to `[[files]]`, which is create-only by documented policy. | A design pass: new template step or a Setup row; `data_dir/toride/` backup; dry-run listing source, target and the export the tool needs; the export itself still applied by the user. |
| Installing the XDG exports into `~/.zshenv` | `~/.zshenv` is read by every zsh, interactive or not, and it usually exists already. Appending to an existing rc file is what config hints are documented never to do. | A decision on the contract, or a create-only way round it: a new file under `~/.config` plus one line the user adds themselves. |
| A Setup row for the per-tool exports (`CARGO_HOME`, `NPM_CONFIG_USERCONFIG`, …) | Same contract problem: the exports only work from a file the shell already reads. | The same create-only file, with the audit's `fix` strings as its content. |
| Entry sizes | A recursive walk of `.cache` or `.cargo` on every Settings refresh is too slow for the 2 s tick, and a cache directory's size says little about whether it can move. | An opt-in, bounded walk off the refresh path. |
| An ignore list for the audit | Unknown entries are already collapsed to a count; an ignore file adds a persisted write and a schema for a cosmetic gain. | A key in the toride config, or a comment-style file under `config_dir/toride`. |
| More than 104 rules | Enough to cover the tools toride itself installs and the common ones; each rule is a claim about a third-party tool and wants checking against its documentation. | A generator from xdg-ninja's JSON (`dev/` script, MIT attribution kept in the header), then a reviewed diff. |
| Rules for entries that are not dotfiles (`~/go`, `~/Library/…` on macOS) | Detection is a top-level dot-entry scan; widening it changes the cost of the scan and the noise it reports. | A second table with its own detection, after sizes exist to rank what it finds. |
| A `toride` command-line entry point for the audit | toride is a TUI; `toride_fs::home_audit::audit` is public for any consumer. | A non-TUI mode on the `toride` binary. |
| Hiding the block on Windows | The audit is harmless there (it lists dot-entries, of which Windows tools keep few) but says little. | A `cfg!(windows)` branch in `convert_home`, or Windows-specific rules. |
| Moving `toride-registry`'s Homebrew index cache under `<cache>/toride/` | Unrelated to home hygiene, and it would leave the existing `homebrew/` files behind. | One path change in `HomebrewClient`, plus the decision to leave old files (the index TTL is one hour, so they are harmless). |
| Moving `toride-cloud`'s cache to the cache directory | Same: a path change in a crate this branch only touched for the resolution swap. | `CloudPaths::with_config_dir` takes a second root, or a `cache_dir` field of its own. |
| Dropping the unused `dirs` dependency from `toride-ssh-agent` and `toride-ssh-key` | Out of scope: neither crate was touched. | Two manifest lines. |

## 6. Verification

Everything below ran on Linux (x86_64, current stable toolchain) against the
tree at the tip of the branch, which is what the pull request contains. No
macOS or Windows host was available.

### 6.1 Results

| Check | Command | Result |
| --- | --- | --- |
| Format | `cargo fmt --all -- --check` | pass |
| Workspace clippy | `cargo clippy --workspace --all-targets -- -D warnings` | pass |
| Workspace tests | `cargo test --workspace --all-targets --no-fail-fast` | 8511 passed, 0 failed, 66 test binaries |
| `toride-fs` alone | `cargo test -p toride-fs` | 65 passed (64 unit, 1 doc) |
| `toride-apps` with `mise` | CI's feature job: clippy, test, `--no-default-features` check | pass |
| `toride-registry` + `toride-installer` with `http` | CI's feature job: clippy, test | pass |
| `toride-updates` with `config` | CI's feature job: clippy, test | pass |
| `toride-users` with `config` | clippy, test (not in CI) | pass |
| `toride-users` with `cli,config` | clippy (not in CI) | 4 pedantic errors, all in the untouched `src/cli.rs`; `master` fails the same command with 6 |
| macOS cross-check | `cargo check --target x86_64-apple-darwin`: `toride-fs`, `toride-users`, `toride-cloud` with all targets; `toride-status`, `toride-fail2ban`, `toride-backup`, `toride-mise`, `toride-apps` lib and bins | pass |
| Windows cross-check | the same for `x86_64-pc-windows-msvc`, plus `toride-monitor` lib and bins | pass |
| Publish readiness (metadata gate) | the python check from `ci.yml` over `cargo metadata --no-deps` | pass (35 members, one version) |
| Plan citations | `scripts/check_plan_citations.sh` | pass (84 citations, 42 license rows) |
| Each commit on its own | `cargo check --workspace --all-targets` at commits 1 to 5 of the series | pass (commit 6 is documentation only) |

The workspace suite was run three times during the work. Two passed in full;
the third stopped on a flaky test that is not from this branch
([7](#7-found-along-the-way)).

### 6.2 What CI runs on this branch

The `clippy`, `test` and `check` jobs run on Linux, macOS and Windows. Linux
runs the whole workspace, so the TUI crate is built and tested there only.
The macOS and Windows legs take the portable crate lists, which include every
library crate this branch touches: `toride-fs`, `toride-apps`,
`toride-backup`, `toride-cloud`, `toride-fail2ban`, `toride-mise`,
`toride-registry`, `toride-status` and `toride-users` on both, and
`toride-monitor` on Windows only. macOS runs the tests of that list; Windows
compiles them and runs tests for `toride-diagnostic-types` and `toride-mise`
only, so the new `toride-fs` tests execute on Linux and macOS, not on Windows.
The feature jobs cover `toride-apps` with `mise`, `toride-registry` with
`http` and `toride-updates` with `config`.

### 6.3 Gaps

- **No macOS run.** Honouring the `XDG_*` variables on macOS is the headline
  behaviour change and it was never executed on a Mac. What covers it: unit
  tests of the variable handling in `xdg.rs` and `expand.rs`, which are
  platform-independent, and cross-*checks* (compile only, nothing linked or
  run) of the touched library crates. Not covered: that the Settings block
  reads well in a real terminal, and that the apps manifest, config and log
  really move when the variables are set.
- **The TUI crate was not cross-compiled.** Its dependency graph contains
  third-party C build scripts (`ring`, `netstat2`) that need a native toolchain
  the Linux host does not have; the same keeps `toride-registry` with `http`
  and `toride-monitor` on macOS out of the local cross-checks. CI's macOS and
  Windows runners are the evidence for those.
- **Snapshots, not a live terminal.** The *Home directory* block was checked
  through its two `insta` snapshots and unit tests. Nobody looked at it in a
  running TUI on a real home directory.
- **The audit's numbers come from one home directory.** The rule table was
  exercised against the developer's `$HOME` (447 dot-entries). A home with a
  different tool mix may meet unknown entries that have a documented fix.
- **No packaging dry run.** No touched crate restricts its packaged files
  (`include`/`exclude`), so the new modules ship with their crates by default;
  `cargo publish --dry-run` itself was not run.

## 7. Found along the way

None of this was changed by the PR #28 branch. The follow-up branch
`feat/home-hygiene-followups` resolved most of it; the resolutions are
recorded under "Follow-up branch resolutions" below, after the historical
findings.

- A flaky test in `toride-ssh-config`, a crate this branch does not touch.
  `cache::tests::ast_after_content_parses_cached_bytes_without_reread`
  asserts that a third call returns the same `Arc` from a process-wide cache,
  while `cache_entries_are_capped` and
  `eviction_removes_the_oldest_entry_not_the_newest` run on parallel threads,
  call `clear_all_cache_for_tests()` and insert 256 to 300 entries. Looping
  the crate's test binary failed 14 of 300 runs on `master` and 6 of 150 on
  this branch, across three tests of that module. Linux CI runs the whole
  workspace, so any pull request's test job can go red on it.
- `toride-users` with `--features cli,config` fails `clippy -D warnings` on
  four pedantic lints in `src/cli.rs`, a file this branch does not touch.
  `master` fails the same command with six; the other two were in
  `src/config.rs` and are fixed here. The combination is not in CI, and
  `config` alone passes.
- With the current stable toolchain, cargo warns about 13 unused workspace
  dependencies in the root `Cargo.toml`, and about `ufw-kit-test-support`
  not inheriting `[workspace.lints]`. `master` emits the same 13; the
  `[lints]` warning reads a manifest this branch does not touch.
- `toride-ssh-agent` and `toride-ssh-key` declare `dirs` and never call it.
- `toride-registry` writes its Homebrew index to `<cache>/homebrew/`. Every
  other toride cache sits under `<cache>/toride/`. On macOS the directory name
  is also Homebrew's own cache (`~/Library/Caches/Homebrew`); the file names
  differ (`cask.json`, `formula.json` here), so nothing collides today.
- `toride-cloud` keeps its cache under the config directory
  (`<config>/toride/cloud/cache`).
- `SectionOverview::findings_count` is pinned to 0 for Settings, so the
  dashboard badge never counts home-audit entries. There is a test asserting
  the 0.
- User templates do not accept the `bun` and `pnpm` install methods that PR
  #26 added to `InstallMethod`; `parse_package_method` has no arm for either,
  and `docs/templates.md` lists only the methods the parser accepts.
- `ConfigHint.title` has no reader since this branch ([4](#4-decisions)).

### Follow-up branch resolutions

On `feat/home-hygiene-followups` (based on `master` at `957ba36`):

- **Item 6 (done, `17dee1f`):** the flaky `toride-ssh-config` cache tests
  are isolated via per-instance `SharedCache` plus a global-entrypoint
  smoke test. The process-wide `clear_all_cache_for_tests()` races between
  parallel tests are removed; the recorded evidence is
  430 total full-binary runs (300 + 130 across build and audit) with
  0 failures.
- **Item 7 (done, `00fb7d7`):** the four clippy lints in
  `crates/toride-users/src/cli.rs` are fixed, and `toride-users
  --features cli,config` clippy + test are gated in
  `.github/workflows/ci.yml` (`publish-set-features`). Pre-existing
  `--all-features` failures in `toride-cloud`/`toride-monitor`
  encountered during that verification were also repaired (`83af7cd`,
  `0c3e9e3`, `af39dbd`).
- **Item 5 + manifest warnings (done, `ffc6500`, `cf9525c`):** the unused
  `dirs` dependency is removed from `toride-ssh-agent` and
  `toride-ssh-key`. All 13 `unused workspace dependency` warnings are
  silenced (10 identical-spec dependencies inherited via `workspace =
  true`, 3 diverging/vestigial root entries removed), and
  `ufw-kit-test-support` inherits `[lints] workspace = true` with
  `#[must_use]` on its two helpers.
- **Item 3 (done, `b7914ef`):** `toride-registry`'s default Homebrew
  index cache moved to `<cache>/toride/homebrew/` (`with_cache_dir`
  unchanged).
- **Item 4 (done, `c6790fa`):** `toride-cloud`'s `CloudPaths::discover()`
  now resolves cache from `<cache>/toride/cloud` (`with_dirs` added;
  `with_config_dir` keeps legacy single-root semantics).
- **Item 8 (done, `2f78a8c`):** `parse_package_method` now accepts `bun`
  and `pnpm`, documented in `docs/templates.md` with exact-version /
  npm-name caveats and deterministic tests.
- **Item 9 (done, `a9d737e`, `1db38a9`, `de884d4`):** see section 2.4 --
  the stdlib Python generator under `dev/home_audit/` and the table expanded
  from 104 rules (82 relocatable / 22 keep) to 127 rules (105 relocatable /
  22 keep).

Still open from this section: the two human review/product decisions in
item 2 (`ConfigHint.title` render vs drop; Settings `findings_count`
pinned at 0 vs counting relocatable entries).

## 8. Next steps

Items 3-9 and 14 are done on `feat/home-hygiene-followups`. Items 2 and 10-12
have been decided and implemented (`ConfigHint.title` renders next to hint
content, Settings `findings_count` stays pinned at `0`, and `toride-fs`
provides create-only `write_xdg_exports`, dry-run/consent-gated
`plan_relocation`/`apply_relocation`/`rollback_relocation`, and opt-in
`AuditOptions` with sizes, ignore list, and `NON_DOT_RULES`). The remaining
open items (1 and 13) are consolidated in [remaining-work.md](remaining-work.md).

**Before merge / still open (hardware and human decisions)**

1. **OPEN - macOS live verification** (requires macOS hardware; not runnable
   on Linux). Run on a macOS host, with and without the four `XDG_*`
   variables exported: confirm toride's config, apps manifest and log land
   under the variables; confirm the mise fallback reads
   `~/.config/mise/config.toml`; open Settings and read the *Home
   directory* block; approve the direnv row under zsh with `ZDOTDIR` set
   and check the hint targets `$ZDOTDIR/.zshrc`.
2. **OPEN - two human review/product decisions.** Decide whether
   `ConfigHint.title` should be rendered next to the bytes or dropped
   from `ConfigHint`, and whether Settings `findings_count` stays pinned
   at 0 or counts relocatable entries.

**Small, contained follow-ups - DONE on `feat/home-hygiene-followups`**

3. **DONE (item 3, `b7914ef`).** `toride-registry`'s default Homebrew index
   cache moved to `<cache>/toride/homebrew/` (`with_cache_dir` unchanged).
4. **DONE (item 4, `c6790fa`).** `toride-cloud`'s `CloudPaths::discover()`
   now resolves cache from `<cache>/toride/cloud` (`with_dirs` added;
   `with_config_dir` keeps legacy single-root semantics).
5. **DONE (item 5, `ffc6500`, `cf9525c`).** Unused `dirs` removed from
   `toride-ssh-agent` and `toride-ssh-key`; all 13 `unused workspace
   dependency` warnings silenced (10 identical-spec dependencies inherited
   via `workspace = true`, 3 diverging/vestigial root entries removed);
   `ufw-kit-test-support` inherits `[lints] workspace = true` with
   `#[must_use]` on its two helpers.
6. **DONE (item 6, `17dee1f`).** `toride-ssh-config` cache tests isolated
   via per-instance `SharedCache` + global-entrypoint smoke test (removed
   process-wide `clear_all_cache_for_tests()` races;
   430 total full-binary runs (300 + 130 across build and audit),
   0 failures).
7. **DONE (item 7, `00fb7d7`).** Four clippy lints fixed in
   `crates/toride-users/src/cli.rs` and `toride-users --features
   cli,config` clippy + test added to `.github/workflows/ci.yml`
   (`publish-set-features`). Also repaired pre-existing `--all-features`
   issues in `toride-cloud`/`toride-monitor` encountered during
   verification (`83af7cd`, `0c3e9e3`, `af39dbd`).
8. **DONE (item 8, `2f78a8c`).** `parse_package_method` now accepts `bun`
   and `pnpm`, documented in `docs/templates.md` with exact-version /
   npm-name caveats and deterministic tests.
9. **DONE (item 9, `a9d737e`, `1db38a9`, `de884d4`).** Stdlib Python
   generator added under `dev/home_audit/` (`generate_rules.py`,
   `overrides.json`, 37 offline tests, `README.md`) with full xdg-ninja MIT
   attribution + pinned upstream rev
   `ebf481aee21326cacb87bcb628b19be53b00db82`; table expanded in a reviewed
   batch from 104 rules (82 relocatable / 22 keep) to 127 rules (105
   relocatable / 22 keep).

**Needs a design decision first - still OPEN (items 10-12)**

10. **OPEN.** A create-only XDG-exports file: one new file under `~/.config`
    holding the per-tool exports the audit names, and one line the user adds
    to their rc.
    Resolves the contract problem in [5](#5-not-built) without an append.
11. **OPEN.** A relocation write path: consent per entry, backup under
    `data_dir/toride/`, a rollback record, dry-run listing. Depends on 10 for
    the export half of each move.
12. **OPEN.** Opt-in sizes, an ignore list, and rules for non-dot entries, in that
    order.

**Housekeeping**

13. **OPEN - release time.** Move the `## [Unreleased]` changelog entries
    into the version section and publish to crates.io
    (`docs/publishing.md`).
14. **DONE (item 14).** Moved from the repository root to
    `docs/home-hygiene-plan.md`, next to `docs/runner-remaining-work.md`.

## 9. Commit map

| Commit | Scope | Files |
| --- | --- | --- |
| 1 | `toride-fs`: `xdg`, `home_audit`, `expand_path` | `crates/toride-fs/*` |
| 2 | library crates resolve through `toride_fs::xdg` | `toride-apps`, `toride-backup`, `toride-cloud`, `toride-fail2ban`, `toride-mise`, `toride-monitor`, `toride-registry`, `toride-status`, `toride-users` |
| 3 | config hints follow the login shell | `setup_bundles*`, `setup_data`, `ui/screens/setup`, `write_ops`, `ui/helpers`, one hunk each in `user_templates/exec.rs` and `user_templates/tests.rs` |
| 4 | `$XDG_*` in template paths | `user_templates/*`, `docs/templates.md` |
| 5 | Settings *Home directory* block, TUI base directories | `settings_*`, `ui/screens/settings*`, `about_*`, `ui/screens/about`, `logs_data`, `main`, `persistence`, `dashboard` |
| 6 | documentation and this plan | `README.md`, `CLAUDE.md`, `docs/setup-bundles-plan.md`, `docs/home-hygiene-plan.md` (moved here by item 14) |

Follow-up branch `feat/home-hygiene-followups` (on `master` at `957ba36`):

| Commit | Scope |
| --- | --- |
| `b7914ef` | item 3: `toride-registry` Homebrew cache under `<cache>/toride/homebrew` |
| `c6790fa` | item 4: `toride-cloud` cache from the XDG cache directory |
| `ffc6500` | item 5: drop unused `dirs` deps; silence workspace-dependency warnings |
| `cf9525c` | item 5 (cont.): `ufw-kit-test-support` inherits workspace lints |
| `83af7cd`, `0c3e9e3`, `af39dbd` | pre-existing `--all-features` repairs in `toride-cloud`/`toride-monitor` found during verification |
| `17dee1f` | item 6: isolate `toride-ssh-config` cache tests with per-instance `SharedCache` |
| `00fb7d7` | item 7: clean `toride-users` `cli,config` clippy lints and gate them in CI |
| `2f78a8c` | item 8: teach user templates the `bun` and `pnpm` methods |
| `a9d737e`, `1db38a9`, `de884d4` | item 9: xdg-ninja rule generator under `dev/home_audit/`; 23 reviewed rules added (127 total) |
| (this commit) | item 14: move this plan under `docs/` and record the completed follow-ups |
