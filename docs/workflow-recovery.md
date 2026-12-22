# Local workflow recovery

Start with a trusted template. Review its sources, package versions, configuration
and privileges. A version check runs installed software as the current user.
The [five-step example](examples/recoverable-macos-arm64.toml) targets Apple
Silicon and creates four demo files in the home directory.

```sh
toride plan workstation.toml
toride migrate workstation.toml
toride apply workstation.toml --yes
toride health workstation.toml --history
toride health workstation.toml --live
toride resume workstation.toml --yes
toride heal workstation.toml --yes
toride heal workstation.toml --yes --step demo
```

In Templates, open the detail view, review the blockers, permission notes,
and step history, then use `a` to apply, `c` to continue, `s` to select a
single step, or `H` to heal (optionally targeting the selected step). Confirm
the operation. An edited template requires a fresh apply. The CLI exits
unsuccessfully for incomplete work. On macOS, `apply FILE --yes --bootstrap`
(and `b` in the Templates detail view when only package managers are missing)
also permits preparation of missing package managers via a child CLI process.
This can require desktop authorization. Run privileged workflows from an
authorized session. Toride checks noninteractive sudo availability during
planning and before system operations. A successful check cannot guarantee
every later command will be permitted.

## Declaring dependencies

```toml
template = "1"
id = "tools"
name = "Tools"

[workflow]
verification = "quick"
on_failure = "continue-independent"
retries = 1

[[packages]]
name = "ripgrep"
step = "search-tool"
method = "cargo"

[[files]]
step = "configure-search"
depends_on = ["search-tool"]
path = "$HOME/.ripgreprc"
content = "--smart-case\n"
```

Packages default to the package name as their key. Files and services use
one-based names such as `file-1` and `service-1`. Give referenced steps stable
explicit names. Dependencies can point forward. Unknown names, duplicates and
cycles fail validation. Firewall and SSH changes form one system-policy step.
Manual instructions remain manual.

- **Minimal** keeps artifact verification, backend checks and explicit probes.
- **Quick** also checks a recorded direct executable's metadata. This is the default.
- **Thorough** rechecks the recorded backend and hashes standalone direct binaries.
- **Explicit checks** go under `[packages.health]` with `check = "executable"`
  or `check = "version"`. Version runs a fixed `--version` argument with a
  3-second default timeout, configurable from 1 to 10 seconds. Optional
  `contains` matches literal output. Root cannot run version probes. Use
  these checks only when the command name matches the package name or the
  direct recipe supplies a binary. No arbitrary shell check is accepted.

Package failures block dependent steps. Set `on_failure = "stop"` to stop
scheduling after the first package failure. File, service, SSH and firewall
execution errors abort the run. Direct transport failures have 0–3 additional
attempts with bounded backoff. Digest failures never trigger automatic retries.

## What to do when a package breaks

1. Run `health FILE --history` to inspect the saved results. This reads
   checkpoints without launching applications. Use `health FILE --live` to
   re-run read-only probes (executable metadata, pinned checksums, and
   explicit version checks) against the current host without modifying state.
2. Resolve environment or permission issues and use `resume`. Toride checks
   packages again, reuses completed system steps and leaves existing files
   untouched (file creation publishes atomically from a synced sibling temp
   file so partial writes never appear at the destination). Service enable and
   start mutations are checkpointed immediately. Inspect an interrupted
   privileged operation before a new apply.
3. Use `heal` (or `heal --step KEY`) to repair missing links and reinstall a
   damaged, recorded, pinned direct executable from its original artifact.
   Toride checks it again. A working executable that fails its version probe
   stays unhealthy.
4. For a provider regression, review the previous successful version if recorded.
   Check data compatibility and backups before changing an exact manager pin.
   Run plan and approve a fresh apply. A different direct artifact under the
   same recorded ID requires a separate reviewed migration.

The local JSON rollback record under `data_dir/toride/templates-state/` also
stores the template SHA-256, step outcomes and the latest 128 package observations.
It excludes probe output and file contents. A local lock serializes template
runs and rollbacks. Removing the rollback record removes this history too.
There is no telemetry.

## Verification and remaining work

The Apple Silicon SSH test used an isolated home on a real Mac. An intentional
Herdr Core version mismatch left two steps complete, one unhealthy and two
blocked. Resume refused the edited template. A fresh approval completed all
five and preserved a user edit. Removing the test command link and running
heal restored it. Loopback tests cover a killed download, lock contention,
a transient HTTP response, a bad checksum and a damaged executable.

All remaining work across workflow recovery, macOS install tests, and home
hygiene is tracked in one place: [remaining-work.md](remaining-work.md).
