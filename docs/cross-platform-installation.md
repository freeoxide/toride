# Cross-platform installation roadmap

Toride should be able to install a verified application on a clean machine, explain which account will own it, and recover after interruption. Use Herdr Core as the first acceptance case because it combines an executable, aliases, companion files, desktop startup and remote access.

## Current behavior and limits

| Area | Available in this revision | Remaining work |
| --- | --- | --- |
| Direct downloads | The installer verifies digests and extracts named executables from ZIP, tar.gz and tar.xz. The ZIP bundle API validates paths and limits unpacked sizes. | General bundle recipes, uniform resource limits across formats, resumable downloads and offline transfer |
| Windows x64 | The built-in Herdr installer verifies a pinned ZIP, stages the bundle, links hc.exe, updates user PATH and requests limited interactive startup through Task Scheduler. It can reuse matching official runtime files without claiming ownership. | Generalize these operations beyond Herdr. Persist ownership of side effects and recover after process death. |
| Linux x64 and ARM64 | The Herdr recipe installs a binary and symlink into ~/.local/bin. Shell profiles stay unchanged. | Exercise both architectures on live hosts and test startup integration. |
| macOS | Herdr uses the existing signed bundle recipe for Apple Silicon and Intel. | Preserve bundle signing checks while sharing installation logic. |
| Remote installs | A Mac can run `toride install herdr-core --host omen` with key-based SSH and Toride on the remote PATH. | Native transport, bootstrap, version negotiation and reconnection |
| Recovery | [Workflow recovery](workflow-recovery.md) tracks template execution. Windows Herdr stages replacements and attempts to restore the previous directory after a failed rename. | Make file activation, registration and health checks recoverable together. |

The Windows installer runs without PowerShell, curl or tar. This guarantee applies to direct Herdr installation. The Mac remote command still invokes OpenSSH, probes the remote shell with `uname -s`, and requires a remote Toride executable. Package managers retain their own dependencies.

### Operational limits found during the Opus audit

| Behavior today | Consequence and planned action |
| --- | --- |
| Windows uses a dedicated HTTPS and SHA-256 implementation in [windows_install.rs](../crates/toride/src/windows_install.rs), then calls the shared ZIP extractor. | Consolidate download policy and limits in phase 3. Move release versions and per-target digests into one manifest and test every platform mapping for drift. |
| Windows checks the process PATH for conflicts and appends the directory to the user PATH. | A system installation or earlier user entry can still win. SSH can have a stale PATH. In phase 4, read both registry values, calculate actual precedence and report the conflicting path before mutation. Require an explicit resolution if another executable would win. |
| Reuse requires byte-identical executables, DLL and console helper. | An older official installation without a Toride marker blocks replacement. Phase 2 needs a consent-based adoption or upgrade path with rollback. Never infer ownership from a directory name. |
| A failed restore can leave a backup under `.herdr-core.previous-*` in the Programs directory. | Preserve the reported backup path and inspect it before retrying. Phase 2 should discover interrupted swaps and provide a recovery command. |
| Windows targets the running account's profile and task principal. | A different administrator connecting over SSH can install for the wrong desktop. Verify the intended user before starting. Phase 1 should identify mismatches before download. |
| Startup registration requests an immediate run. Toride has no server readiness probe yet. | Distinguish a deferred start, an unverified launch and a verified healthy server. Require the last state for unattended success when a session is available. |
| The Herdr install CLI has no matching uninstall command on Windows or Linux. | Phase 4 must remove owned tasks, aliases, files and PATH entries while preserving reused official files, unrelated entries and user data. |

### Current command compatibility

| Target | PATH behavior | Startup behavior |
| --- | --- | --- |
| Windows x64 | `--no-path` skips the registry change. | `--no-start` skips task creation and startup. Neither option removes existing settings. |
| Linux x64 or ARM64 | Accepts `--no-path` and leaves profiles unchanged in either mode. | No startup registration. The CLI rejects `--no-start`. |
| macOS | Uses the existing Mac installer and its `--no-path` option. | The Windows startup option does not apply. |

The [Mac SSH controller](../crates/toride/src/mac_install/remote.rs) can forward `--no-start` to Linux, where it fails. Avoid that flag for Linux targets. Validate supported options before forwarding in phase 5. The Mac-specific remote command prepends `~/.local/bin`, but the Linux and Windows paths rely on the noninteractive SSH environment. Verify that the SSH session can find Toride independently of a desktop terminal. For Linux, test explicit discovery in the user's binary directory even when login profiles are skipped.

### Lessons from Omen

Windows OpenSSH gave the administrator an elevated token while the desktop ran at medium integrity. Herdr refused to start an elevated core that desktop applications could not reach. On Omen the SSH and desktop accounts matched. The working solution starts `hc.exe server start` in the same user's interactive session with limited privileges, requests an immediate run and registers a logon trigger. A successful scheduler request alone cannot prove the server is reachable. Verify the result from another machine with `hc machine add omen` on first registration and `hc run --on omen whoami` afterward.

The hostname also intermittently failed to resolve. A local SSH fallback to a previously verified address worked with strict checking against the original host key. Treat addresses as temporary routing hints. Never embed a particular machine's address in a recipe or relax host authentication on retry.

## Delivery order

P0 work protects existing installations and establishes the shared package contract. P1 work extends that contract to remote and offline operation. P2 broadens the supported target matrix. Add regression tests in every phase.

| Phase | Priority | Deliverable | Exit criterion |
| --- | --- | --- | --- |
| 1 | P0 | Platform, capability and session detection | A dry run identifies the correct artifact, profile and startup context, or explains the blocker before mutation. |
| 2 | P0 | Transactional installs, locking and recovery | Two competing installs and a crash at every commit boundary leave a recoverable installation. |
| 3 | P0 | Generic bundle recipes | Herdr and a second multi-file fixture install through the same engine. |
| 4 | P0 | Environment, aliases and startup | Verify service readiness from the intended session, handle deferred startup and uninstall only owned resources. |
| 5 | P1 | Remote bootstrap and structured communication | A clean SSH target receives a verified compatible agent and resumes safely after disconnect. |
| 6 | P1 | Automated real-machine tests | Run repeatable, isolated scenarios on Windows, macOS and Linux. |
| 7 | P1 | Verified caching and offline delivery | Offline installation succeeds from a verified cache and fails clearly on missing or corrupted inputs. |
| 8 | P2 | Broader architecture and distribution coverage | Publish a tested support matrix with explicit unsupported combinations. |

## 1. Select the platform and account

Record the host OS and version, native CPU, process architecture, available emulation, ABI, package target and filesystem capabilities separately. Distinguish Windows ARM64 running x64 code, Rosetta, WSL versus native Windows, Linux glibc versus musl, containers and headless hosts. Prefer a supported native artifact. Require an explicit compatibility rule before falling back to emulation.

Resolve the authenticated identity, effective privileges, intended owner, profile, session and service scope. Handle standard users, administrator and sudo sessions, SSH, SYSTEM, service accounts, multiple desktop users and disconnected sessions. Avoid inferring ownership from an environment variable alone. Refuse an ambiguous target and never silently install into another user's profile. Report whether a desktop is available, startup is deferred until login, or a background service is required.

### Additional acceptance cases from the audit

- **Windows** — Test a native ARM64 host with an emulated x64 Toride process. The current architecture check follows the compiled target. Exercise redirected or roaming profiles, Server Core, unavailable Task Scheduler, and AppLocker or Windows Defender Application Control restrictions on user-writable directories. Surface policy denial without attempting to bypass it.
- **macOS** — Test SSH installation with and without a logged-in GUI user. A LaunchAgent needs an available GUI domain such as `gui/<uid>`. Verify signatures, quarantine handling and Gatekeeper behavior after transfer.
- **Linux** — Verify every release against its libc and minimum runtime requirements. Treat musl compatibility as unverified until tested. Check user service availability before login and after logout, with and without systemd lingering. Never change lingering policy silently.

## 2. Protect files and make installation recoverable

1. **Plan** the destination, required permissions, aliases, companion files, free space for download, expansion, backup and rollback, and any existing ownership conflicts. Offer reuse of verified matching files. Make adoption explicit. Preserve foreign files and newer versions unless the operator authorizes replacement or downgrade.
2. **Lock** by destination and package across processes. Include shared alias and environment updates in the locking design. Handle abandoned locks and competing upgrades.
3. **Stage** on the destination volume. Bound compressed and expanded bytes, entry count, nesting and individual file size. Validate digests, signatures where available, archive type, layout and required files. Reject traversal, absolute paths, ambiguous executables, unsafe links and collisions before activation.
4. **Activate** with a durable journal and same-filesystem rename where possible. Never assume a cross-volume move is atomic. Use bounded retries for transient antivirus scans and sharing violations. If a running executable blocks a swap, preserve the active version and offer a deferred update. Avoid silently stopping a user's processes.
5. **Register and verify** aliases, PATH, startup and actual health in the intended account. Record each completed operation. On failure, report partial success accurately and restore the prior state when safe.
6. **Recover** on the next invocation after power loss or cancellation. Reconcile the journal with actual files and registrations. Retain a usable backup until health checks pass. Remove only resources whose ownership can be proven. Uninstall should preserve user data, local modifications and unrelated PATH entries.

### Filesystem cases

| Concern | Required behavior |
| --- | --- |
| Case and Unicode | Probe actual volume behavior. Check case folding, Unicode normalization, non-ASCII profiles and collisions before extraction. |
| Names and lengths | Handle spaces, parentheses, shell metacharacters, long paths, component limits, Windows drive and UNC paths, reserved devices, alternate data streams and trailing dots or spaces. |
| Links | Check junctions, reparse points and symbolic links along the destination path. Detect unsupported hard links, cross-volume aliases and missing symlink privileges. Choose a documented safe fallback or fail clearly. |
| Execution | Preserve Unix executable bits, respect noexec mounts and read-only filesystems, and resolve Windows executable extensions and alias precedence. |
| Storage | Test redirected home directories, network drives, quotas, disconnections and temporary directories on different volumes. Verify permissions and ownership after moves. |
| Concurrent changes | Revalidate destinations at write time. Avoid following a link substituted after preflight or cleaning another process's temporary files. |

## 3. Describe packages as data

The following TOML is a **design sketch**. It is not accepted by the current [template parser](templates.md). A production recipe must pin a real digest for each artifact and bind it to the target and version.

```toml
[package]
name = "herdr-core"
version = "0.1.23"

[targets.windows-x86_64]
url = "https://releases.herdr.dev/core/0.1.23/herdr-core-windows-x86_64.zip"
sha256 = "453e31fdb4827b087ae0e8e596e73882fe66be0d6c9e9d27afe4a90f8b31d723"
archive = "zip"
layout = "bundle"
executable = "herdr-core.exe"
aliases = ["hc.exe"]
scope = "user"
required_files = ["herdr-core.exe", "conpty/conpty.dll", "conpty/x64/OpenConsole.exe"]

[targets.windows-x86_64.startup]
enabled = true
session = "interactive"
privilege = "normal"
arguments = ["server", "start"]

[targets.windows-x86_64.health]
command = ["hc.exe", "--version"]
timeout_seconds = 15
```

Support release-specific archive roots, nested executables, DLLs, helper programs, resources, licenses, notices and target-specific aliases. Validate schema versions and unknown fields. Use argument arrays and resolved executable paths. Treat installation, startup and health commands as code execution requiring a trusted source and a visible plan. A version probe checks the binary. Add a separate readiness probe when a running service is required.

## 4. Integrate with the user's environment

| Capability | Windows | macOS | Linux |
| --- | --- | --- | --- |
| Desktop startup | Limited interactive Task Scheduler task | LaunchAgent | systemd user unit or desktop autostart |
| Machine service | Service Control Manager | LaunchDaemon | systemd or OpenRC |
| User PATH | Preserve registry type and unexpanded variables | Shell-specific configuration | Shell-specific configuration |
| Credentials | Credential Manager | Keychain | Secret Service when available |
| Desktop availability | Interactive token and session | GUI login session | Wayland or X11 session |

Check both user and system PATH for shadowing. Deduplicate without rewriting unrelated entries. A registry notification from SSH may never reach Explorer. Report when a new login is needed. Distinguish interactive, login and noninteractive shell configuration. Avoid modifying profiles without a reversible change. Preserve opt-outs such as Windows `--no-path` and `--no-start`. Detect disabled or conflicting startup entries, service-manager availability and policies that prevent registration. If a credential store is unavailable, surface the limitation and avoid plaintext fallback.

## 5. Remote execution and networking

1. Resolve SSH aliases, IPv4, IPv6 and mDNS. Handle DHCP changes with rediscovery and host-key verification. Distinguish name resolution, transport, authentication, authorization and application readiness failures.
2. Determine the remote platform and discover Toride. Negotiate protocol versions and capabilities. If missing, transfer a verified compatible binary to a private staging location and verify it remotely before execution.
3. Use a structured request and response protocol with argument boundaries, operation IDs, timeouts, cancellation and progress. Support cmd.exe, PowerShell and POSIX launch environments without interpolating arbitrary user input into shell strings.
4. Resolve the package for the remote target. Either download there or transfer verified artifacts from the controller. Run installation and health checks in the intended remote context.
5. On disconnect, reconnect to the same verified host and inspect the recorded operation before retrying. Return the final state and actionable recovery steps. Keep credentials out of arguments, logs and journals.

Support proxy discovery, authenticated corporate proxies, configured certificate roots, TLS verification, redirects, rate limits and bounded backoff. Respect retry hints. Resume only if the server confirms artifact identity and byte ranges. Verify the complete digest after resumption. Cache metadata separately from artifact bytes. Key artifacts by digest, verify on reuse, bound storage and protect in-use entries from eviction. Offline mode must make no network requests.

## Implementation boundaries

Extend existing crates first. The proposed modules below describe responsibilities and do not require separate published crates.

| Owner | Responsibility |
| --- | --- |
| toride-platform, proposed | OS, architecture, ABI, privileges, sessions and capability discovery |
| toride-fs | Safe paths, locks, permissions and filesystem operations |
| toride-installer | Downloads, verification, archive extraction and staged activation |
| toride-apps | Lifecycle, package ownership, installation records and health |
| toride-service | Startup registration, services and process lifecycle |
| toride-ssh | Host identity, connections, remote operations and transfers |
| toride-environment, proposed | PATH, shell integration and environment changes |
| toride-registry | Target-aware package definitions and metadata |
| toride-recovery, proposed | Durable transaction state and rollback shared with existing workflow recovery |

Aim for one distributable Toride executable per supported target. Document system libraries, OS APIs and optional manager requirements. Test the resulting binary in a clean environment.

| External dependency to avoid in direct installs | In-process approach |
| --- | --- |
| curl or wget | reqwest with rustls |
| unzip, tar, gzip, xz | zip, tar, flate2 and lzma-rust2 |
| zstd | Evaluate a bounded Rust-compatible decoder before enabling this format |
| sha256sum or shasum | sha2 |
| PowerShell registry commands | winreg |
| schtasks.exe and sc.exe | Task Scheduler COM and Service Control Manager APIs |
| ssh and scp | Evaluate native SSH execution and transfer against existing alias, agent and host-key behavior |

## 6–8. Verification and rollout

Run offline fixture tests on every change, then isolated live tests on Windows, macOS and Linux. Use Omen as a Windows reference host with an isolated test profile or disposable VM for disruptive cases. Keep live credentials, user applications and shared machines out of destructive tests.

- **Lifecycle** — fresh install, reinstall, upgrade while running, downgrade, repair, rollback and uninstall. Verify foreign installations and unrelated user files survive.
- **Environment** — empty PATH, missing utilities, non-administrator users, elevated SSH, active and absent desktop sessions, multiple logins, reboot and sign-in. Check the resulting process identity and privileges.
- **Filesystem** — Unicode and long paths, spaces, case collisions, unsafe links, missing DLLs, read-only and noexec locations, full disks, concurrent writers and locked files.
- **Artifacts** — corrupt archives, invalid checksums, unsupported platforms, changed archive roots, oversized entries, duplicate names and decompression limits.
- **Network** — offline cache hits and misses, proxies, custom roots, rate limits, interrupted transfers, changed IPs or host keys, version skew and SSH disconnects during activation.
- **Evidence** — record OS, architecture, account scope, artifact digest, installed files, probe results, recovery outcome and cleanup. Redact secrets. Distinguish cross-compilation from actual runtime coverage.

For the current Windows smoke test run `cargo test -p toride --test windows_herdr -- --include-ignored` on Windows x64. It downloads the pinned release and exercises an isolated installation without PATH or startup changes. Verify desktop startup separately on a test account, including a real sign-out and sign-in.
