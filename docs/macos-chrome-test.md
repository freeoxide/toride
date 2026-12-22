# Chrome through Toride on Apple Silicon

On 2026-12-17, the Templates TUI reached Homebrew detection over SSH on
macOS 26.7.4 arm64. **Initial attempt blocked before download.** See the live result below for the successful CLI retry. The target had no brew
on PATH or at either standard Homebrew location. Chrome was absent before
and after Apply. The template state recorded zero installed packages.
An earlier standalone DMG download failed signature verification before
copying the app and was discarded. It does not count as a Toride run.

## Reproduce

Build on an Apple Silicon Mac from ec5566b with the accompanying changes. The original test used a temporary static
XZ build. That change has been reverted. For future runs verify dynamic
linkage to /usr/lib/liblzma.5.dylib before deployment.

```sh
cargo build -p toride --bin toride --all-features --features toride-apps/registry-http,toride-mise/bootstrap
otool -L target/debug/toride
```

The tested debug binary was stripped with `strip -S`, ad hoc signed with
`codesign -fs -`, copied to `~/.local/bin/toride` and verified by SHA-256.
The repository installer rejects macOS. No Homebrew packages were added
to the target. Cargo's feature graph included direct, mise, tokio,
registry-http, mise bootstrap and static xz2. Homebrew is detected at runtime.

1. Place [the template](examples/google-chrome.toml) in
   `~/Library/Application Support/toride/templates/` with XDG_CONFIG_HOME unset.
2. Run `ssh -t HOST ~/.local/bin/toride`. Dismiss the splash, select Templates,
   focus the main panel and Tab to Your templates.
3. Open Google Chrome. Check the plan for `brew install --cask google-chrome`.
   Press a, Right and Enter. Check the result and the installed package IDs in
   `~/Library/Application Support/toride/templates-state/google-chrome.json`.

## Findings and retest

- The initial binary required /opt/homebrew/opt/xz/lib/liblzma.5.dylib.
  A temporary static build launched successfully on the target. It is excluded
  from future deployment builds.
- The old empty list pointed to ~/.config, where the template was ignored.
  The hint now uses the loader's directory.
- Right dismissed the original modal. Using y exposed the backend failure.
  Right then Enter worked after the fix. The package-only prompt no longer
  claims firewall or file changes.
- The original error ended with “not attached to this facade” and was truncated
  at 145 columns. At 120 columns the updated TUI showed “Homebrew unavailable.
  Install brew or add it to PATH.” before the counts.

## Remaining coverage

Backend availability is now checked during `toride plan` and in the TUI
Templates preflight (`blockers()`), distinguishing a missing `brew` install
from an existing `/opt/homebrew/bin/brew` or `/usr/local/bin/brew` that is
missing from `PATH`. `toride doctor` and `toride install --host` handle remote
preflight and authorization, and `b` in the TUI Templates detail view runs
`toride apply --yes --bootstrap` in a child CLI process on macOS. Direct DMG
artifacts remain unsupported by the planner.

Still open items are tracked in [remaining-work.md](remaining-work.md).

## Dynamic build retry

The second build used a temporary pkg-config entry for liblzma with
`Libs: -llzma` to select the macOS SDK library. The build machine's default
Homebrew lookup still needs to be avoided for reproducible distribution.
`otool -L` confirmed `/usr/lib/liblzma.5.dylib`. The deployed SHA-256 matched
`fc7a385f755e15360ec6994df8ce316cafc585bcb2d233225e436d11d147cbcf`.
The TUI launched and confirmed the Chrome cask apply. It reported Homebrew
unavailable and zero packages. Neither Xcode nor Command Line Tools were
present, and noninteractive sudo required authentication. Unlocking the
desktop restored SSH access without granting administrator privileges.

## CLI bootstrap retest

The macOS command `toride install --cask google-chrome --bootstrap` now
requests the Apple tools via xcode-select. The remote test reached the native
installer and Toride waited for completion. This does not establish that
Homebrew or Chrome installed. A separate integration test substitutes a
temporary brew executable and checks the manifest and duplicate detection.

Homebrew.pkg is pinned to 7.0.21. Update the URL and SHA-256 together in
`crates/toride/src/mac_install.rs`. The test download matched the release
digest, passed pkgutil signature checks and was accepted by Gatekeeper.
No credential is collected by Toride. The installer requires a logged-in
desktop session. The temporary PATH adjustment only affects the CLI process.

## Administrator authorization retry

The first CLI run installed the Apple tools after user consent and then
waited at the Homebrew GUI wizard. The revised CLI replaces both GUI launches
with a single macOS authorization request for missing prerequisites. It selects
one numeric Xcode tools version from Software Update and runs the package
installer against the verified Homebrew archive. Cask operations stay in
the original user process. This Mac already had the tools on retry, so the
combined clean-machine path still needs a separate live test.

Direct SSH execution ran under the Background session and returned macOS
authorization error -60007. A temporary, one-shot launchd job in the logged-in
user's GUI domain started the same Toride command and launched SecurityAgent.
No persistent login item was created. For remote execution, distinguish the
SSH session from the active console and present the request in that user's
session. Do not retry a declined authorization automatically.

## Live result after approval

Homebrew 7.0.21 installed successfully. On first use, the Ruby download
printed progress to stderr during the absent formula probe. Toride treated
the exit 1 as a backend error. A retry hit the 60-second runner timeout
while downloading Chrome. The CLI now initializes Homebrew with an unfiltered
cask inventory and sets a 30-minute per-command fallback for this flow.

The updated CLI installed Google Chrome 159.0.8154.108 in /Applications
through the Homebrew backend. The Google signing team and bundle ID passed
codesign verification, the Toride apps manifest contained google-chrome,
and repeating the bootstrap command returned already present. The cold-start
fix has isolated test coverage. This successful retry used an initialized
Homebrew installation.
