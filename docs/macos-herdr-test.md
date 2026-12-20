# Herdr Core installation on macOS

The test used a dynamically linked Apple Silicon Toride build over SSH.
The target had Xcode, no Homebrew and an earlier Toride install of the
standalone Herdr Core executable. A temporary home and XDG data directory
isolated the clean-install test from that copy.

## Reproduction

Run from a macOS shell with an absolute path to the built Toride binary.
The subshell creates a test home and prints its path for inspection.

```sh
(
  set -eu
  toride_bin="$(command -v toride)"
  test_home="$(mktemp -d)"
  echo "$test_home"
  export HOME="$test_home" XDG_DATA_HOME="$test_home/data"
  export SHELL=/bin/zsh ZDOTDIR="$test_home" PATH=/usr/bin:/bin:/usr/sbin:/sbin
  "$toride_bin" install herdr-core
  "$toride_bin" install --via direct herdr-core
  /bin/zsh -c 'command -v hc && hc --version'
  /usr/bin/codesign --verify --deep --strict "$HOME/Applications/Toride/Herdr Core.app"
  grep -c 'Added by Toride' "$HOME/.zshenv"
)
```

## Results and blockers

- The direct backend needed an explicit archive entry. The recipe now
  sets `binary` and declares the `hc` alias.
- Extracting the standalone executable discarded app resources. Toride
  now stages the checksum-verified release and checks the app's signing
  identifier and team before installing it.
- The standalone and bundled executables have different bytes. A first
  migration attempt rejected the old file. Migration now compares it
  with either executable from the same verified archive and refuses
  unknown files. An isolated migration and second install succeeded.
- The clean remote install returned `hc 0.1.23` in a fresh zsh process.
  The second run reported the package already present. The signature
  check passed and the profile contained one Toride block.
- Homebrew formula and cask routing and the missing npm → Node → TypeScript
  sequence use isolated command fixtures. They do not establish a clean
  live installation of every manager. Intel hardware was not tested.

No external Herdr install script or administrator prompt was needed.

The live remote installation also migrated in place. A fresh SSH session
resolved both commands, the app passed strict signature verification,
and a retry reported the existing installation. A separate test with an
incorrect team ID failed verification before publishing any app or link.

Still open items (Intel hardware and live installs across every manager chain)
are tracked in [remaining-work.md](remaining-work.md).
