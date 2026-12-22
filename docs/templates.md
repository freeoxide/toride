# User templates

A user template is a TOML file declaring what toride should set up on a host:
packages to install, firewall rules to ensure, config files to create, systemd
services to deploy, sshd directives to set, and steps that must stay manual.
Place `*.toml` files in `~/.config/toride/templates/` on Linux or
`~/Library/Application Support/toride/templates/` on macOS. An absolute
`$XDG_CONFIG_HOME` overrides either base directory. See the
[Chrome cask example](examples/google-chrome.toml) and
[macOS test results](macos-chrome-test.md).

Open the **Templates** section in
the TUI: `Tab` reaches *Your templates*, where `enter` shows the dry-run
preview and `a` applies after a confirm.

Use `c` to resume, `s` to select a single step, or `H` to heal a matching
checkpoint. On macOS, when the only blockers are missing package managers, `b`
bootstraps them and applies the template in a child CLI process. See
[workflow recovery](workflow-recovery.md) for dependencies, verification
levels, permissions and limitations.

Each operation has its own rollback behavior.

- **Packages** install through the toride-apps facade and are recorded in
  `data_dir/toride/apps-manifest.json`; re-apply reports "already present".
- **Firewall rules** are ensured with managed comments under
  `toride:tpl:<id>:`; a re-apply wipes that namespace first so stale rules
  never orphan. A ufw config backup lands in `data_dir/toride/ufw-backups/`
  before the first mutation.
- **Files** are only ever created fresh (mode 0600, published atomically from
  a synced sibling temp file via `hard_link` so partial writes never appear):
  an existing file is never touched, never appended to, and reported as
  skipped. A path may name `~`, `$HOME` and the four `$XDG_*` variables (brace
  forms included); an unset XDG variable falls back to its specification
  default (`~/.config`, `~/.local/share`, `~/.cache`, `~/.local/state`).
- **Services** deploy through `systemd` (`deploy` = write unit, daemon-reload,
  enable, start, verify-active; on failure the previous unit and enablement
  state is restored).
- **sshd directives** are upserted through the typed sshd setters inside the
  `sshd -t`-validated privileged edit (same flock + `.bak` path as every
  `sshd_config` write); a refused value never writes. Rollback reports sshd
  edits as left in place.
- **Rollback** (`r` in the detail view) deletes the template's firewall
  comments, stops/disables what it deployed/enabled/started, and removes the
  apply record under `data_dir/toride/templates-state/`. Packages stay
  installed and are named in the result; `R` additionally uninstalls the
  packages toride installed — record-replay only through the apps manifest,
  so an install toride did not record is never removed, and per-package
  failures are named without blocking the undo.

## Home directory hygiene

A template can place *new* files under the XDG base directories with the
`$XDG_*` variables above. It cannot tidy what is already there: a `[[files]]`
step never moves an existing dotfile and never edits an existing rc file, by
the create-only contract in the list above. To relocate what a tool already
left in `$HOME`, open the **Settings** section: its *Home directory* block
lists every dot-entry with the setting that moves it under an XDG directory,
or the reason it has to stay. A template's `[[manual]]` steps are the place
to record the moves and exports a given host still needs.

## Privileges

There is no password prompt in the TUI (a recorded toride ruling: the TUI never
acquires elevation itself). ufw, systemctl, and `sshd_config` writes run under
`sudo -n`: keep your sudo credential cached (`sudo -v`) or run toride as
root. Planning (`toride plan` and the TUI Templates detail view) surfaces a
permission notice when noninteractive sudo is not yet active. Distro package
installs additionally require the process itself to be root. On macOS,
`toride install --bootstrap` / `toride apply --yes --bootstrap` (and `b` in the
TUI) can request desktop authorization for missing package managers.

## Format

```toml
# Top-level keys MUST appear before the first [[table]] header (TOML rules).
template = "1"              # schema version; the only accepted value today
id = "web-base"             # slug: lowercase alphanumerics + dashes, <= 48 chars
name = "Web server base"    # display name (non-empty)
description = "nginx behind Cloudflare"

presets = ["cloudflare-ssh", "cloudflare-proxy"]   # optional; see list below
admin_cidrs = ["203.0.113.7/32"]                   # escape hatch for cloudflare-ssh
ssh_via_cloudflare = false                         # alternative escape hatch

[[packages]]
name = "ripgrep"
method = "cargo"            # brew | cask | debian | ubuntu | fedora | arch | alpine
                            # | npm | bun | pnpm | cargo | pipx | uv | mise | direct
version = "14.1.0"          # optional; rejected on brew/cask/distro/pipx/direct
                            # bun and pnpm install globally (bun add -g /
                            # pnpm add -g) over the npm registry, like npm.
                            # Their name must be spelled like an npm package
                            # name (typescript or @types/node) and, when
                            # pinned, version must be exact (5.4.5,
                            # 1.2.3-beta.1) — partial versions, ranges,
                            # tags, and file:/https: specifiers are refused
                            # in the dry-run preview.

# method "direct": download + digest-verify an artifact instead of using a
# package manager. url + sha256 are required; no version pin (the URL already
# names the exact artifact).
[[packages]]
name = "my-app"
method = "direct"
url = "https://example.com/dist/my-app-linux-amd64.tar.gz"
sha256 = "3b5d2f…"          # exactly 64 hex chars; verified before install
binary = "my-app"          # executable basename inside .zip, .tar.gz or .tar.xz
aliases = ["myapp"]        # optional Unix links beside binary, never overwrite

[[firewall]]
action = "allow"            # allow | deny | limit | reject
proto = "tcp"               # tcp | udp | any        (default tcp)
direction = "in"            # in | out | routed      (default in)
from = "$cloudflare"        # any | $cloudflare | a CIDR | a single IP
to_port = 443
interface = "eth0"          # optional
comment = "edge https"      # optional; must not contain toride: or preset: anywhere

[[files]]
path = "$XDG_CONFIG_HOME/git/config"   # ~, $HOME, $XDG_* expand; parent dirs are NOT created
content = """key = value"""

[[services]]
name = "nginx.service"      # must end in .service
contents = """              # optional: deploys + reload + enable + start + verify
[Unit]
Description=nginx
"""
state = "enabled"           # enabled | disabled | started | stopped | restarted

[[sshd]]
directive = "PasswordAuthentication"
                            # PasswordAuthentication | PermitRootLogin |
                            # PubkeyAuthentication | X11Forwarding |
                            # AllowTcpForwarding | MaxAuthTries (Port is not
                            # writable from a template)
value = "no"                # yes | no; PermitRootLogin also allows
                            # prohibit-password; MaxAuthTries takes 1..=100

[[manual]]
instructions = "point DNS at Cloudflare and enable proxying"
```

A template with no steps at all is rejected, as is any file that fails to
parse: broken files are listed in the pane with their reason instead of being
silently dropped.

## Presets

`presets` accepts: `ssh`, `web-public`, `reverse-proxy`, `tailscale`,
`wireguard`, `tailscale-interface`, `wireguard-interface`,
`cloudflare-allowlist`, `cloudflare-ssh`, `cloudflare-proxy`,
`traefik-dokploy`, `monitoring`.

The `cloudflare-*` presets resolve Cloudflare's **live** published ranges
(`https://www.cloudflare.com/ips-v4` + `ips-v6`) at apply time, cached for 7
days under `cache_dir/toride/cloudflare/`. When the fetch fails they fall
back to an embedded 2024 IPv4 snapshot. The dry-run preview flags that
fallback; the Firewall section's Cloudflare flows also name it in their
result toast, while a template-apply result toast does not restate range
provenance.

`cloudflare-ssh` refuses to apply unless it has an escape hatch: at least one
`admin_cidrs` entry, or `ssh_via_cloudflare = true` for origins whose SSH
actually arrives through Cloudflare (tunnel/Spectrum). Scoping port 22 to
Cloudflare ranges on a directly-SSHed server locks everyone out — including
you.

## Examples

See `docs/examples/web-base.toml` and
`docs/examples/cloudflare-ssh-lockdown.toml` in the repository.


### Direct executable aliases

Use `binary` for a tarball. For a standalone executable it overrides the
URL filename. Aliases require an explicit binary. Toride records only
links it creates. Uninstall removes each recorded link if its target
still matches. An occupied name leaves the installed binary intact and
reports the conflict. Resolve the conflict and repeat the installation.

On macOS, `toride install --from package.toml` accepts a template with
exactly one package and no other steps. See the [Apple Silicon Herdr Core
recipe](../crates/toride/src/herdr-core.toml). Use the [Intel recipe](../crates/toride/src/herdr-intel.toml) on Intel Macs.
Prefer `toride install herdr-core` to select the host build automatically.

### Signed macOS application bundles

For an HTTPS tar.gz release containing a top-level application directory,
add the following field to a direct package with a pinned SHA-256 and
explicit `binary`.

```toml
mac_bundle = { name = "Herdr Core.app", identifier = "dev.herdr.core", team = "2W9652Q7QR" }
```

The binary must be under `Contents/MacOS`. Toride verifies the bundle
signature and required identity before publishing under
`~/Applications/Toride`. Archives with links inside the bundle, more than
50,000 entries or over 1 GiB of selected files are rejected. Uninstall
checks that the signature and executable link still match. An existing
flat install migrates only when its Toride record and executable match
the pinned release. CLI PATH setup is optional via `--no-path`.
The TUI requires existing managers. The macOS CLI supports explicit bootstrap.
