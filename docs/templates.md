# User templates

A user template is a TOML file declaring what toride should set up on a host:
packages to install, firewall rules to ensure, config files to create, systemd
services to deploy, and steps that must stay manual. Drop `*.toml` files into
`~/.config/toride/templates/` (or `$XDG_CONFIG_HOME/toride/templates/`) and
open the **Templates** section in the TUI: `Tab` reaches *Your templates*,
where `enter` shows the dry-run preview and `a` applies after a confirm.

Applying is idempotent and reversible:

- **Packages** install through the toride-apps facade and are recorded in
  `data_dir/toride/apps-manifest.json`; re-apply reports "already present".
- **Firewall rules** are ensured with managed comments under
  `toride:tpl:<id>:`; a re-apply wipes that namespace first so stale rules
  never orphan. A ufw config backup lands in `data_dir/toride/ufw-backups/`
  before the first mutation.
- **Files** are only ever created fresh (`O_EXCL`, mode 0600): an existing
  file is never touched, never appended to, and reported as skipped.
- **Services** deploy through `systemd` (`deploy` = write unit, daemon-reload,
  enable, start, verify-active; on failure the previous unit and enablement
  state is restored).
- **Rollback** (`r` in the detail view) deletes the template's firewall
  comments, stops/disables what it deployed/enabled/started, and removes the
  apply record under `data_dir/toride/templates-state/`. Packages stay
  installed and are named in the result.

## Privileges

There is no password prompt (a recorded toride ruling: toride never acquires
elevation itself). ufw and systemctl writes run under `sudo -n`: keep your
sudo credential cached (`sudo -v`) or run toride as root. Distro package
installs additionally require the process itself to be root.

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
                            # | npm | cargo | pipx | uv | mise
version = "14.1.0"          # optional; rejected on brew/cask/distro/pipx

[[firewall]]
action = "allow"            # allow | deny | limit | reject
proto = "tcp"               # tcp | udp | any        (default tcp)
direction = "in"            # in | out | routed      (default in)
from = "$cloudflare"        # any | $cloudflare | a CIDR | a single IP
to_port = 443
interface = "eth0"          # optional
comment = "edge https"      # optional; must not contain toride: or preset: anywhere

[[files]]
path = "~/dotfiles/fresh.conf"   # ~ expands; parent dirs are NOT created
content = """key = value"""

[[services]]
name = "nginx.service"      # must end in .service
contents = """              # optional: deploys + reload + enable + start + verify
[Unit]
Description=nginx
"""
state = "enabled"           # enabled | disabled | started | stopped | restarted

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
