# toride-fs

Small filesystem utilities shared by the toride crates: atomic writes,
fd-based locking, path expansion, and permission audits. No features, no
optional dependencies.

- `atomic_write` / `atomic_write_bytes` / `atomic_write_with_perms`:
  temp-file-plus-rename writes with explicit POSIX modes on Unix. A failed
  post-rename chmod restores the pre-rename content.
- `with_lock` / `with_lock_path` / `with_lock_timeout`: cross-process
  `fd-lock` coordination, with a bounded-wait variant.
- `read_optional` / `read_optional_bytes`: missing file is `None`, not
  an error.
- `expand_tilde` / `expand_path`: `~` (bare and `~/` only), `$HOME` and
  `$XDG_*` path expansion.
- `xdg`: XDG base directory resolution. An absolute `XDG_*` variable is
  honoured on every platform; `config_dir` and friends fall back to the
  platform convention, `xdg_config_home` and friends to the specification's
  default under `$HOME`.
- `home_audit`: read-only listing of the dot-entries in a home directory,
  each classified against a built-in table of relocation rules (after
  [xdg-ninja](https://github.com/b3nj5m1n/xdg-ninja), MIT). Nothing is
  moved or written.
- `check_not_world_writable` / `check_owner_is_root`: Unix permission
  audits.

```toml
[dependencies]
toride-fs = "0.2"
```

[Changelog](CHANGELOG.md) · [Source](https://github.com/freeoxide/toride/tree/master/crates/toride-fs)
