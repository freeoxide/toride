# Home audit rule generator

`generate_rules.py` produces the rules table in
`crates/toride-fs/src/home_audit.rs` (the region between the
`// BEGIN GENERATED RULES` and `// END GENERATED RULES` markers) from a
pinned clone of [xdg-ninja](https://github.com/b3nj5m1n/xdg-ninja) plus the
curated table in `overrides.json` next to the script. It is stdlib-only
Python 3: no network access and no third-party packages. The full MIT
notice for xdg-ninja is emitted inside the generated region.

Runtime stays a static Rust table. The upstream JSON is a development-time
input only; nothing about it is parsed or shipped by `toride-fs`.

## Setup: pinned upstream clone

Clone xdg-ninja outside the repository and check out the revision pinned
in `overrides.json` (`upstream_rev`):

```bash
git clone https://github.com/b3nj5m1n/xdg-ninja /path/to/xdg-ninja
git -C /path/to/xdg-ninja checkout <pinned-rev>
```

Pass its `programs/` directory with `--programs-dir` (or set
`XN_PROGRAMS_DIR`). The generator never fetches upstream itself.

## Commands

```bash
# Preview the generated region
python3 dev/home_audit/generate_rules.py --programs-dir /path/to/xdg-ninja/programs --stdout

# Rewrite the region in home_audit.rs
python3 dev/home_audit/generate_rules.py --programs-dir /path/to/xdg-ninja/programs --write

# Verify the committed region matches a fresh generation (exit 1 + diff on drift)
python3 dev/home_audit/generate_rules.py --programs-dir /path/to/xdg-ninja/programs --check

# List clean, not-yet-included candidates for human review
python3 dev/home_audit/generate_rules.py --programs-dir /path/to/xdg-ninja/programs --candidates
```

Options: `--overrides PATH` (default `dev/home_audit/overrides.json`),
`--target PATH` (default `crates/toride-fs/src/home_audit.rs`),
`--upstream-rev SHA` (must match the pin in `overrides.json`).

The generated Rust matches `cargo fmt` byte-for-byte, so after `--write`
both of these must pass with no further edits:

```bash
cargo fmt --all -- --check
cargo test -p toride-fs
```

## Tests (fully offline)

```bash
python3 -B -m unittest discover -s dev/home_audit -v
```

`-B` prevents Python writing bytecode; the repository `.gitignore`
also covers `__pycache__/` and `*.py[cod]`, so a plain
`python3 -m unittest discover -s dev/home_audit -v` run leaves the
working tree clean too.

The suite uses synthetic program JSON in temporary directories; it never
touches the network or the pinned clone. One structural test reads the
committed `home_audit.rs` and checks the markers, the MIT notice, the
pinned revision, and that the emitted paths match `overrides.json`.

## `overrides.json` schema

- `upstream_rev`: pinned xdg-ninja commit recorded in the generated header.
- `groups`: ordered thematic groups (`{id, title}`); emitted rules follow
  this order, with `included` order preserved inside each group.
- `included`: explicit allowlist of every emitted path, in emission order.
  Upstream growth is never imported implicitly: a rule appears only when
  it is listed here.
- `toride_only`: full curated rules with no upstream entry.
- `overrides`: per-path curated fields (`group`, `tool`, `verdict`,
  `fix`, `note`) that win over anything extracted from upstream help.
  `"note": null` explicitly means no note. Fields that are absent fall
  back to extraction (fenced `export VAR=...` lines, `move to $XDG_...`
  prose, version/`mkdir` notes, synthesized Keep reasons).
- `excluded_duplicates`: upstream paths claimed by more than one program,
  with the resolution. Conflicting `movable` flags fail generation unless
  resolved here or by a verdict override.
- `excluded_multi_segment_paths` / `multi_segment_policy`: toride rules
  name exactly one top-level dot-entry, so upstream subpaths (containing
  a further `/`) are excluded by policy.

## Adding a batch of rules

1. Run `--candidates` and skim the extracted fix/note previews.
2. Pick a small, high-signal batch (common tools you can verify). Check
   each upstream JSON by hand: the path must strip to a single top-level
   dot-entry, and the `fix` must be one accurate line (an env assignment
   or `move to $XDG_...`).
3. Add each path to `included` at its position within its group, and a
   curated entry in `overrides` (`group`, `tool`, `verdict`, `fix`,
   `note`). Write verdicts deliberately: upstream `movable` is a starting
   point, not truth (see the existing divergences, e.g. `.zshenv` stays
   `Keep`).
4. Regenerate with `--write`, then verify `--check`, `cargo fmt --all --
   --check`, `cargo test -p toride-fs`, and the offline Python tests.
   Update the `toride-fs` CHANGELOG `[Unreleased]` entry in the same
   change.

## Repinning upstream

Edit `upstream_rev` in `overrides.json`, regenerate, and review the diff:
any upstream change to an included path surfaces as a changed rule (or a
loud generator error), never silently. Re-run `--candidates` to see what
newly became available, and extend `excluded_duplicates` /
`excluded_multi_segment_paths` if upstream added duplicates or subpaths.
