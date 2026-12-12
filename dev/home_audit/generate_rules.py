#!/usr/bin/env python3
"""Generate the xdg-ninja-derived rules region in home_audit.rs.

Stdlib-only. Reads xdg-ninja program JSON from a pinned local clone
(--programs-dir, or $XN_PROGRAMS_DIR) plus the curated table in
overrides.json, and emits the region between the GENERATED RULES markers
in crates/toride-fs/src/home_audit.rs. The emitted Rust is formatted to
match `cargo fmt` byte-for-byte, so `--check` is a plain text comparison.
"""

import argparse
import difflib
import json
import os
import re
import sys
from pathlib import Path

BEGIN_MARKER = "// BEGIN GENERATED RULES"
END_MARKER = "// END GENERATED RULES"
MAX_WIDTH = 100
# rustfmt keeps a bare call on one line only below these rendered widths
# (its fn-call heuristic); verified against `cargo fmt --check`.
RELOCATE_SINGLE_MAX = 70
KEEP_SINGLE_MAX = 66

MIT_TEXT = """Copyright (c) 2022 b3nj5m1n

MIT License

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE."""


class GeneratorError(Exception):
    """A fatal, user-facing generation problem."""


def rust_escape(value):
    """Escape a string for a Rust string literal; reject raw newlines."""
    if "\n" in value or "\r" in value:
        raise GeneratorError(f"string contains a raw newline: {value!r}")
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\t", "\\t")


def clean_path(raw_path):
    """Map an upstream $HOME/... path to a toride dot-entry, or raise.

    Rejects non-$HOME paths, multi-segment paths, non-dot paths, and any
    `*` that is not a single trailing suffix.
    """
    if not raw_path.startswith("$HOME/"):
        raise GeneratorError(f"path does not start with $HOME/: {raw_path!r}")
    seg = raw_path[len("$HOME/"):]
    if "/" in seg:
        raise GeneratorError(f"multi-segment path cannot map to a top-level rule: {raw_path!r}")
    if not seg.startswith(".") or seg in (".", ".."):
        raise GeneratorError(f"non-dot path cannot map to a rule: {raw_path!r}")
    if seg == ".*":
        raise GeneratorError(f"bare .* glob would match every dot-entry: {raw_path!r}")
    base = seg[:-1] if seg.endswith("*") else seg
    if "*" in base:
        raise GeneratorError(f"`*` is only allowed as a single trailing suffix: {raw_path!r}")
    return seg


def normalize_export(assignment):
    """Normalize an exported assignment to toride's quoting style."""
    s = assignment.strip()
    # `"${XDG}/rest"` and `"$XDG"/rest` both become `"$XDG/rest"`.
    s = re.sub(r'"\$\{(XDG_[A-Z_]+)\}"\/([^\s"]*)', r'"$\1/\2"', s)
    s = re.sub(r'"(\$XDG_[A-Z_]+)"\/([^\s"]*)', r'"\1/\2"', s)
    s = re.sub(r'"\$\{(XDG_[A-Z_]+)\}/', r'"$\1/', s)
    s = re.sub(r'\$\{(XDG_[A-Z_]+)\}/', r'$\1/', s)
    return s


def _fenced_lines(help_text):
    lines, inside = [], False
    for line in help_text.splitlines():
        if line.strip().startswith("```"):
            inside = not inside
            continue
        if inside:
            lines.append(line)
    return lines


def extract_fix_note(help_text):
    """Extract a (fix, note) preview from upstream help markdown.

    Prefers a fenced `export VAR=...` line, then `move ... to $XDG_...`
    prose. Returns (None, note) when no single-line fix is present.
    """
    # re.MULTILINE so the unfenced fallback below can match an `export`
    # line in mid-text; without it `^` only anchors at the string start
    # and that branch is dead. Enabling it cannot drift the committed
    # RULES: every included upstream path in overrides.json carries a
    # total override (tool/verdict/fix/note/group), so the extracted
    # values this branch produces are always overwritten before emission
    # (pinned by test_committed_overrides_are_total_for_upstream_rules).
    export_re = re.compile(r"^\s*export\s+([A-Za-z_][A-Za-z0-9_]*=.*)$", re.MULTILINE)
    for line in _fenced_lines(help_text):
        m = export_re.match(line)
        if m:
            return normalize_export(m.group(1)), _extract_note(help_text)
    m = export_re.search(help_text)
    if m:
        return normalize_export(m.group(1)), _extract_note(help_text)
    for m in re.finditer(r"\$XDG_[A-Z_]+/[^\s]+", help_text):
        context = help_text[max(0, m.start() - 80):m.start()].lower()
        if "move" in context.split(".")[-1]:
            token = m.group(0).rstrip("_. ")
            return f"move to {token}", _extract_note(help_text)
    return None, _extract_note(help_text)


def _extract_note(help_text):
    if "mkdir" in help_text or "create the director" in help_text.lower():
        return "create the directory first"
    m = re.search(r"(?:since|from)\s+_?v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)", help_text)
    if m:
        return f"version {m.group(1)} or later"
    m = re.search(r"chmod\s+(\d{3,4})", help_text)
    if m:
        return f"the directory must have {m.group(1)} permissions"
    return None


def extract_rule(entry):
    """Best-effort upstream rule for one entry (used without an override)."""
    fix, note = extract_fix_note(entry["help"])
    if entry["movable"]:
        verdict = "Relocatable"
        # fix may stay None here; a curated override (or validate_rule)
        # must supply it before anything is emitted.
    else:
        verdict = "Keep"
        if fix is None:
            fix = "currently unsupported; the path is fixed"
    return {"tool": entry["name"], "verdict": verdict, "fix": fix, "note": note}


def load_upstream(programs_dir):
    """Load every program JSON; index clean single-segment dot-entries."""
    programs_dir = Path(programs_dir)
    if not programs_dir.is_dir():
        raise GeneratorError(f"programs directory not found: {programs_dir}")
    by_path = {}
    multi_segment = []
    for source_path in sorted(programs_dir.glob("*.json")):
        try:
            data = json.loads(source_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise GeneratorError(f"cannot parse {source_path}: {exc}") from exc
        for entry in data.get("files", []):
            record = {
                "name": data.get("name", ""),
                "path": entry.get("path", ""),
                "movable": bool(entry.get("movable", False)),
                "help": entry.get("help", ""),
                "source_file": source_path.name,
            }
            try:
                toride_path = clean_path(record["path"])
            except GeneratorError:
                if record["path"].startswith("$HOME/") and "/" in record["path"][len("$HOME/"):]:
                    multi_segment.append(record["path"])
                continue
            by_path.setdefault(toride_path, []).append(record)
    for entries in by_path.values():
        entries.sort(key=lambda e: (e["source_file"], e["name"]))
    return by_path, sorted(set(multi_segment))


def _is_resolved(path, overrides, excluded_duplicates):
    if path in excluded_duplicates:
        return True
    entry = overrides.get(path, {})
    return "verdict" in entry


def check_duplicate_conflicts(by_path, overrides, excluded_duplicates):
    """Fail loudly on conflicting movable flags not explicitly resolved."""
    conflicts = []
    for path, entries in sorted(by_path.items()):
        if len({e["movable"] for e in entries}) > 1 and not _is_resolved(path, overrides, excluded_duplicates):
            where = ", ".join(f"{e['source_file']} ({e['name']})" for e in entries)
            conflicts.append(f"{path}: {where}")
    if conflicts:
        raise GeneratorError(
            "conflicting duplicate upstream entries (resolve in "
            "excluded_duplicates or with a verdict override):\n  " + "\n  ".join(conflicts))


def validate_rule(rule):
    path = rule.get("path", "")
    if not path.startswith("."):
        raise GeneratorError(f"rule path must start with '.': {path!r}")
    if "/" in path:
        raise GeneratorError(f"rule path must be top-level (no '/'): {path!r}")
    if path == ".*":
        raise GeneratorError(f"rule path must not be the bare .* glob (matches every dot-entry): {path!r}")
    base = path[:-1] if path.endswith("*") else path
    if "*" in base:
        raise GeneratorError(f"rule path may only glob at the end: {path!r}")
    if not rule.get("tool"):
        raise GeneratorError(f"rule {path} has an empty tool")
    if not rule.get("fix"):
        raise GeneratorError(f"rule {path} has an empty fix")
    if rule.get("verdict") not in ("Relocatable", "Keep"):
        raise GeneratorError(f"rule {path} has a bad verdict: {rule.get('verdict')!r}")
    if rule.get("verdict") == "Keep" and rule.get("note") is not None:
        raise GeneratorError(
            f"rule {path} is Keep but specifies a note {rule.get('note')!r}; "
            "keep() has no note slot, so fold the note into the fix/reason")
    for field in ("tool", "fix", "note"):
        value = rule.get(field)
        if value is not None:
            rust_escape(value)  # rejects raw newlines


def build_rules(overrides_data, by_path):
    """Merge upstream entries, toride-only rules, and curated overrides."""
    groups = {g["id"]: g["title"] for g in overrides_data["groups"]}
    overrides = overrides_data.get("overrides", {})
    toride_only = overrides_data.get("toride_only", {})
    excluded = overrides_data.get("excluded_duplicates", {})
    check_duplicate_conflicts(by_path, overrides, excluded)
    seen = set()
    rules = []
    for path in overrides_data.get("included", []):
        if path in seen:
            raise GeneratorError(f"path listed twice in included: {path!r}")
        seen.add(path)
        if path in toride_only:
            if path in by_path:
                raise GeneratorError(
                    f"toride-only rule {path!r} now exists upstream; "
                    "move it from toride_only to overrides")
            rule = dict(toride_only[path])
        else:
            entries = by_path.get(path)
            if not entries:
                raise GeneratorError(
                    f"included path {path!r} not found upstream; add it to "
                    "toride_only or remove it from included")
            override = overrides.get(path)
            if len(entries) > 1 and path not in excluded:
                # Duplicates are otherwise resolved by silently picking
                # entries[0] (alphabetical by source file) for any field
                # the override omits -- including note, which is derived
                # per entry. Require a total override supplying all five
                # rendered fields so every emitted field is curated, not
                # alphabetical -- unless the path is explicitly resolved
                # in excluded_duplicates above.
                required = ("tool", "verdict", "fix", "note", "group")
                missing = [f for f in required
                           if not override or f not in override]
                if missing:
                    where = ", ".join(
                        f"{e['source_file']} ({e['name']})" for e in entries)
                    raise GeneratorError(
                        f"duplicate upstream entries for included path {path!r} "
                        f"({where}) require a total override supplying all "
                        "five fields (tool, verdict, fix, note, group) or an "
                        "excluded_duplicates entry; missing override fields: "
                        f"{', '.join(missing)}; refusing to pick entries[0] "
                        "alphabetically")
            rule = extract_rule(entries[0])
            if override:
                for field in ("tool", "verdict", "fix", "note", "group"):
                    if field in override:
                        rule[field] = override[field]
        rule["path"] = path
        if rule.get("group") not in groups:
            raise GeneratorError(f"rule {path} has unknown group {rule.get('group')!r}")
        validate_rule(rule)
        rules.append(rule)
    return rules


def _wrap_string_lines(indent, rendered):
    """Render one quoted string argument, breaking at spaces/tabs if >100 cols.

    `rendered` is the escaped content without quotes. Breaks use Rust
    line continuations (`\\` + newline), which join without the following
    indentation, so the string value is unchanged. Whitespace is preserved
    faithfully: leading, trailing, and consecutive spaces/tabs survive. A
    break consumes exactly one whitespace character (the separator rendered
    before the backslash); when breaking inside a whitespace run, the break
    is taken at the last character of the run so the continuation line never
    starts with whitespace (Rust strips leading whitespace after a
    continuation -- spaces and tabs alike -- which would silently drop it).

    Production callers pass rust_escape() output, where a tab is the two
    characters `\\t`, never a literal tab, so a continuation can start with
    the backslash of an escape. Direct callers with a literal tab are also
    handled faithfully: a tab at a break is folded onto the previous chunk
    and the continuation backslash follows it directly (no separator
    space), so Rust rejoins it exactly instead of stripping it from the
    start of the next line or converting it to a space.
    """
    whitespace = " \t"
    prefix = " " * indent
    if indent + len(rendered) + 2 + 1 <= MAX_WIDTH:
        return [f'{prefix}"{rendered}",']
    if not rendered.strip(whitespace):
        # All whitespace: breaking would put whitespace at the start of a
        # continuation line, where Rust strips it. Emit verbatim.
        return [f'{prefix}"{rendered}",']
    cont_prefix = " " * (indent + 1)
    # Room for the closing `",` or the continuation ` \\` (2 chars) on top
    # of the indent and opening quote (indent + 1 chars). A tab break
    # needs only the backslash (1 char) but its chunk carries the tab,
    # so the 2-char budget bounds it identically.
    max_content = MAX_WIDTH - 2 - (indent + 1)
    parts = []
    # seps[i] is rendered between parts[i] and parts[i+1] when the parts
    # are rejoined by the Rust continuation: " " for a space break (the
    # space before the backslash) or "" for a tab break (the tab already
    # ends parts[i]). While the loop runs, a trailing entry is the pending
    # separator after the last appended part, before the next chunk.
    seps = []
    start = 0
    text_len = len(rendered)
    while True:
        remaining = rendered[start:]
        if parts and not remaining.strip(whitespace):
            # Trailing whitespace only: fold it (plus the pending
            # separator) into the previous part instead of starting a
            # continuation line with whitespace Rust would strip.
            parts[-1] += seps.pop() + remaining
            break
        if len(remaining) <= max_content:
            parts.append(remaining)
            break
        # Largest break index within the width limit. The chunk is
        # rendered[start:break]; the single whitespace character at
        # `break` is the separator. Prefer the last whitespace of a run
        # (next char is not whitespace) so the next chunk starts with a
        # non-whitespace character.
        limit = start + max_content
        chosen = None
        fallback = None
        for i in range(start + 1, min(limit + 1, text_len - 1)):
            if rendered[i] not in whitespace:
                continue
            fallback = i
            if rendered[i + 1] not in whitespace:
                chosen = i
        if chosen is None and fallback is not None:
            # Only a whitespace run crossing the limit is in reach: keep
            # all but the last whitespace of the run on this line (the
            # line may exceed the width; faithfulness wins, as for a
            # long token).
            run_end = fallback
            while run_end + 1 < text_len and rendered[run_end + 1] in whitespace:
                run_end += 1
            chosen = run_end
        if chosen is None:
            # No whitespace in reach: the next token alone exceeds the
            # width. Emit it whole on its own (over-long) line,
            # preserving any following whitespace run except its last
            # character on this line.
            ws_at = -1
            for i in range(start, text_len):
                if rendered[i] in whitespace:
                    ws_at = i
                    break
            if ws_at < 0:
                parts.append(remaining)
                break
            run_end = ws_at
            while run_end + 1 < text_len and rendered[run_end + 1] in whitespace:
                run_end += 1
            if rendered[run_end] == " ":
                parts.append(rendered[start:run_end])
                seps.append(" ")
            else:
                parts.append(rendered[start:run_end + 1])
                seps.append("")
            start = run_end + 1
            continue
        if rendered[chosen] == " ":
            parts.append(rendered[start:chosen])
            seps.append(" ")
        else:
            # Tab separator: fold the tab onto this chunk and emit the
            # continuation backslash immediately after it, so Rust keeps
            # the tab (it would strip it at the start of the next line,
            # and a separator space would turn it into a space).
            parts.append(rendered[start:chosen + 1])
            seps.append("")
        start = chosen + 1
    if len(parts) == 1:
        # Single token longer than the width: it cannot be broken at
        # whitespace, so emit it verbatim once on its own (over-long)
        # line. Emitting parts[0] and parts[-1] here would duplicate it.
        return [f'{prefix}"{parts[0]}",']
    lines = [f'{prefix}"{parts[0]}{seps[0]}\\']
    lines += [f"{cont_prefix}{part}{sep}\\" for part, sep in zip(parts[1:-1], seps[1:])]
    lines.append(f'{cont_prefix}{parts[-1]}",')
    return lines

def render_rule(rule):
    path = rust_escape(rule["path"])
    tool = rust_escape(rule["tool"])
    fix = rust_escape(rule["fix"])
    if rule["verdict"] == "Keep":
        call = f'keep("{path}", "{tool}", "{fix}")'
        if len(call) <= KEEP_SINGLE_MAX:
            return [f"    {call},",]
        lines = ["    keep(",]
        lines += _wrap_string_lines(8, path)
        lines += _wrap_string_lines(8, tool)
        lines += _wrap_string_lines(8, fix)
        lines.append("    ),")
        return lines
    note = rule.get("note")
    note_rendered = "None" if note is None else f'Some("{rust_escape(note)}")'
    call = f'relocate("{path}", "{tool}", "{fix}", {note_rendered})'
    if len(call) <= RELOCATE_SINGLE_MAX:
        return [f"    {call},",]
    lines = ["    relocate(",]
    lines += _wrap_string_lines(8, path)
    lines += _wrap_string_lines(8, tool)
    lines += _wrap_string_lines(8, fix)
    if note is None:
        lines.append("        None,")
    elif 8 + len(note_rendered) + 1 <= MAX_WIDTH:
        lines.append(f"        {note_rendered},")
    else:
        lines.append("        Some(")
        lines += _wrap_string_lines(12, rust_escape(note))
        lines.append("        ),")
    lines.append("    ),")
    return lines


def render_region(rules, groups, upstream_rev):
    """Render the complete generated region (markers included)."""
    lines = ["    " + BEGIN_MARKER]
    header = [
        "Generated by dev/home_audit/generate_rules.py from xdg-ninja at the",
        "pinned revision below -- do not edit between the markers by hand.",
        "To change a rule, edit dev/home_audit/overrides.json and re-run the",
        "generator (see dev/home_audit/README.md).",
        "",
        f"Upstream: https://github.com/b3nj5m1n/xdg-ninja",
        f"Pinned upstream revision: {upstream_rev}",
        "",
    ]
    header += MIT_TEXT.splitlines()
    lines += ["    // " + line if line else "    //" for line in header]
    by_group = {}
    for rule in rules:
        by_group.setdefault(rule["group"], []).append(rule)
    for group in groups:
        group_rules = by_group.get(group["id"], [])
        if not group_rules:
            continue
        title = group["title"]
        if not title.endswith("."):
            title += "."
        lines.append(f"    // {title}")
        for rule in group_rules:
            lines += render_rule(rule)
    lines.append("    " + END_MARKER)
    return "\n".join(lines) + "\n"


def split_region(text):
    """Return (before, region, after) around the markers, newline-joined."""
    lines = text.splitlines(keepends=True)
    begins = [i for i, l in enumerate(lines) if l.strip() == BEGIN_MARKER]
    ends = [i for i, l in enumerate(lines) if l.strip() == END_MARKER]
    if len(begins) != 1 or len(ends) != 1 or ends[0] < begins[0]:
        raise GeneratorError(
            f"expected exactly one BEGIN/END GENERATED RULES marker pair in target")
    before = "".join(lines[:begins[0]])
    region = "".join(lines[begins[0]:ends[0] + 1])
    after = "".join(lines[ends[0] + 1:])
    return before, region, after


def list_candidates(overrides_data, by_path):
    """Clean single-segment candidates not yet included (for review)."""
    included = set(overrides_data.get("included", []))
    overrides = overrides_data.get("overrides", {})
    excluded = overrides_data.get("excluded_duplicates", {})
    lines = []
    for path in sorted(by_path):
        if path in included:
            continue
        entries = by_path[path]
        if len({e["movable"] for e in entries}) > 1 and not _is_resolved(path, overrides, excluded):
            continue
        entry = entries[0]
        if not entry["movable"]:
            continue
        try:
            fix, note = extract_fix_note(entry["help"])
        except GeneratorError:
            continue
        if fix is None:
            continue
        line = f"{path} ({entry['name']}, {entry['source_file']}): {fix}"
        if note:
            line += f" [note: {note}]"
        lines.append(line)
    return lines


def load_overrides(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise GeneratorError(f"cannot read overrides {path}: {exc}") from exc


def main(argv=None):
    script_dir = Path(__file__).resolve().parent
    repo_root = script_dir.parents[1]
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--programs-dir", default=os.environ.get("XN_PROGRAMS_DIR"),
                        help="xdg-ninja programs/ directory (or $XN_PROGRAMS_DIR)")
    parser.add_argument("--upstream-rev", default=None,
                        help="pinned upstream revision (default: overrides.json)")
    parser.add_argument("--overrides", default=str(script_dir / "overrides.json"))
    parser.add_argument("--target", default=str(repo_root / "crates/toride-fs/src/home_audit.rs"))
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help="rewrite the region in --target")
    mode.add_argument("--check", action="store_true", help="exit 1 with a diff on drift")
    mode.add_argument("--stdout", action="store_true", help="print the generated region")
    mode.add_argument("--candidates", action="store_true", help="list unreviewed candidates")
    args = parser.parse_args(argv)
    try:
        if not args.programs_dir:
            parser.error("--programs-dir (or $XN_PROGRAMS_DIR) is required")
        overrides_data = load_overrides(args.overrides)
        pinned = overrides_data.get("upstream_rev", "")
        if args.upstream_rev and pinned and args.upstream_rev != pinned:
            raise GeneratorError(
                f"--upstream-rev {args.upstream_rev} does not match the pinned "
                f"revision {pinned} in overrides.json; update overrides.json to repin")
        upstream_rev = args.upstream_rev or pinned
        if not upstream_rev:
            raise GeneratorError("no upstream revision pinned in overrides.json")
        by_path, _multi = load_upstream(args.programs_dir)
        if args.candidates:
            for line in list_candidates(overrides_data, by_path):
                print(line)
            return 0
        rules = build_rules(overrides_data, by_path)
        region = render_region(rules, overrides_data["groups"], upstream_rev)
        if args.stdout or not (args.write or args.check):
            sys.stdout.write(region)
            return 0
        try:
            target_text = Path(args.target).read_text(encoding="utf-8")
        except OSError as exc:
            raise GeneratorError(f"cannot read target {args.target}: {exc}") from exc
        before, current, after = split_region(target_text)
        if args.check:
            if current == region:
                return 0
            diff = difflib.unified_diff(
                current.splitlines(keepends=True), region.splitlines(keepends=True),
                fromfile=str(args.target), tofile="generated")
            sys.stdout.writelines(diff)
            return 1
        try:
            Path(args.target).write_text(before + region + after, encoding="utf-8")
        except OSError as exc:
            raise GeneratorError(f"cannot write target {args.target}: {exc}") from exc
        return 0
    except GeneratorError as exc:
        print(f"generate_rules.py: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
