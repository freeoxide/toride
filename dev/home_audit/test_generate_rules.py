#!/usr/bin/env python3
"""Offline unit tests for generate_rules.py (synthetic fixtures only)."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import generate_rules as gen

SCRIPT = Path(__file__).resolve().parent / "generate_rules.py"
REPO_ROOT = Path(__file__).resolve().parents[2]
REV = "0" * 40
GROUPS = [{"id": "shells", "title": "Shells and terminals"},
          {"id": "tools", "title": "Toolchains"}]


def write_programs(root, programs):
    """programs: list of (filename, name, [(path, movable, help), ...])."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    for filename, name, files in programs:
        data = {"name": name, "files": [
            {"path": p, "movable": m, "help": h} for p, m, h in files]}
        (root / filename).write_text(json.dumps(data), encoding="utf-8")
    return root


def overrides(included, overrides_map=None, toride_only=None, excluded=None):
    return {
        "upstream_rev": REV,
        "groups": GROUPS,
        "included": included,
        "overrides": overrides_map or {},
        "toride_only": toride_only or {},
        "excluded_duplicates": excluded or {},
    }


def rule(path, tool="tool", verdict="Relocatable", fix="move somewhere", note=None, group="shells"):
    return {"path": path, "tool": tool, "verdict": verdict, "fix": fix,
            "note": note, "group": group}


class PathCleaningTests(unittest.TestCase):
    def test_strips_home_prefix(self):
        self.assertEqual(gen.clean_path("$HOME/.bash_history"), ".bash_history")

    def test_rejects_multi_segment(self):
        with self.assertRaises(gen.GeneratorError):
            gen.clean_path("$HOME/.aws/config")

    def test_rejects_non_dot(self):
        with self.assertRaises(gen.GeneratorError):
            gen.clean_path("$HOME/go")

    def test_rejects_non_home_prefix(self):
        with self.assertRaises(gen.GeneratorError):
            gen.clean_path("~/.bash_history")

    def test_trailing_glob_preserved(self):
        self.assertEqual(gen.clean_path("$HOME/.zcompdump*"), ".zcompdump*")

    def test_bare_dot_glob_rejected(self):
        with self.assertRaises(gen.GeneratorError):
            gen.clean_path("$HOME/.*")

    def test_embedded_glob_rejected(self):
        for bad in ("$HOME/.a*b", "$HOME/.*abc", "$HOME/.a**"):
            with self.assertRaises(gen.GeneratorError, msg=bad):
                gen.clean_path(bad)


class ExtractionTests(unittest.TestCase):
    def test_fenced_export_extracted_and_normalized(self):
        help_text = 'Export it:\n\n```bash\nexport LEIN_HOME="$XDG_DATA_HOME"/lein\n```\n'
        fix, _note = gen.extract_fix_note(help_text)
        self.assertEqual(fix, 'LEIN_HOME="$XDG_DATA_HOME/lein"')

    def test_braced_export_normalized(self):
        fix, _ = gen.extract_fix_note('```bash\nexport BOTO_CONFIG="${XDG_CONFIG_HOME}/gcloud/boto"\n```')
        self.assertEqual(fix, 'BOTO_CONFIG="$XDG_CONFIG_HOME/gcloud/boto"')

    def test_unfenced_export_mid_text_extracted(self):
        # Regression: without re.MULTILINE the unfenced fallback never
        # matched an export line that is not at the very start of the text.
        help_text = 'Some prose first.\n\nexport UNFENCED_HOME="$XDG_DATA_HOME/unfenced"\nTrailing prose.\n'
        fix, _note = gen.extract_fix_note(help_text)
        self.assertEqual(fix, 'UNFENCED_HOME="$XDG_DATA_HOME/unfenced"')

    def test_move_to_prose_extracted(self):
        fix, _ = gen.extract_fix_note(
            "Supported by default.\n\nYou can move the directory to _$XDG_CONFIG_HOME/composer_.\n")
        self.assertEqual(fix, "move to $XDG_CONFIG_HOME/composer")

    def test_mkdir_note_extracted(self):
        _fix, note = gen.extract_fix_note('```bash\nexport X=1\nmkdir -p "$XDG_CONFIG_HOME/x"\n```')
        self.assertEqual(note, "create the directory first")

    def test_unsupported_synthesizes_keep(self):
        entry = {"name": "x", "path": "$HOME/.x", "movable": False,
                 "help": "Currently unsupported.\n\nRelevant issue: https://example.invalid/1",
                 "source_file": "x.json"}
        extracted = gen.extract_rule(entry)
        self.assertEqual(extracted["verdict"], "Keep")
        self.assertEqual(extracted["fix"], "currently unsupported; the path is fixed")


class BuildRulesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.programs = Path(self.tmp.name) / "programs"

    def build(self, programs, data):
        write_programs(self.programs, programs)
        by_path, _multi = gen.load_upstream(self.programs)
        return gen.build_rules(data, by_path)

    def test_duplicate_conflict_fails_loudly(self):
        programs = [("a.json", "a", [("$HOME/.dup", True, "```\nexport A=1\n```")]),
                    ("b.json", "b", [("$HOME/.dup", False, "Currently unsupported.")])]
        with self.assertRaises(gen.GeneratorError):
            self.build(programs, overrides([".other"], toride_only={".other": rule(".other")}))

    def test_duplicate_conflict_resolved_by_excluded_duplicates(self):
        programs = [("a.json", "a", [("$HOME/.dup", True, "```\nexport A=1\n```")]),
                    ("b.json", "b", [("$HOME/.dup", False, "Currently unsupported.")])]
        data = overrides([".dup"], overrides_map={".dup": {"group": "shells"}},
                         excluded={".dup": "a wins; b is a different tool"})
        rules = self.build(programs, data)
        self.assertEqual([r["path"] for r in rules], [".dup"])

    def test_duplicate_with_partial_override_fails_loudly(self):
        # Regression: agreeing duplicates with only a group override used
        # to silently pick entries[0] (alphabetical by source file).
        programs = [("b.json", "btool", [("$HOME/.dup", True, "```\nexport B=1\n```")]),
                    ("a.json", "atool", [("$HOME/.dup", True, "```\nexport A=1\n```")])]
        for partial in ({}, {"group": "shells"}, {"group": "shells", "tool": "curated"},
                        {"group": "shells", "fix": "curated=1"},
                        {"group": "shells", "tool": "curated", "fix": "F=1"},
                        {"tool": "curated", "fix": "F=1"},
                        {"group": "shells", "tool": "curated", "verdict": "Relocatable",
                         "fix": "F=1"}):
            with self.subTest(partial=partial), self.assertRaises(gen.GeneratorError) as ctx:
                self.build(programs, overrides([".dup"], overrides_map={".dup": partial} if partial else {}))
            # The error must name every missing rendered field, so a
            # partial override can never silently fall back to entries[0]
            # for verdict/note/group (B1).
            required = ("tool", "verdict", "fix", "note", "group")
            missing = [f for f in required if f not in partial]
            self.assertIn("missing override fields: " + ", ".join(missing),
                          str(ctx.exception))
            self.assertIn("a.json", str(ctx.exception))
            self.assertIn("b.json", str(ctx.exception))

    def test_duplicate_with_total_override_uses_curated_values(self):
        # Mirrors .helm in the committed overrides.json: a duplicate path
        # resolved by a total override (tool+fix+verdict+note+group).
        programs = [("b.json", "btool", [("$HOME/.dup", True, "```\nexport B=1\n```")]),
                    ("a.json", "atool", [("$HOME/.dup", True, "```\nexport A=1\n```")])]
        total = {"group": "shells", "tool": "curated", "verdict": "Relocatable",
                 "fix": "CURATED=1", "note": None}
        rules = self.build(programs, overrides([".dup"], overrides_map={".dup": total}))
        self.assertEqual(rules[0]["tool"], "curated")
        self.assertEqual(rules[0]["fix"], "CURATED=1")
        self.assertEqual(rules[0]["verdict"], "Relocatable")
    def test_override_verdict_wins_over_upstream(self):
        # Mirrors curated divergences: .zshenv stays Keep, .claude.json moves.
        programs = [("zsh.json", "zsh", [("$HOME/.zshenv", True, "```\nexport ZDOTDIR=1\n```")]),
                    ("claude.json", "Claude Code", [("$HOME/.claude.json", False, "Currently unsupported.")])]
        data = overrides([" .zshenv".strip(), ".claude.json"], overrides_map={
            ".zshenv": {"group": "shells", "verdict": "Keep", "fix": "it has to stay", "note": None},
            ".claude.json": {"group": "shells", "verdict": "Relocatable",
                             "fix": 'CLAUDE_CONFIG_DIR="$XDG_CONFIG_HOME/claude"', "note": None},
        })
        rules = {r["path"]: r for r in self.build(programs, data)}
        self.assertEqual(rules[".zshenv"]["verdict"], "Keep")
        self.assertEqual(rules[".claude.json"]["verdict"], "Relocatable")

    def test_toride_only_rule_included_without_upstream(self):
        data = overrides([".only"], toride_only={".only": {k: v for k, v in rule(".only").items() if k != "path"}})
        rules = self.build([], data)
        self.assertEqual([r["path"] for r in rules], [".only"])

    def test_included_missing_upstream_fails(self):
        with self.assertRaises(gen.GeneratorError):
            self.build([], overrides([".ghost"]))

    def test_duplicate_included_fails(self):
        with self.assertRaises(gen.GeneratorError):
            self.build([], overrides([".only", ".only"], toride_only={".only": {k: v for k, v in rule(".only").items() if k != "path"}}))

    def test_unknown_group_fails(self):
        with self.assertRaises(gen.GeneratorError):
            self.build([], overrides([".only"], toride_only={".only": {**{k: v for k, v in rule(".only").items() if k != "path"}, "group": "nope"}}))

    def test_empty_tool_or_fix_fails_validation(self):
        for bad in (rule(".x", tool=""), rule(".x", fix=""), rule("x"), rule(".a/b"), rule(".a*b")):
            with self.assertRaises(gen.GeneratorError, msg=str(bad)):
                gen.validate_rule(bad)

    def test_bare_dot_glob_rejected_by_validate_rule(self):
        with self.assertRaises(gen.GeneratorError):
            gen.validate_rule(rule(".*"))

    def test_keep_with_note_rejected(self):
        # keep() has no note slot; a non-None note would be silently lost.
        with self.assertRaises(gen.GeneratorError):
            gen.validate_rule(rule(".x", verdict="Keep", fix="the path is fixed",
                                   note="this note must not be dropped"))
        # None note remains valid for Keep.
        gen.validate_rule(rule(".x", verdict="Keep", fix="the path is fixed", note=None))


class EscapingTests(unittest.TestCase):
    def test_quote_and_backslash_escaped(self):
        self.assertEqual(gen.rust_escape('A="\\path"'), 'A=\\"\\\\path\\"')

    def test_tab_escaped(self):
        # B2: a literal tab must become the two-character Rust escape
        # \t. Rust's line continuation strips leading whitespace on the
        # next line, so a literal tab at a wrap break would be dropped;
        # the escape sequence is never stripped. No tabs exist in the
        # committed overrides, so committed output is unchanged.
        self.assertEqual(gen.rust_escape("a\tb"), r"a\tb")
        # A literal backslash followed by "t" stays distinct from a tab.
        self.assertEqual(gen.rust_escape(r"a\tb"), r"a\\tb")

    def test_newline_rejected(self):
        with self.assertRaises(gen.GeneratorError):
            gen.rust_escape("line1\nline2")


class RenderTests(unittest.TestCase):
    def test_short_relocate_is_single_line(self):
        lines = gen.render_rule(rule(".gitk", tool="git", fix="move to $XDG_CONFIG_HOME/git/gitk"))
        self.assertEqual(lines, ['    relocate(".gitk", "git", "move to $XDG_CONFIG_HOME/git/gitk", None),'])

    def test_long_relocate_is_expanded(self):
        lines = gen.render_rule(rule(".bash_history", tool="bash",
                                     fix='HISTFILE="$XDG_STATE_HOME/bash/history"',
                                     note="create the directory first"))
        self.assertEqual(lines[0], "    relocate(")
        self.assertIn('        Some("create the directory first"),', lines)
        self.assertEqual(lines[-1], "    ),")

    def test_very_long_note_wraps_without_exceeding_width(self):
        note = " ".join(["word"] * 40)
        lines = gen.render_rule(rule(".verylongpath", fix="move to $XDG_CONFIG_HOME/verylongpath", note=note))
        self.assertTrue(any(l.strip() == "Some(" for l in lines))
        for line in lines:
            self.assertLessEqual(len(line), 100, msg=line)

    def test_single_token_long_string_emitted_once_not_duplicated(self):
        # >100 chars, no spaces: cannot be wrapped at a space, so it must
        # be emitted verbatim exactly once (regression test for the
        # parts[0]/parts[-1] duplication when len(parts) == 1).
        token = "x" * 120
        self.assertGreater(len(token), 100)
        self.assertNotIn(" ", token)
        lines = gen._wrap_string_lines(8, token)
        joined = "\n".join(lines)
        self.assertEqual(joined.count(token), 1, msg=joined)
        self.assertEqual(lines, [f'        "{token}",'])
        # Also through render_rule, as a long single-token fix and note.
        rendered = "\n".join(gen.render_rule(rule(".longtoken", fix=token, note=token)))
        self.assertEqual(rendered.count(token), 2, msg=rendered)  # once in fix, once in note
        self.assertNotIn(token + " " + token, rendered)

    def _reconstruct_wrapped(self, lines):
        # Undo _wrap_string_lines(8, ...) the way Rust joins continuations:
        # each part loses its trailing " \\" / "\"," and parts rejoin with
        # the single separator space that preceded the backslash.
        self.assertGreater(len(lines), 1, msg=lines)
        parts = []
        for i, line in enumerate(lines):
            self.assertTrue(line.startswith(" " * 8 + '"') or line.startswith(" " * 9), msg=line)
            parts.append(line[9:-2])
        return " ".join(parts)

    def _reconstruct_rust(self, lines):
        # Reconstruct exactly as Rust evaluates \-continuations: the
        # backslash+newline is removed together with ALL leading
        # whitespace (" \t\r\n") on the next line; characters before the
        # backslash (separator space, or a tab folded onto the chunk)
        # are kept. lines[0] carries indent+quote (9 cols at indent 8);
        # later lines carry their continuation indent in the content,
        # which the lstrip removes just as Rust would.
        parts = []
        for idx, line in enumerate(lines):
            content = line[9:] if idx == 0 else line
            if idx < len(lines) - 1:
                self.assertTrue(content.endswith("\\"), msg=line)
                content = content[:-1]
            else:
                self.assertTrue(content.endswith('",'), msg=line)
                content = content[:-2]
            if idx > 0:
                content = content.lstrip(" \t\r\n")
            parts.append(content)
        return "".join(parts)

    def test_wrap_preserves_leading_spaces(self):
        rendered = "  leading spaces and then enough ordinary words to force the wrapper onto multiple lines here"
        lines = gen._wrap_string_lines(8, rendered)
        self.assertEqual(self._reconstruct_wrapped(lines), rendered)

    def test_wrap_preserves_trailing_spaces(self):
        rendered = "ordinary words to force wrapping onto multiple lines with a trailing run of spaces following them   "
        lines = gen._wrap_string_lines(8, rendered)
        self.assertEqual(self._reconstruct_wrapped(lines), rendered)

    def test_wrap_preserves_consecutive_spaces(self):
        rendered = "word  double   triple    quadruple and many more ordinary words to force wrapping across several lines for sure"
        lines = gen._wrap_string_lines(8, rendered)
        self.assertEqual(self._reconstruct_wrapped(lines), rendered)
        for line in lines:
            self.assertLessEqual(len(line), 100, msg=line)

    def test_wrap_preserves_mixed_spaces_through_render_rule(self):
        fix = "  FIX=1  and  many more ordinary words follow to make this string long enough to wrap over lines   "
        region = "\n".join(gen.render_rule(rule(".spaced", fix=fix)))
        # The fix argument is wrapped; every space must survive.
        self.assertIn("  FIX=1  and", region)
        self.assertIn("lines   ", region)

    def test_wrap_preserves_tab_at_break_rust_semantics(self):
        # B2 regression (direct _wrap_string_lines call): the break lands
        # in the " \t" run after 86 a's at indent 8. Rust strips all
        # leading whitespace after a continuation, so a chunk starting
        # with the tab would lose it (and a separator space would turn
        # it into a space). Reconstruction under real Rust semantics
        # (lstrip of " \t\r\n" after each continuation) must reproduce
        # the exact original string.
        rendered = "a" * 86 + " \t" + "b" * 20
        lines = gen._wrap_string_lines(8, rendered)
        self.assertEqual(self._reconstruct_rust(lines), rendered)
        for line in lines[1:]:
            self.assertNotIn(line[9:10], (" ", "\t"), msg=line)

    def test_wrap_preserves_tab_variants_rust_semantics(self):
        variants = [
            "a" * 86 + " \t" + "b" * 20,
            "a" * 80 + " \t " + "b" * 30 + " " + "c" * 30,
            "a" * 85 + "\t" + "b" * 20,
            "word " * 20 + "\t" + "more words follow here to wrap " * 3,
            "ordinary words to force wrapping and a tab\tinside plus trailing words   ",
        ]
        for rendered in variants:
            with self.subTest(rendered=rendered[:20]):
                lines = gen._wrap_string_lines(8, rendered)
                self.assertEqual(self._reconstruct_rust(lines), rendered)

    def test_wrap_tab_through_rust_escape_and_render_rule(self):
        raw = "a" * 86 + " \t" + "b" * 20
        rendered = gen.rust_escape(raw)
        self.assertEqual(rendered, "a" * 86 + " " + r"\t" + "b" * 20)
        lines = gen._wrap_string_lines(8, rendered)
        # Reconstructing the escaped text must be exact; compiled Rust
        # then interprets \t back to the original tab.
        self.assertEqual(self._reconstruct_rust(lines), rendered)
        # Through render_rule no literal tab reaches the output at all.
        region = "\n".join(gen.render_rule(rule(".tabbed", fix=raw)))
        self.assertNotIn("\t", region)
        self.assertIn(r"\t", region)

    def test_header_has_full_mit_notice_and_rev(self):
        region = gen.render_region([rule(".x")], GROUPS, REV)
        for needle in ("Copyright (c) 2022 b3nj5m1n",
                       "Permission is hereby granted, free of charge",
                       'THE SOFTWARE IS PROVIDED "AS IS"',
                       "https://github.com/b3nj5m1n/xdg-ninja",
                       REV,
                       "do not edit between the markers by hand",
                       gen.BEGIN_MARKER, gen.END_MARKER):
            self.assertIn(needle, region)
        # Full MIT permission notice (every line of MIT_TEXT), not just one
        # line, must be present in the generated region and in the
        # committed crates/toride-fs/src/home_audit.rs. Comment prefixes
        # ("    //") are stripped before comparing line by line.
        def uncommented_lines(text):
            result = []
            for line in text.splitlines():
                stripped = line.strip()
                if stripped.startswith("//"):
                    stripped = stripped[2:].strip()
                result.append(stripped)
            return result

        region_lines = uncommented_lines(region)
        committed_text = (REPO_ROOT / "crates/toride-fs/src/home_audit.rs").read_text(encoding="utf-8")
        committed_lines = uncommented_lines(committed_text)
        for mit_line in gen.MIT_TEXT.splitlines():
            needle = mit_line.strip()
            if needle:
                self.assertIn(needle, region_lines)
                self.assertIn(needle, committed_lines)
        # A few characteristic full sentences, verbatim.
        for sentence in (
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            "copies or substantial portions of the Software.",
            'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR',
            "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,",
            "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE",
            "AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER",
            "LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,",
            "OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE",
            "SOFTWARE.",
        ):
            self.assertIn(sentence, committed_lines)


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.programs = write_programs(self.root / "programs", [
            ("a.json", "atool", [("$HOME/.alpha", True, '```bash\nexport ALPHA_HOME="$XDG_DATA_HOME"/alpha\n```'),
                                  ("$HOME/.beta", True, "```bash\nexport BETA_HOME=1\n```"),
                                  ("$HOME/.sub/dir", True, "```bash\nexport SUB=1\n```"),
                                  ("$HOME/.gamma", False, "Currently unsupported.")]),
        ])
        self.data = overrides([".alpha"], overrides_map={".alpha": {"group": "shells"}})
        self.overrides_path = self.root / "overrides.json"
        self.overrides_path.write_text(json.dumps(self.data), encoding="utf-8")
        self.target = self.root / "home_audit.rs"
        self.target.write_text(
            "pub static RULES: &[Rule] = &[\n"
            f"    {gen.BEGIN_MARKER}\n    // stale\n    {gen.END_MARKER}\n];\n",
            encoding="utf-8")

    def run_cli(self, *extra):
        return subprocess.run(
            [sys.executable, str(SCRIPT), "--programs-dir", str(self.programs),
             "--overrides", str(self.overrides_path), "--target", str(self.target), *extra],
            capture_output=True, text=True)

    def test_write_then_check_passes(self):
        self.assertEqual(self.run_cli("--write").returncode, 0)
        text = self.target.read_text(encoding="utf-8")
        self.assertIn('.alpha', text)
        self.assertNotIn("// stale", text)
        self.assertEqual(self.run_cli("--check").returncode, 0)

    def test_check_detects_drift_with_diff(self):
        self.assertEqual(self.run_cli("--write").returncode, 0)
        text = self.target.read_text(encoding="utf-8")
        self.target.write_text(text.replace("atool", "tampered"), encoding="utf-8")
        result = self.run_cli("--check")
        self.assertEqual(result.returncode, 1)
        self.assertIn("tampered", result.stdout)
        self.assertIn("atool", result.stdout)

    def test_stdout_prints_region(self):
        result = self.run_cli("--stdout")
        self.assertEqual(result.returncode, 0)
        self.assertIn(gen.BEGIN_MARKER, result.stdout)
        self.assertIn('.alpha', result.stdout)

    def test_candidates_lists_only_clean_unincluded(self):
        result = self.run_cli("--candidates")
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertIn(".beta", result.stdout)
        self.assertNotIn(".alpha", result.stdout)   # already included
        self.assertNotIn(".sub", result.stdout)     # multi-segment
        self.assertNotIn(".gamma", result.stdout)   # unsupported

    def test_missing_target_is_clean_error_for_check_and_write(self):
        missing = self.root / "does-not-exist.rs"
        self.assertFalse(missing.exists())
        for mode in ("--check", "--write"):
            result = subprocess.run(
                [sys.executable, str(SCRIPT), "--programs-dir", str(self.programs),
                 "--overrides", str(self.overrides_path), "--target", str(missing), mode],
                capture_output=True, text=True)
            self.assertEqual(result.returncode, 2, msg=f"{mode}: {result.stdout} {result.stderr}")
            self.assertIn("generate_rules.py: error:", result.stderr)
            self.assertIn("cannot read target", result.stderr)
            self.assertNotIn("Traceback", result.stderr)

    def test_missing_programs_dir_is_an_error(self):
        result = subprocess.run([sys.executable, str(SCRIPT), "--overrides", str(self.overrides_path)],
                                capture_output=True, text=True,
                                env={"PATH": "/usr/bin:/bin"})
        self.assertNotEqual(result.returncode, 0)


class CommittedFileTests(unittest.TestCase):
    def test_committed_overrides_are_total_for_upstream_rules(self):
        # Pins the invariant that makes the re.MULTILINE unfenced-export
        # fallback (and duplicate handling) drift-free for the committed
        # RULES: every included upstream path carries a total override,
        # so extracted tool/verdict/fix/note values are always replaced
        # before emission.
        data = gen.load_overrides(Path(__file__).resolve().parent / "overrides.json")
        toride_only = set(data.get("toride_only", {}))
        for path in data["included"]:
            if path in toride_only:
                continue
            override = data.get("overrides", {}).get(path, {})
            for field in ("tool", "verdict", "fix", "note", "group"):
                self.assertIn(field, override, msg=f"{path} override missing {field}")

    def test_committed_home_audit_matches_generator_inputs(self):
        data = gen.load_overrides(Path(__file__).resolve().parent / "overrides.json")
        text = (REPO_ROOT / "crates/toride-fs/src/home_audit.rs").read_text(encoding="utf-8")
        self.assertIn(gen.BEGIN_MARKER, text)
        self.assertIn(gen.END_MARKER, text)
        self.assertIn("Copyright (c) 2022 b3nj5m1n", text)
        self.assertIn("Permission is hereby granted, free of charge", text)
        self.assertIn(data["upstream_rev"], text)
        _before, region, _after = gen.split_region(text)
        # Every rule's first rendered line (expanded or single) carries its path.
        found = []
        lines = region.splitlines()
        for i, line in enumerate(lines):
            s = line.strip()
            if s.startswith(("relocate(", "keep(")):
                if '"' in s:
                    found.append(s.split('"')[1])
                else:
                    found.append(lines[i + 1].strip().split('"')[1])
        self.assertEqual(found, data["included"])
        self.assertGreaterEqual(len(found), 104)
        self.assertEqual(len(set(found)), len(found))
        for path in found:
            self.assertTrue(path.startswith("."), path)
            self.assertNotIn("/", path)


if __name__ == "__main__":
    unittest.main()
