//! Convert local config-file, environment and home-directory reads into UI
//! presentation types.
//!
//! This is the ONLY module that knows how to read the toride config file,
//! the process environment and the home directory for the Settings section:
//! mirroring `toride_harden_convert`'s role as the single boundary between
//! source and presentation. Every function degrades gracefully: an
//! unreadable config file, a missing env var, a malformed `key = value` row
//! or an unreadable home directory is logged and substituted with a
//! placeholder / `None`, never propagated (the read-only section must never
//! crash the TUI).
//!
//! The config crate (`crate::config`) is currently a stub with no loader, so
//! the config path is resolved through [`toride_fs::xdg`] and the file is
//! parsed line-by-line as `key = value` (with `#`/`;` comments and `[section]`
//! headers tolerated). When the config crate grows a real loader it can be
//! swapped in here without touching the data collector or the screen.

use std::path::Path;

use crate::ui::screens::settings::{HomeEntry, SettingsConfig, SettingsHome, SettingsRuntime};

/// Read the config file, the environment and the home directory off the
/// calling (blocking) thread and build a populated
/// [`SettingsDataBundle`](crate::settings_data::SettingsDataBundle).
///
/// This is the entry point invoked inside `spawn_blocking` by
/// `collect_real_settings`.
/// Every probe degrades independently: an absent config file →
/// `config.exists = false`, `raw_keys` empty; a missing env var → `None`; an
/// unreadable home directory → a HOME block that says so.
/// Availability stays `true` whenever the task body ran (only a panic flips it
/// to `false`, handled by the outer spawn in `start()`).
#[must_use]
pub fn collect_local() -> crate::settings_data::SettingsDataBundle {
    let config = convert_config();
    let runtime = convert_runtime();
    let home = convert_home();

    crate::settings_data::SettingsDataBundle {
        // The task body ran without panicking → available. The config-file
        // presence only gates the CONFIG block, not availability, so a host
        // with no config file still shows the runtime + theme list.
        available: true,
        config,
        runtime,
        home,
        unavailable_reason: None,
    }
}

/// Empty [`SettingsConfig`] for the pre-first-poll / degraded bundle.
#[must_use]
pub fn empty_config() -> SettingsConfig {
    SettingsConfig {
        path: String::new(),
        exists: false,
        active_theme_name: None,
        log_level: None,
        raw_keys: Vec::new(),
    }
}

/// Empty [`SettingsRuntime`] for the pre-first-poll / degraded bundle.
#[must_use]
pub fn empty_runtime() -> SettingsRuntime {
    SettingsRuntime {
        rust_log: None,
        data_dir: None,
        config_dir: None,
        log_path: None,
        shell: None,
        term: None,
    }
}

/// Empty [`SettingsHome`] for the pre-first-poll / degraded bundle.
#[must_use]
pub fn empty_home() -> SettingsHome {
    SettingsHome::default()
}

/// Resolve the toride config file path and parse its `key = value` rows.
///
/// The path is `<config_dir>/toride/config.toml` when the config directory
/// resolves (`XDG_CONFIG_HOME` when set, else the platform's config dir); if
/// no config directory resolves (unusual but possible), the path is the
/// literal `(no config dir)` placeholder and `exists = false`. The file is read
/// best-effort: a missing or unreadable file yields `exists = false` + empty
/// `raw_keys`. Known keys (`theme`, `log_level`) are surfaced as dedicated
/// typed fields in addition to the raw rows; every other `key = value` row is
/// preserved verbatim so the operator sees the full on-disk state.
pub fn convert_config() -> SettingsConfig {
    let path = if let Some(d) = toride_fs::xdg::config_dir() {
        d.join("toride").join("config.toml")
    } else {
        tracing::debug!("settings: the config directory did not resolve");
        return empty_config_with_path("(no config dir)".to_string());
    };

    let path_str = path.display().to_string();
    let contents = match std::fs::read_to_string(&path) {
        Ok(c) => c,
        Err(e) => {
            // Missing file is the COMMON case on a fresh install: debug, not
            // warn. Anything else (permission denied, IO error) is warn.
            if e.kind() == std::io::ErrorKind::NotFound {
                tracing::debug!("settings: no config file at {path_str} (using defaults)");
            } else {
                tracing::warn!("settings: could not read config {path_str}: {e}");
            }
            return SettingsConfig {
                path: path_str,
                exists: false,
                active_theme_name: None,
                log_level: None,
                raw_keys: Vec::new(),
            };
        }
    };

    let raw_keys = parse_kv_rows(&contents);
    let active_theme_name = lookup(&raw_keys, "theme").map(strip_quotes);
    let log_level = lookup(&raw_keys, "log_level")
        .or_else(|| lookup(&raw_keys, "log-level"))
        .map(strip_quotes);

    SettingsConfig {
        path: path_str,
        exists: true,
        active_theme_name,
        log_level,
        raw_keys,
    }
}

/// Snapshot the runtime environment for the RUNTIME block.
///
/// Reads `RUST_LOG`, the standard toride data/config dirs, the log file path,
/// `$SHELL`, and `$TERM`. Every lookup is independent; a missing value yields
/// `None` for its slot rather than aborting the block. The log path is the
/// same resolution the About screen and `main.rs` use (`$TORIDE_LOG_FILE`,
/// else the cache directory), so the two screens never disagree with the
/// file tracing actually writes.
pub fn convert_runtime() -> SettingsRuntime {
    let rust_log = env("RUST_LOG");
    let data_dir = toride_fs::xdg::data_dir().map(|d| d.join("toride").display().to_string());
    let config_dir = toride_fs::xdg::config_dir().map(|d| d.join("toride").display().to_string());
    let log_path = crate::about_convert::log_file_path().map(|p| p.display().to_string());
    let shell = env("SHELL");
    let term = env("TERM");

    SettingsRuntime {
        rust_log,
        data_dir,
        config_dir,
        log_path,
        shell,
        term,
    }
}

/// Audit the home directory for the HOME block.
///
/// One read of the directory's own entries; every dot-entry is classified
/// against toride-fs's rules table. A home directory that cannot be resolved
/// or read leaves the block with the reason instead of a list.
#[must_use]
pub fn convert_home() -> SettingsHome {
    let Some(home) = dirs::home_dir() else {
        tracing::debug!("settings: the home directory is unknown");
        return unavailable_home("the home directory is unknown");
    };
    match toride_fs::home_audit::audit(&home) {
        Ok(report) => from_report(&report),
        Err(e) => {
            tracing::debug!("settings: could not audit {}: {e}", home.display());
            unavailable_home(&format!("{} could not be read", home.display()))
        }
    }
}

/// Build the HOME block from one audit.
#[must_use]
fn from_report(report: &toride_fs::home_audit::Report) -> SettingsHome {
    SettingsHome {
        home: Some(report.home.display().to_string()),
        xdg_roots: xdg_roots(&report.home),
        relocatable: report.relocatable().filter_map(home_entry).collect(),
        fixed: report.fixed().filter_map(home_entry).collect(),
        unknown: report.unknown().map(|entry| entry.name.clone()).collect(),
        unavailable_reason: None,
    }
}

/// One classified entry as the HOME block shows it; `None` without its rule.
fn home_entry(entry: &toride_fs::home_audit::Entry) -> Option<HomeEntry> {
    let rule = entry.rule?;
    Some(HomeEntry {
        name: entry.name.clone(),
        is_dir: entry.kind == toride_fs::home_audit::EntryKind::Dir,
        tool: rule.tool,
        fix: rule.fix.to_string(),
        note: rule.note.map(str::to_string),
    })
}

/// The four XDG roots, spelled with `~` under `home`: the `$XDG_*` names in
/// the entries' settings resolve to these.
fn xdg_roots(home: &Path) -> String {
    [
        ("config", toride_fs::xdg::xdg_config_home()),
        ("data", toride_fs::xdg::xdg_data_home()),
        ("state", toride_fs::xdg::xdg_state_home()),
        ("cache", toride_fs::xdg::xdg_cache_home()),
    ]
    .into_iter()
    .filter_map(|(name, root)| root.map(|root| format!("{name} {}", abbreviate(&root, home))))
    .collect::<Vec<_>>()
    .join(" · ")
}

/// [`abbreviate_home`]'s spelling, against an explicit home directory.
fn abbreviate(path: &Path, home: &Path) -> String {
    match path.strip_prefix(home) {
        Ok(rest) if rest.as_os_str().is_empty() => "~".to_string(),
        Ok(rest) => format!("~/{}", rest.display()),
        Err(_) => path.display().to_string(),
    }
}

/// A HOME block that says why it carries no list.
fn unavailable_home(reason: &str) -> SettingsHome {
    SettingsHome {
        unavailable_reason: Some(reason.to_string()),
        ..SettingsHome::default()
    }
}

// ── Helpers ─────────────────────────────────────────────────────────────────

/// Read an environment variable, returning `None` (debug-logged) when absent
/// or invalid UTF-8. Never panics.
fn env(name: &str) -> Option<String> {
    match std::env::var(name) {
        Ok(v) if !v.is_empty() => Some(v),
        Ok(_) => None,
        Err(e) => {
            tracing::debug!("settings: env {name} unset ({e})");
            None
        }
    }
}

/// Parse `key = value` rows out of raw config text, tolerating comments and
/// section headers. Malformed lines are skipped (debug-logged): never panic.
///
/// - Lines starting with `#` or `;` are comments.
/// - `[section]` headers are skipped (the section name is not folded into the
///   key: the config schema today is flat; a future structured loader can
///   replace this).
/// - A line without `=` is skipped.
/// - Empty keys (e.g. `= value`) are skipped as malformed.
pub fn parse_kv_rows(contents: &str) -> Vec<(String, String)> {
    let mut rows = Vec::new();
    for (lineno, raw) in contents.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            // Section header: skip (flat schema today).
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            tracing::debug!(
                "settings: config line {} is not key=value: {raw:?}",
                lineno + 1
            );
            continue;
        };
        let key = key.trim();
        if key.is_empty() {
            tracing::warn!(
                "settings: config line {} has empty key: {raw:?}",
                lineno + 1
            );
            continue;
        }
        rows.push((key.to_string(), value.trim().to_string()));
    }
    rows
}

/// Case-insensitive value lookup for a key in the parsed rows.
fn lookup(rows: &[(String, String)], key: &str) -> Option<String> {
    rows.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.clone())
}

/// Strip a single layer of surrounding double-quotes from a value, so
/// `theme = "Charm"` parses to `Charm`. Single-quotes and unmatched quotes are
/// left untouched (the raw row preserves the original).
fn strip_quotes(s: String) -> String {
    let len = s.len();
    if len >= 2 && s.starts_with('"') && s.ends_with('"') {
        s[1..len - 1].to_string()
    } else {
        s
    }
}

/// [`empty_config`] but carrying a concrete path string (used when no config
/// directory resolves: the panel then shows why the path is blank).
fn empty_config_with_path(path: String) -> SettingsConfig {
    SettingsConfig {
        path,
        exists: false,
        active_theme_name: None,
        log_level: None,
        raw_keys: Vec::new(),
    }
}

// ── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_config_is_zeroed() {
        let c = empty_config();
        assert_eq!(c.path, "");
        assert!(!c.exists);
        assert!(c.active_theme_name.is_none());
        assert!(c.log_level.is_none());
        assert_eq!(
            c.raw_keys,
            [] as [(std::string::String, std::string::String); 0]
        );
    }

    #[test]
    fn empty_runtime_is_zeroed() {
        let r = empty_runtime();
        assert!(r.rust_log.is_none());
        assert!(r.data_dir.is_none());
        assert!(r.shell.is_none());
    }

    #[test]
    fn empty_home_is_unaudited_without_a_reason() {
        let h = empty_home();
        assert!(h.home.is_none());
        assert!(h.unavailable_reason.is_none());
        assert!(h.relocatable.is_empty());
    }

    #[test]
    fn parse_kv_rows_basic() {
        let rows = parse_kv_rows("theme = Charm\nlog_level = debug\n");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0], ("theme".to_string(), "Charm".to_string()));
        assert_eq!(rows[1], ("log_level".to_string(), "debug".to_string()));
    }

    #[test]
    fn parse_kv_rows_skips_comments_and_blanks() {
        let txt = "# a comment\n\ntheme = Charm\n; semi comment\nlog = info\n";
        let rows = parse_kv_rows(txt);
        assert_eq!(rows.len(), 2);
    }

    #[test]
    fn parse_kv_rows_skips_section_headers() {
        let rows = parse_kv_rows("[ui]\ntheme = Charm\n");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, "theme");
    }

    #[test]
    fn parse_kv_rows_skips_malformed_lines() {
        let rows = parse_kv_rows("just a line\ntheme = Charm\n= novalue\n");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, "theme");
    }

    #[test]
    fn parse_kv_rows_preserves_quoted_values_verbatim() {
        // Quoting is preserved in raw_keys; the dedicated typed lookup strips
        // quotes, but the raw row shows exactly what is on disk.
        let rows = parse_kv_rows("theme = \"Charm\"\n");
        assert_eq!(rows[0].1, "\"Charm\"");
    }

    #[test]
    fn lookup_is_case_insensitive() {
        let rows = vec![("Theme".to_string(), "Charm".to_string())];
        assert_eq!(lookup(&rows, "theme").as_deref(), Some("Charm"));
        assert_eq!(lookup(&rows, "THEME").as_deref(), Some("Charm"));
        assert!(lookup(&rows, "missing").is_none());
    }

    #[test]
    fn strip_quotes_removes_surrounding_double_quotes() {
        assert_eq!(strip_quotes("\"Charm\"".into()), "Charm");
        assert_eq!(strip_quotes("Charm".into()), "Charm");
        assert_eq!(strip_quotes("\"unmatched".into()), "\"unmatched");
    }

    #[test]
    fn collect_local_returns_available_bundle() {
        // collect_local reads live env/dirs (XDG_*, HOME); hold the shared
        // crate env lock so sibling HOME/XDG mutators cannot flip them.
        let _env = crate::test_env::lock_blocking();
        // collect_local always returns available == true (the task body ran).
        // Config-file presence only gates the CONFIG block.
        let b = collect_local();
        assert!(b.available);
        assert!(b.unavailable_reason.is_none());
    }

    #[test]
    fn convert_config_path_is_nonempty_on_any_host() {
        let _env = crate::test_env::lock_blocking();
        // Either a real config dir resolved (concrete path) or none did and
        // convert_config surfaced the "(no config dir)" placeholder. Either
        // way the path string must not be blank.
        let c = convert_config();
        assert!(!c.path.is_empty(), "config path must not be blank: {c:?}");
    }

    #[test]
    fn convert_runtime_does_not_panic() {
        let _env = crate::test_env::lock_blocking();
        // Smokes the env/dir reads; values are host-dependent so just assert no
        // panic and the block is well-formed.
        let _r = convert_runtime();
    }

    // ── HOME block ────────────────────────────────────────────────────────────

    fn names(entries: &[HomeEntry]) -> Vec<&str> {
        entries.iter().map(|entry| entry.name.as_str()).collect()
    }

    #[test]
    fn from_report_splits_entries_by_verdict() {
        let dir = tempfile::tempdir().expect("temp dir creation should succeed");
        for name in [".gitconfig", ".ssh", ".mystery"] {
            std::fs::write(dir.path().join(name), "x").expect("file creation should succeed");
        }
        std::fs::create_dir(dir.path().join(".cargo")).expect("dir creation should succeed");
        let report = toride_fs::home_audit::audit(dir.path()).expect("a readable home audits");

        let home = from_report(&report);

        assert_eq!(
            home.home.as_deref(),
            dir.path().to_str(),
            "the audited directory is named"
        );
        assert!(home.unavailable_reason.is_none());
        assert_eq!(names(&home.relocatable), [".cargo", ".gitconfig"]);
        assert_eq!(names(&home.fixed), [".ssh"]);
        assert_eq!(home.unknown, [".mystery"]);
        assert!(home.relocatable[0].is_dir, ".cargo is a directory");
        assert!(!home.relocatable[1].is_dir, ".gitconfig is a file");
        assert_eq!(
            home.relocatable[1].fix, "move to $XDG_CONFIG_HOME/git/config",
            "a relocatable entry carries its setting"
        );
        assert_eq!(
            home.fixed[0].fix, "assumed by every ssh client and daemon",
            "a fixed entry carries its reason"
        );
    }

    #[test]
    fn from_report_keeps_a_rules_note() {
        let dir = tempfile::tempdir().expect("temp dir creation should succeed");
        std::fs::write(dir.path().join(".python_history"), "x")
            .expect("file creation should succeed");
        let report = toride_fs::home_audit::audit(dir.path()).expect("a readable home audits");

        let home = from_report(&report);

        assert_eq!(names(&home.relocatable), [".python_history"]);
        assert_eq!(
            home.relocatable[0].note.as_deref(),
            Some("Python 3.13 or later; the directory must exist")
        );
    }

    #[test]
    fn collect_local_carries_a_home_audit_or_its_reason() {
        let _env = crate::test_env::lock_blocking();
        let b = collect_local();
        assert!(
            b.home.home.is_some() || b.home.unavailable_reason.is_some(),
            "the HOME block is populated either way: {:?}",
            b.home
        );
    }

    #[test]
    fn abbreviate_spells_the_home_directory_as_a_tilde() {
        let home = Path::new("/home/user");
        assert_eq!(abbreviate(Path::new("/home/user"), home), "~");
        assert_eq!(
            abbreviate(Path::new("/home/user/.config"), home),
            "~/.config"
        );
        assert_eq!(abbreviate(Path::new("/etc"), home), "/etc");
        assert_eq!(
            abbreviate(Path::new("/home/username"), home),
            "/home/username",
            "a shared prefix is not the home directory"
        );
    }
}
