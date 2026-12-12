//! Path expansion utilities.
//!
//! Handles tilde (`~`), literal `$HOME` and XDG base-directory variable
//! expansion for file paths. Used when resolving user-provided path strings
//! like `~/config` or `$XDG_CONFIG_HOME/git/config`.

use std::path::PathBuf;

use dirs;

/// Expand a leading `~` in a path string to the current user's home directory.
///
/// Only two forms expand: a bare `~` and a `~/` prefix, both to the current
/// user's home directory. Every other tilde-prefixed string (`~user`,
/// `~user/dir`) is returned unchanged: resolving another user's home would
/// require reading `/etc/passwd`, which this function does not do. Paths
/// without a leading `~` are returned unchanged.
///
/// # Examples
///
/// ```ignore
/// use toride_fs::expand_tilde;
///
/// assert!(expand_tilde("~").starts_with("/home/"));
/// assert_eq!(expand_tilde("/etc/config"), std::path::PathBuf::from("/etc/config"));
/// assert_eq!(expand_tilde("~root"), std::path::PathBuf::from("~root"));
/// ```
pub fn expand_tilde(path: &str) -> PathBuf {
    if path == "~" {
        return home_dir();
    }

    if let Some(rest) = path.strip_prefix("~/") {
        return home_dir().join(rest);
    }

    PathBuf::from(path)
}

/// Expand a path string with tilde, `$HOME` and XDG base-directory support.
///
/// First performs tilde expansion via [`expand_tilde`]. Then a single-pass
/// lexical scan expands `$HOME` (or `${HOME}`) with the value of the
/// `HOME` environment variable when it is set and non-empty, and the four
/// XDG variables (`$XDG_CONFIG_HOME`, `$XDG_DATA_HOME`, `$XDG_CACHE_HOME`,
/// `$XDG_STATE_HOME`, brace forms included) with what they denote under
/// the specification: the variable when it is set to an absolute path,
/// otherwise its default under the home directory. An XDG variable
/// therefore always resolves (when a home directory exists), unlike
/// `$HOME`, which passes through untouched when unset or empty: substituting
/// an empty `HOME` would turn `$HOME/.bashrc` into `/.bashrc` at the
/// filesystem root. Every other `$VAR` and `${VAR}` form passes through
/// untouched, including long names that merely start with a known variable
/// (`$HOMEBREW_PREFIX`, `$HOME_DIR`, `$XDG_CONFIG_HOME_EXTRA` are different
/// variables). Substituted values are never rescanned, so a `HOME` value
/// containing a literal `$XDG_CONFIG_HOME` is not double-expanded.
///
/// # Examples
///
/// ```ignore
/// use toride_fs::expand_path;
///
/// let resolved = expand_path("$HOME/.config/toride");
/// assert!(resolved.to_string_lossy().contains("/home/"));
/// assert_eq!(
///     expand_path("$XDG_CONFIG_HOME/git/config"),
///     toride_fs::xdg::xdg_config_home().unwrap().join("git/config")
/// );
/// ```
pub fn expand_path(path: &str) -> PathBuf {
    expand_path_with(path, &lookup_env_var)
}

/// Resolve a known expansion variable from the process environment.
///
/// `HOME` resolves only when set to a non-empty value; the XDG variables
/// resolve through [`crate::xdg`] (absolute variable, else home default).
/// Every other name resolves to `None` and passes through untouched.
fn lookup_env_var(name: &str) -> Option<String> {
    match name {
        "HOME" => std::env::var_os("HOME")
            .filter(|value| !value.is_empty())
            .map(|value| value.to_string_lossy().into_owned()),
        "XDG_CONFIG_HOME" => {
            crate::xdg::xdg_config_home().map(|root| root.to_string_lossy().into_owned())
        }
        "XDG_DATA_HOME" => {
            crate::xdg::xdg_data_home().map(|root| root.to_string_lossy().into_owned())
        }
        "XDG_CACHE_HOME" => {
            crate::xdg::xdg_cache_home().map(|root| root.to_string_lossy().into_owned())
        }
        "XDG_STATE_HOME" => {
            crate::xdg::xdg_state_home().map(|root| root.to_string_lossy().into_owned())
        }
        _ => None,
    }
}

/// Expand variables in `path` (after tilde expansion) using `lookup`.
///
/// Testable inner helper: `lookup` maps a variable name to its replacement,
/// or `None` to leave the reference untouched.
fn expand_path_with<F>(path: &str, lookup: &F) -> PathBuf
where
    F: Fn(&str) -> Option<String>,
{
    let expanded = expand_tilde(path).to_string_lossy().into_owned();
    PathBuf::from(expand_variables_with(&expanded, lookup))
}

fn is_identifier_start(ch: char) -> bool {
    ch.is_ascii_alphabetic() || ch == '_'
}

fn is_identifier_continue(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

fn is_valid_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(is_identifier_start) && chars.all(is_identifier_continue)
}

/// Single-pass variable expansion over `input`.
///
/// Recognizes `${NAME}` and unbraced `$NAME` where `NAME` is the maximal
/// `[A-Za-z0-9_]*` run after a leading `[A-Za-z_]`. Because the whole
/// identifier is consumed (and inserted values are never rescanned),
/// `$HOMEBREW_PREFIX` cannot be corrupted into a `$HOME` substitution.
/// Unknown names -- and malformed references such as `$`, `$1`, `${}` or
/// an unclosed `${NAME` -- pass through verbatim.
fn expand_variables_with<F>(input: &str, lookup: &F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    let mut out = String::with_capacity(input.len());
    let mut index = 0;
    while index < input.len() {
        let ch = input[index..].chars().next().unwrap_or('\0');
        if ch != '$' {
            out.push(ch);
            index += ch.len_utf8();
            continue;
        }
        let rest = &input[index + 1..];
        if let Some(braced) = rest.strip_prefix('{') {
            if let Some(end) = braced.find('}') {
                let name = &braced[..end];
                let total = 2 + end + 1;
                if is_valid_identifier(name)
                    && let Some(value) = lookup(name)
                {
                    out.push_str(&value);
                    index += total;
                    continue;
                }
                out.push_str(&input[index..index + total]);
                index += total;
                continue;
            }
            out.push('$');
            index += 1;
            continue;
        }
        let mut end = 0;
        for (offset, ch) in rest.char_indices() {
            if is_identifier_continue(ch) {
                end = offset + ch.len_utf8();
            } else {
                break;
            }
        }
        let name = &rest[..end];
        if is_valid_identifier(name) {
            match lookup(name) {
                Some(value) => out.push_str(&value),
                None => out.push_str(&input[index..index + 1 + end]),
            }
            index += 1 + end;
        } else {
            out.push('$');
            index += 1;
        }
    }
    out
}

/// Returns the current user's home directory.
///
/// Uses the `dirs` crate, which respects platform conventions (e.g. `$HOME`
/// on Unix, `USERPROFILE` on Windows). If the home directory cannot be
/// determined at all, falls back to the current directory (`.`) so callers
/// still get a usable relative path. No Unix-specific path (such as `/root`)
/// is invented.
fn home_dir() -> PathBuf {
    dirs::home_dir().unwrap_or_else(|| PathBuf::from("."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_env::EnvGuard;
    use std::ffi::OsStr;

    fn fake_lookup(name: &str) -> Option<String> {
        match name {
            "HOME" => Some("/home/user".to_string()),
            "XDG_CONFIG_HOME" => Some("/home/user/.config".to_string()),
            "XDG_DATA_HOME" => Some("/home/user/.local/share".to_string()),
            _ => None,
        }
    }

    #[test]
    fn expand_tilde_bare_returns_home_dir() {
        let _env = EnvGuard::new(&[]);
        let result = expand_tilde("~");
        let home = dirs::home_dir().expect("home directory should be available");
        assert_eq!(result, home);
    }

    #[test]
    fn expand_tilde_bare_ends_with_home_dir_name() {
        let _env = EnvGuard::new(&[]);
        let result = expand_tilde("~");
        let home = dirs::home_dir().expect("home directory should be available");
        let home_name = home.file_name().expect("home dir should have a file name");
        assert!(result.ends_with(home_name));
    }

    #[test]
    fn expand_tilde_with_subpath_starts_with_home_and_ends_with_subpath() {
        let _env = EnvGuard::new(&[]);
        let result = expand_tilde("~/foo/bar");
        let home = dirs::home_dir().expect("home directory should be available");
        assert!(result.starts_with(&home));
        assert!(result.ends_with("foo/bar"));
        // The path should be home + foo/bar
        assert_eq!(result, home.join("foo/bar"));
    }

    #[test]
    fn expand_tilde_absolute_path_unchanged() {
        let result = expand_tilde("/absolute/path");
        assert_eq!(result, PathBuf::from("/absolute/path"));
    }

    #[test]
    fn expand_tilde_relative_path_unchanged() {
        let result = expand_tilde("relative/path");
        assert_eq!(result, PathBuf::from("relative/path"));
    }

    #[test]
    fn expand_tilde_user_prefix_returns_as_is() {
        // ~user patterns that cannot be resolved are returned unchanged
        let result = expand_tilde("~someuser");
        assert_eq!(result, PathBuf::from("~someuser"));
    }

    #[test]
    fn expand_path_home_env_var() {
        let _env = EnvGuard::new(&[]);
        let home = std::env::var("HOME").expect("HOME env var should be set");
        let result = expand_path("$HOME/test");
        assert_eq!(result, PathBuf::from(format!("{home}/test")));
    }

    #[test]
    fn expand_path_no_vars_returns_unchanged() {
        let result = expand_path("/no/vars");
        assert_eq!(result, PathBuf::from("/no/vars"));
    }

    #[test]
    fn expand_path_tilde_and_home_var() {
        let _env = EnvGuard::new(&[]);
        // ~/foo does not contain $HOME literally, so only tilde expansion applies
        let result = expand_path("~/foo");
        let home = dirs::home_dir().expect("home directory should be available");
        assert_eq!(result, home.join("foo"));
    }

    #[test]
    fn expand_path_braced_home_env_var() {
        let _env = EnvGuard::new(&[]);
        let home = std::env::var("HOME").expect("HOME env var should be set");
        assert_eq!(
            expand_path("${HOME}/test"),
            PathBuf::from(format!("{home}/test"))
        );
    }

    #[test]
    fn expand_path_resolves_every_xdg_variable_in_both_forms() {
        let _env = EnvGuard::new(&[]);
        for (name, root) in [
            ("XDG_CONFIG_HOME", crate::xdg::xdg_config_home()),
            ("XDG_DATA_HOME", crate::xdg::xdg_data_home()),
            ("XDG_CACHE_HOME", crate::xdg::xdg_cache_home()),
            ("XDG_STATE_HOME", crate::xdg::xdg_state_home()),
        ] {
            let root = root.expect("a resolvable home gives every XDG root");
            assert_eq!(expand_path(&format!("${name}/tool")), root.join("tool"));
            assert_eq!(expand_path(&format!("${{{name}}}/tool")), root.join("tool"));
        }
    }

    #[test]
    fn expand_path_resolves_an_unset_xdg_variable_to_its_default() {
        let _env = EnvGuard::new(&[]);
        if std::env::var_os("XDG_CONFIG_HOME").is_some() {
            return;
        }
        let home = dirs::home_dir().expect("home directory should be available");
        assert_eq!(
            expand_path("$XDG_CONFIG_HOME/git/config"),
            home.join(".config").join("git").join("config")
        );
    }

    #[test]
    fn expand_path_leaves_other_variables_untouched() {
        let result = expand_path("$TORIDE_FS_NO_SUCH_VARIABLE/test");
        assert_eq!(result, PathBuf::from("$TORIDE_FS_NO_SUCH_VARIABLE/test"));
    }

    #[test]
    fn expand_variables_with_replaces_braced_and_bare_forms() {
        let lookup = |name: &str| (name == "NAME").then(|| "/value".to_string());
        assert_eq!(
            expand_variables_with("${NAME}/a $NAME/b", &lookup),
            "/value/a /value/b"
        );
        // A braced reference followed immediately by identifier characters
        // still expands: the brace delimits the name.
        assert_eq!(
            expand_variables_with("${NAME}suffix", &lookup),
            "/valuesuffix"
        );
    }

    #[test]
    fn expand_path_with_expands_home_and_xdg_in_both_forms() {
        assert_eq!(
            expand_path_with("$HOME/.config", &fake_lookup),
            PathBuf::from("/home/user/.config")
        );
        assert_eq!(
            expand_path_with("${HOME}/.config", &fake_lookup),
            PathBuf::from("/home/user/.config")
        );
        assert_eq!(
            expand_path_with("$XDG_CONFIG_HOME/git/config", &fake_lookup),
            PathBuf::from("/home/user/.config/git/config")
        );
        assert_eq!(
            expand_path_with("${XDG_DATA_HOME}/tool", &fake_lookup),
            PathBuf::from("/home/user/.local/share/tool")
        );
    }

    #[test]
    fn expand_path_with_longer_unknown_names_stay_untouched() {
        // Regression: naive prefix replacement corrupted these into
        // substitutions of the shorter known variable.
        for input in [
            "$HOMEBREW_PREFIX/etc/foo",
            "$HOME_DIR/a",
            "$XDG_CONFIG_HOME_EXTRA/a",
            "$XDG_DATA_HOME2/b",
            "${HOMEBREW_PREFIX}/etc/foo",
            "${XDG_CONFIG_HOME_EXTRA}/a",
        ] {
            assert_eq!(
                expand_path_with(input, &fake_lookup),
                PathBuf::from(input),
                "{input} must pass through verbatim"
            );
        }
    }

    #[test]
    fn expand_path_with_unknown_and_malformed_references_pass_through() {
        for input in [
            "$NOPE/a",
            "${NOPE}/a",
            "$",
            "$1/a",
            "${}/a",
            "${HOME/a",
            "$$/a",
        ] {
            assert_eq!(
                expand_path_with(input, &fake_lookup),
                PathBuf::from(input),
                "{input} must pass through verbatim"
            );
        }
    }

    #[test]
    fn expand_path_with_does_not_double_expand_substituted_values() {
        let lookup = |name: &str| match name {
            "HOME" => Some("$XDG_CONFIG_HOME/evil".to_string()),
            "XDG_CONFIG_HOME" => Some("/cfg".to_string()),
            _ => None,
        };
        assert_eq!(
            expand_path_with("$HOME/x", &lookup),
            PathBuf::from("$XDG_CONFIG_HOME/evil/x")
        );
        assert_eq!(
            expand_variables_with("$HOME ${HOME}", &lookup),
            "$XDG_CONFIG_HOME/evil $XDG_CONFIG_HOME/evil"
        );
    }

    #[test]
    fn expand_path_empty_home_leaves_home_reference_untouched() {
        let env = EnvGuard::new(&["HOME"]);
        env.set("HOME", Some(OsStr::new("")));
        let result = expand_path("$HOME/.bashrc");
        assert_eq!(result, PathBuf::from("$HOME/.bashrc"));
        assert_ne!(result, PathBuf::from("/.bashrc"));
        assert_eq!(
            expand_path("${HOME}/.bashrc"),
            PathBuf::from("${HOME}/.bashrc")
        );
    }

    #[test]
    fn expand_path_unset_home_leaves_home_reference_untouched() {
        let env = EnvGuard::new(&["HOME"]);
        env.set("HOME", None);
        let result = expand_path("$HOME/.bashrc");
        assert_eq!(result, PathBuf::from("$HOME/.bashrc"));
        assert_ne!(result, PathBuf::from("/.bashrc"));
    }

    #[test]
    fn expand_path_set_home_uses_exact_env_value() {
        let env = EnvGuard::new(&["HOME"]);
        env.set("HOME", Some(OsStr::new("/home/explicit-user")));
        assert_eq!(
            expand_path("$HOME/.config"),
            PathBuf::from("/home/explicit-user/.config")
        );
        assert_eq!(
            expand_path("${HOME}/.config"),
            PathBuf::from("/home/explicit-user/.config")
        );
        // Boundary check against the real env lookup too.
        assert_eq!(
            expand_path("$HOMEBREW_PREFIX/etc"),
            PathBuf::from("$HOMEBREW_PREFIX/etc")
        );
    }

    #[test]
    fn expand_path_home_value_containing_xdg_literal_is_not_double_expanded() {
        let env = EnvGuard::new(&["HOME", "XDG_CONFIG_HOME"]);
        env.set("HOME", Some(OsStr::new("/home/$XDG_CONFIG_HOME")));
        env.set("XDG_CONFIG_HOME", Some(OsStr::new("/cfg")));
        assert_eq!(
            expand_path("$HOME/x"),
            PathBuf::from("/home/$XDG_CONFIG_HOME/x")
        );
    }
}
