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
/// First performs tilde expansion via [`expand_tilde`]. Then `$HOME` (or
/// `${HOME}`) is replaced with the value of the `HOME` environment variable
/// when it is set, and the four XDG variables (`$XDG_CONFIG_HOME`,
/// `$XDG_DATA_HOME`, `$XDG_CACHE_HOME`, `$XDG_STATE_HOME`, brace forms
/// included) with what they denote under the specification: the variable
/// when it is set to an absolute path, otherwise its default under the home
/// directory. An XDG variable therefore always resolves, unlike `$HOME`,
/// which passes through untouched when unset. Every other `$VAR` and
/// `${VAR}` form passes through untouched.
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
    let mut expanded = expand_tilde(path).to_string_lossy().into_owned();

    if let Some(home) = std::env::var_os("HOME") {
        expanded = expand_variable(&expanded, "HOME", &home.to_string_lossy());
    }
    for (name, root) in [
        ("XDG_CONFIG_HOME", crate::xdg::xdg_config_home()),
        ("XDG_DATA_HOME", crate::xdg::xdg_data_home()),
        ("XDG_CACHE_HOME", crate::xdg::xdg_cache_home()),
        ("XDG_STATE_HOME", crate::xdg::xdg_state_home()),
    ] {
        if let Some(root) = root {
            expanded = expand_variable(&expanded, name, &root.to_string_lossy());
        }
    }

    PathBuf::from(expanded)
}

/// Replace `$name` and `${name}` in `path` with `value`.
fn expand_variable(path: &str, name: &str, value: &str) -> String {
    path.replace(&format!("${{{name}}}"), value)
        .replace(&format!("${name}"), value)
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

    #[test]
    fn expand_tilde_bare_returns_home_dir() {
        let result = expand_tilde("~");
        let home = dirs::home_dir().expect("home directory should be available");
        assert_eq!(result, home);
    }

    #[test]
    fn expand_tilde_bare_ends_with_home_dir_name() {
        let result = expand_tilde("~");
        let home = dirs::home_dir().expect("home directory should be available");
        let home_name = home.file_name().expect("home dir should have a file name");
        assert!(result.ends_with(home_name));
    }

    #[test]
    fn expand_tilde_with_subpath_starts_with_home_and_ends_with_subpath() {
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
        // ~/foo does not contain $HOME literally, so only tilde expansion applies
        let result = expand_path("~/foo");
        let home = dirs::home_dir().expect("home directory should be available");
        assert_eq!(result, home.join("foo"));
    }

    #[test]
    fn expand_path_braced_home_env_var() {
        let home = std::env::var("HOME").expect("HOME env var should be set");
        assert_eq!(
            expand_path("${HOME}/test"),
            PathBuf::from(format!("{home}/test"))
        );
    }

    #[test]
    fn expand_path_resolves_every_xdg_variable_in_both_forms() {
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
    fn expand_variable_replaces_braced_and_bare_forms() {
        let expanded = expand_variable("${NAME}/a $NAME/b", "NAME", "/value");
        assert_eq!(expanded, "/value/a /value/b");
    }
}
