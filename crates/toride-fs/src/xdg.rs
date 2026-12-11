//! XDG base directory resolution.
//!
//! Two layers, because they answer different questions:
//!
//! - [`xdg_config_home`], [`xdg_data_home`], [`xdg_cache_home`] and
//!   [`xdg_state_home`] say what the specification's variables denote: the
//!   variable when it is set to an absolute path, otherwise the
//!   specification's own default under the home directory (`~/.config`,
//!   `~/.local/share`, `~/.cache`, `~/.local/state`). Tools that follow the
//!   convention read these locations on every platform, so paths meant for
//!   them resolve through this layer.
//! - [`config_dir`], [`data_dir`], [`cache_dir`] and [`state_dir`] say where
//!   toride keeps its own files: the variable when it is explicitly set,
//!   otherwise the platform convention (`~/.config` on Linux,
//!   `~/Library/Application Support` on macOS, `AppData` on Windows). Setting
//!   `XDG_CONFIG_HOME` therefore redirects toride on macOS too, where the
//!   `dirs` crate alone would ignore it.
//!
//! On Linux the two layers coincide, because the platform convention is the
//! specification's default. A variable that is unset, empty or relative is
//! ignored, as the specification requires.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

const CONFIG: &str = "XDG_CONFIG_HOME";
const DATA: &str = "XDG_DATA_HOME";
const CACHE: &str = "XDG_CACHE_HOME";
const STATE: &str = "XDG_STATE_HOME";

/// The variable's value when it is an absolute path, otherwise `default`.
fn root(value: Option<OsString>, default: impl FnOnce() -> Option<PathBuf>) -> Option<PathBuf> {
    value
        .filter(|v| Path::new(v).is_absolute())
        .map(PathBuf::from)
        .or_else(default)
}

/// `$XDG_CONFIG_HOME` when it is an absolute path, else `~/.config`.
pub fn xdg_config_home() -> Option<PathBuf> {
    root(std::env::var_os(CONFIG), || {
        dirs::home_dir().map(|home| home.join(".config"))
    })
}

/// `$XDG_DATA_HOME` when it is an absolute path, else `~/.local/share`.
pub fn xdg_data_home() -> Option<PathBuf> {
    root(std::env::var_os(DATA), || {
        dirs::home_dir().map(|home| home.join(".local/share"))
    })
}

/// `$XDG_CACHE_HOME` when it is an absolute path, else `~/.cache`.
pub fn xdg_cache_home() -> Option<PathBuf> {
    root(std::env::var_os(CACHE), || {
        dirs::home_dir().map(|home| home.join(".cache"))
    })
}

/// `$XDG_STATE_HOME` when it is an absolute path, else `~/.local/state`.
pub fn xdg_state_home() -> Option<PathBuf> {
    root(std::env::var_os(STATE), || {
        dirs::home_dir().map(|home| home.join(".local/state"))
    })
}

/// Where toride keeps configuration: `XDG_CONFIG_HOME` when it is set to an
/// absolute path, else the platform's config directory.
pub fn config_dir() -> Option<PathBuf> {
    root(std::env::var_os(CONFIG), dirs::config_dir)
}

/// Where toride keeps data: `XDG_DATA_HOME` when it is set to an absolute
/// path, else the platform's data directory.
pub fn data_dir() -> Option<PathBuf> {
    root(std::env::var_os(DATA), dirs::data_dir)
}

/// Where toride keeps caches: `XDG_CACHE_HOME` when it is set to an absolute
/// path, else the platform's cache directory.
pub fn cache_dir() -> Option<PathBuf> {
    root(std::env::var_os(CACHE), dirs::cache_dir)
}

/// Where toride keeps state such as history and logs: `XDG_STATE_HOME` when
/// it is set to an absolute path, else the platform's state directory, which
/// not every platform has.
pub fn state_dir() -> Option<PathBuf> {
    root(std::env::var_os(STATE), dirs::state_dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A path under the working directory: absolute on every platform, which
    /// a bare `/name` is not on Windows.
    fn absolute(name: &str) -> OsString {
        std::env::current_dir()
            .expect("the working directory resolves in tests")
            .join(name)
            .into_os_string()
    }

    fn default() -> Option<PathBuf> {
        std::env::current_dir().ok().map(|dir| dir.join("default"))
    }

    #[test]
    fn root_prefers_an_absolute_value() {
        let value = absolute("override");
        assert_eq!(
            root(Some(value.clone()), default),
            Some(PathBuf::from(value))
        );
    }

    #[test]
    fn root_ignores_a_relative_value() {
        assert_eq!(root(Some("relative/x".into()), default), default());
    }

    #[test]
    fn root_ignores_an_empty_value() {
        assert_eq!(root(Some(String::new().into()), default), default());
    }

    #[test]
    fn root_falls_back_when_unset() {
        assert_eq!(root(None, default), default());
    }

    #[test]
    fn root_passes_through_an_absent_default() {
        assert_eq!(root(None, || None), None);
        assert_eq!(root(Some("relative".into()), || None), None);
    }

    #[test]
    fn spec_defaults_sit_under_the_home_directory() {
        let Some(home) = dirs::home_dir() else {
            return;
        };
        for (variable, resolved, tail) in [
            (CONFIG, xdg_config_home(), ".config"),
            (DATA, xdg_data_home(), ".local/share"),
            (CACHE, xdg_cache_home(), ".cache"),
            (STATE, xdg_state_home(), ".local/state"),
        ] {
            match std::env::var_os(variable).filter(|v| Path::new(v).is_absolute()) {
                Some(set) => assert_eq!(resolved, Some(PathBuf::from(set))),
                None => assert_eq!(resolved, Some(home.join(tail))),
            }
        }
    }

    #[test]
    fn platform_dirs_only_differ_from_dirs_when_a_variable_is_set() {
        for (variable, resolved, platform) in [
            (CONFIG, config_dir(), dirs::config_dir()),
            (DATA, data_dir(), dirs::data_dir()),
            (CACHE, cache_dir(), dirs::cache_dir()),
            (STATE, state_dir(), dirs::state_dir()),
        ] {
            match std::env::var_os(variable).filter(|v| Path::new(v).is_absolute()) {
                Some(set) => assert_eq!(resolved, Some(PathBuf::from(set))),
                None => assert_eq!(resolved, platform),
            }
        }
    }
}
