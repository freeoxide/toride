//! Path resolution for cloud provider configuration and data.
//!
//! [`CloudPaths`] provides typed access to the directories and files used by
//! the toride-cloud crate for storing cloud provider configurations, cached
//! security group state, and provider-specific data.

use std::path::PathBuf;

use crate::{Error, Result};

use std::path::Path;

/// Resolve the toride-cloud cache directory from the XDG cache root.
///
/// `Some(root)` maps to `<root>/toride/cloud`; `None` (no XDG cache
/// directory could be determined) falls back to `<config_dir>/cache`,
/// where `config_dir` is the already-resolved toride-cloud config root.
fn resolve_cache_dir(cache_root: Option<PathBuf>, config_dir: &Path) -> PathBuf {
    match cache_root {
        Some(root) => root.join("toride").join("cloud"),
        None => config_dir.join("cache"),
    }
}
// ---------------------------------------------------------------------------
// CloudPaths
// ---------------------------------------------------------------------------

/// Resolved paths to the toride-cloud data directories.
///
/// Uses XDG base directories when their variables are set, and the
/// platform's standard locations otherwise.
/// Each cloud provider gets its own subdirectory for configuration files.
#[derive(Debug, Clone)]
pub struct CloudPaths {
    /// Root configuration directory for toride-cloud (e.g. `~/.config/toride/cloud/`).
    pub config_dir: PathBuf,
    /// Directory for AWS-specific configuration files.
    pub aws_dir: PathBuf,
    /// Directory for GCP-specific configuration files.
    pub gcp_dir: PathBuf,
    /// Directory for DigitalOcean-specific configuration files.
    pub digitalocean_dir: PathBuf,
    /// Directory for Hetzner-specific configuration files.
    pub hetzner_dir: PathBuf,
    /// Cache directory for provider metadata and security group state
    /// (`XDG_CACHE_HOME/toride/cloud/` when resolved via
    /// [`Self::discover`]).
    pub cache_dir: PathBuf,
}

impl CloudPaths {
    /// Create a `CloudPaths` from the default XDG locations.
    ///
    /// Named `discover` rather than `default` because this lookup is fallible
    /// (the XDG config or cache dir may be unresolvable), so it cannot implement
    /// the infallible [`std::default::Default`] trait. The config directory
    /// resolves to `<config>/toride/cloud` and the cache directory to
    /// `<cache>/toride/cloud`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Other`] only if the config directory cannot be
    /// determined. When no cache directory resolves (for example
    /// `XDG_CONFIG_HOME` is set in a container with no passwd entry or
    /// `HOME`), the cache falls back to `<config>/cache` under the
    /// cloud config directory (the pre-XDG legacy path) instead of
    /// failing, so config loading still works.
    pub fn discover() -> Result<Self> {
        let config_dir = toride_fs::xdg::config_dir()
            .ok_or_else(|| Error::Other("cannot determine config directory".to_string()))?
            .join("toride")
            .join("cloud");
        let cache_dir = resolve_cache_dir(toride_fs::xdg::cache_dir(), &config_dir);

        Self::with_dirs(config_dir, cache_dir)
    }

    /// Create a `CloudPaths` from explicit config and cache directories.
    ///
    /// Provider directories derive from `config_dir`; `cache_dir` is stored
    /// verbatim.
    pub fn with_dirs(config_dir: PathBuf, cache_dir: PathBuf) -> Result<Self> {
        Ok(Self {
            aws_dir: config_dir.join("aws"),
            gcp_dir: config_dir.join("gcp"),
            digitalocean_dir: config_dir.join("digitalocean"),
            hetzner_dir: config_dir.join("hetzner"),
            cache_dir,
            config_dir,
        })
    }

    /// Create a `CloudPaths` from an explicit config directory.
    ///
    /// Single-root constructor kept for backwards compatibility and for
    /// callers/tests that pin all of toride-cloud's files under one explicit
    /// root: the cache directory sits under the given config root as
    /// `<config>/cache`. [`Self::discover`] does not use this; it resolves
    /// the cache root from the XDG cache directory instead.
    pub fn with_config_dir(config_dir: PathBuf) -> Result<Self> {
        let cache_dir = config_dir.join("cache");
        Self::with_dirs(config_dir, cache_dir)
    }

    /// Ensure all provider directories exist on disk.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] if any directory cannot be created.
    pub fn ensure_dirs(&self) -> Result<()> {
        let dirs = [
            &self.config_dir,
            &self.aws_dir,
            &self.gcp_dir,
            &self.digitalocean_dir,
            &self.hetzner_dir,
            &self.cache_dir,
        ];
        for dir in dirs {
            std::fs::create_dir_all(dir)?;
        }
        Ok(())
    }

    /// Return the path for a provider-specific configuration file.
    pub fn provider_config(&self, provider: &str, filename: &str) -> PathBuf {
        let dir = match provider {
            "aws" => &self.aws_dir,
            "gcp" => &self.gcp_dir,
            "digitalocean" => &self.digitalocean_dir,
            "hetzner" => &self.hetzner_dir,
            _ => &self.config_dir,
        };
        dir.join(filename)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn with_dirs_places_provider_dirs_under_config_and_keeps_cache_verbatim() {
        let config_dir = PathBuf::from("/cfg/toride/cloud");
        let cache_dir = PathBuf::from("/cache/toride/cloud");
        let paths = CloudPaths::with_dirs(config_dir.clone(), cache_dir.clone())
            .expect("paths constructible");
        assert_eq!(paths.config_dir, config_dir);
        assert_eq!(paths.aws_dir, config_dir.join("aws"));
        assert_eq!(paths.gcp_dir, config_dir.join("gcp"));
        assert_eq!(paths.digitalocean_dir, config_dir.join("digitalocean"));
        assert_eq!(paths.hetzner_dir, config_dir.join("hetzner"));
        assert_eq!(paths.cache_dir, cache_dir);
    }

    #[test]
    fn with_config_dir_keeps_cache_under_the_single_root() {
        let config_dir = PathBuf::from("/tmp/toride-cloud-test/config");
        let paths = CloudPaths::with_config_dir(config_dir.clone()).expect("paths constructible");
        assert_eq!(paths.config_dir, config_dir);
        assert_eq!(paths.aws_dir, config_dir.join("aws"));
        assert_eq!(paths.gcp_dir, config_dir.join("gcp"));
        assert_eq!(paths.digitalocean_dir, config_dir.join("digitalocean"));
        assert_eq!(paths.hetzner_dir, config_dir.join("hetzner"));
        assert_eq!(paths.cache_dir, config_dir.join("cache"));
    }

    #[test]
    fn provider_config_maps_known_providers_and_falls_back_to_config_dir() {
        let config_dir = PathBuf::from("/cfg");
        let paths = CloudPaths::with_dirs(config_dir.clone(), PathBuf::from("/cache"))
            .expect("paths constructible");
        assert_eq!(
            paths.provider_config("aws", "config.json"),
            config_dir.join("aws").join("config.json")
        );
        assert_eq!(
            paths.provider_config("gcp", "config.json"),
            config_dir.join("gcp").join("config.json")
        );
        assert_eq!(
            paths.provider_config("digitalocean", "config.json"),
            config_dir.join("digitalocean").join("config.json")
        );
        assert_eq!(
            paths.provider_config("hetzner", "config.json"),
            config_dir.join("hetzner").join("config.json")
        );
        assert_eq!(
            paths.provider_config("unknown", "config.json"),
            config_dir.join("config.json")
        );
    }

    #[test]
    fn ensure_dirs_creates_all_directories() {
        let root = tempfile::tempdir().expect("tempdir creatable");
        let config_dir = root.path().join("config");
        let cache_dir = root.path().join("cache");
        let paths = CloudPaths::with_dirs(config_dir, cache_dir).expect("paths constructible");
        paths.ensure_dirs().expect("directories creatable");
        for dir in [
            &paths.config_dir,
            &paths.aws_dir,
            &paths.gcp_dir,
            &paths.digitalocean_dir,
            &paths.hetzner_dir,
            &paths.cache_dir,
        ] {
            assert!(dir.is_dir(), "expected directory to exist: {dir:?}");
        }
    }
    #[test]
    fn resolve_cache_dir_uses_xdg_cache_root_when_present() {
        assert_eq!(
            resolve_cache_dir(
                Some(PathBuf::from("/cache")),
                Path::new("/cfg/toride/cloud")
            ),
            PathBuf::from("/cache/toride/cloud")
        );
    }

    #[test]
    fn resolve_cache_dir_falls_back_under_config_dir_when_cache_missing() {
        // Regression: XDG_CONFIG_HOME set but no cache dir resolvable
        // (no passwd entry/HOME) must not make discover() fail.
        assert_eq!(
            resolve_cache_dir(None, Path::new("/cfg/toride/cloud")),
            PathBuf::from("/cfg/toride/cloud/cache")
        );
    }
}
