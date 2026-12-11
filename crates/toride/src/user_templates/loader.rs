//! Disk loading of user templates from the toride templates directory.

use std::path::{Path, PathBuf};

use super::model::{TemplateError, UserTemplate, parse_template};

/// One template file's parse result, kept even when invalid so the UI can
/// report broken files instead of silently dropping them.
#[derive(Debug)]
pub struct LoadedTemplate {
    /// The `.toml` file the template came from.
    pub path: PathBuf,
    /// The parsed template, or why parsing failed.
    pub template: Result<UserTemplate, TemplateError>,
}

impl LoadedTemplate {
    /// Template id when parsing succeeded.
    #[must_use]
    pub fn id(&self) -> Option<&str> {
        self.template.as_ref().ok().map(|t| t.id.as_str())
    }
}

/// The user templates directory: `config_dir/toride/templates`.
#[must_use]
pub fn templates_dir() -> Option<PathBuf> {
    toride_fs::xdg::config_dir().map(|config| config.join("toride").join("templates"))
}

/// Load every `*.toml` in `dir`, sorted by file name. Missing directory
/// yields an empty list; unreadable files yield a `Parse` error entry.
#[must_use]
pub fn load_user_templates(dir: &Path) -> Vec<LoadedTemplate> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "toml"))
        .collect();
    paths.sort();

    paths
        .into_iter()
        .map(|path| {
            let template = std::fs::read_to_string(&path)
                .map_err(|e| TemplateError::Parse {
                    path: path.display().to_string(),
                    detail: e.to_string(),
                })
                .and_then(|text| parse_template(&path, &text));
            LoadedTemplate { path, template }
        })
        .collect()
}
