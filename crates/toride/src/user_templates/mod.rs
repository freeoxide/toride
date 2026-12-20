//! User-authored setup templates: TOML files under
//! `config_dir/toride/templates/*.toml` that declare packages, firewall
//! rules, config files, systemd services, and manual steps, plus named
//! preset references (including the Cloudflare lockdown presets). The
//! module loads, validates, previews, applies, and rolls templates back;
//! it also executes curated setup-bundle rows through the same seams.

pub mod exec;
pub mod loader;
pub mod model;
pub mod plan;
pub mod workflow;

pub use exec::{
    ApplyOutcome, ExecDeps, ExecPaths, RollbackOptions, RollbackOutcome, ServiceRunner,
    SetupRowOutcome, TemplateApplyState, apply_managed_firewall_rules, apply_setup_row,
    apply_template, ensure_aliases, process_is_root, rollback_template,
};
pub use loader::{LoadedTemplate, load_user_templates, templates_dir};
pub use model::{
    FileWriteOutcome, KNOWN_PRESETS, ServiceState, TEMPLATE_SCHEMA_VERSION, TPL_COMMENT_PREFIX,
    TemplateAddress, TemplateError, TemplateFile, TemplatePackage, TemplateRule, TemplateService,
    UserTemplate, cf_preset_wipe_prefixes, managed_package, package_app, parse_template,
    rule_comment, template_wipe_prefix, uses_cloudflare, write_file_step,
};
pub use plan::{FilePreview, PackagePreview, TemplatePreview, plan_target, preview};

#[cfg(test)]
mod tests;
