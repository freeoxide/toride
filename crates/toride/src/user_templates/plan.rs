//! Template preview: the pure rendering the confirm dialog shows before any
//! step executes. No I/O.

use toride_apps::{InstallOptions, Target, plan_install};
use ufw_kit::cloudflare::{CloudflareRanges, RangeSource};
use ufw_kit::rule::render_rule_args;

use super::model::{TemplateError, UserTemplate, package_app, uses_cloudflare};

/// The host target previews plan against (compile-time OS/arch).
#[must_use]
pub fn plan_target() -> Target {
    Target::host()
}

/// One package's planned install command, or why it cannot plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackagePreview {
    /// The package name from the template.
    pub name: String,
    /// The planner's dry-run summary, or the refusal text.
    pub plan: Result<String, String>,
}

/// One config file a template would create, with its exact bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilePreview {
    /// Destination path as the template declares it.
    pub path: String,
    /// Exact bytes that would be written.
    pub content: String,
}

/// Everything a template apply would do, rendered as display strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplatePreview {
    /// Planned installs.
    pub packages: Vec<PackagePreview>,
    /// Full ufw command lines (template rules plus preset rules).
    pub firewall: Vec<String>,
    /// `sshd_config` directive writes, as `set <Directive> = "<value>"`.
    pub sshd: Vec<String>,
    /// Files that would be created.
    pub files: Vec<FilePreview>,
    /// Human descriptions of the systemd actions.
    pub services: Vec<String>,
    /// Manual steps, verbatim.
    pub manual: Vec<String>,
    /// Degradations the user should know about before confirming.
    pub warnings: Vec<String>,
}

/// Render the full preview of a template apply.
///
/// # Errors
///
/// [`TemplateError`] when rules or presets cannot resolve against
/// `ranges`.
pub fn preview(
    template: &UserTemplate,
    ranges: &CloudflareRanges,
    target: &Target,
) -> Result<TemplatePreview, TemplateError> {
    let mut warnings = Vec::new();
    if uses_cloudflare(template) {
        if ranges.source == RangeSource::Embedded {
            warnings.push(
                "Cloudflare ranges came from the embedded 2024 snapshot: the live \
                 fetch is unavailable, so the list may be stale."
                    .to_string(),
            );
        }
        if ranges.v6.is_empty() {
            warnings.push(
                "no Cloudflare IPv6 ranges available: on a dual-stack host with \
                 default-deny incoming, IPv6 edge traffic stays blocked"
                    .to_string(),
            );
        }
    }

    if template
        .packages
        .iter()
        .any(|pkg| matches!(pkg.method, toride_apps::InstallMethod::Direct { .. }))
    {
        warnings.push(
            "installs a direct download: the file is fetched over the network \
             and refused unless its sha256 matches the digest declared in the \
             template"
                .to_string(),
        );
    }

    let packages = template
        .packages
        .iter()
        .map(|pkg| {
            let app = package_app(pkg, target);
            PackagePreview {
                name: pkg.name.clone(),
                plan: plan_install(&app, target, &InstallOptions::new())
                    .map(|plan| package_summary(pkg, plan.summary()))
                    .map_err(|e| e.to_string()),
            }
        })
        .collect();

    let firewall = template
        .firewall_rules(ranges)?
        .iter()
        .map(|(_, spec)| format!("ufw {}", render_rule_args(spec).join(" ")))
        .collect();

    if !template.sshd.is_empty() {
        warnings.push(
            "edits /etc/ssh/sshd_config: privileged like firewall steps \
             (installed with sudo -n when not root), validated with sshd -t and \
             backed up first; a rollback does NOT undo sshd changes"
                .to_string(),
        );
    }
    let sshd = template
        .sshd
        .iter()
        .map(|step| step.description())
        .collect();

    let files = template
        .files
        .iter()
        .map(|file| FilePreview {
            path: file.path.clone(),
            content: file.content.clone(),
        })
        .collect();

    let services = template
        .services
        .iter()
        .map(|svc| match svc.contents.as_deref() {
            Some(_) => format!(
                "deploy {} (reload, enable, start, verify) then {}",
                svc.name,
                state_phrase(svc.state)
            ),
            None => format!("{}: {}", svc.name, state_phrase(svc.state)),
        })
        .collect();

    Ok(TemplatePreview {
        packages,
        firewall,
        sshd,
        files,
        services,
        manual: template.manual.clone(),
        warnings,
    })
}

fn state_phrase(state: super::model::ServiceState) -> &'static str {
    match state {
        super::model::ServiceState::Enabled => "enable",
        super::model::ServiceState::Disabled => "disable",
        super::model::ServiceState::Started => "start",
        super::model::ServiceState::Stopped => "stop",
        super::model::ServiceState::Restarted => "restart",
    }
}

fn package_summary(pkg: &super::model::TemplatePackage, mut summary: String) -> String {
    use std::fmt::Write;
    if let Some(bundle) = &pkg.mac_bundle {
        let _ = write!(
            summary,
            " (signed bundle {} by {})",
            bundle.name, bundle.team
        );
    }
    if !pkg.aliases.is_empty() {
        let _ = write!(summary, " (links: {})", pkg.aliases.join(", "));
    }
    summary
}
