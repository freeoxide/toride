//! User-authored template data model: TOML schema, validation, and the
//! expansion of template steps into ufw-kit `RuleSpec`s and toride-apps
//! `InstallMethod`s.

use std::net::IpAddr;
use std::path::PathBuf;

use ipnet::IpNet;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use toride_apps::{DistroFamily, InstallMethod, Target};
use toride_registry::{App, Artifact, ArtifactKind, Checksum, ChecksumAlgo, Platform};
use ufw_kit::cloudflare::{CF_PROXY_COMMENT_PREFIX, CF_SSH_COMMENT_PREFIX, CloudflareRanges};
use ufw_kit::presets::PRESET_CF_COMMENT_PREFIX;
use ufw_kit::{Action, Address, Direction, Protocol, ProtocolFilter, RuleSpec};

use crate::setup_bundles::registry_app;
use crate::ssh_data::{SshdSetting, sshd_setting_from_fields};

/// Schema version this module parses; templates declare `template = "1"`.
pub const TEMPLATE_SCHEMA_VERSION: &str = "1";

/// Comment namespace of every firewall rule a template apply writes.
pub const TPL_COMMENT_PREFIX: &str = "toride:tpl:";

/// Everything that can go wrong between a template file on disk and an
/// applied template.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TemplateError {
    /// The file is not valid TOML for the template schema.
    #[error("template {path}: {detail}")]
    Parse {
        /// The template file the parse failed on.
        path: String,
        /// The serde error text.
        detail: String,
    },
    /// The file parsed but declares an invalid or unsafe template.
    #[error("template '{id}': {detail}")]
    Invalid {
        /// Template id, or `?` when the id itself failed validation.
        id: String,
        /// What is invalid or unsafe.
        detail: String,
    },
    /// The template could not be resolved into executable steps.
    #[error("template '{0}' plan error: {1}")]
    Plan(String, #[source] Box<TemplateError>),
    /// A step failed during execution.
    #[error("template '{0}' execution failed: {1}")]
    Exec(String, #[source] Box<TemplateError>),
    /// The template has no apply-state record to roll back.
    #[error("no apply state recorded for template '{0}'")]
    NoApplyState(String),
    /// Filesystem access failed.
    #[error("template io error: {0}")]
    Io(String),
    /// The ufw-kit client failed.
    #[error(transparent)]
    Ufw(#[from] ufw_kit::Error),
    /// The toride-apps facade failed at the builder or store layer.
    #[error(transparent)]
    Apps(#[from] toride_apps::AppsError),
    /// The toride-apps facade failed at the plan or backend layer.
    #[error(transparent)]
    App(#[from] toride_apps::Error),
    /// A config-file write failed.
    #[error(transparent)]
    Fs(#[from] toride_fs::Error),
    /// A systemd operation failed.
    #[error(transparent)]
    Service(#[from] toride_service::Error),
    /// The `sshd_config` edit path failed (setter refusal, `sshd -t`
    /// validation, or the privileged install).
    #[error(transparent)]
    Sshd(#[from] toride_ssh::Error),
}

fn invalid(id: &str, detail: impl Into<String>) -> TemplateError {
    TemplateError::Invalid {
        id: id.to_string(),
        detail: detail.into(),
    }
}

/// A validated user template, ready to preview or apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserTemplate {
    /// Execution policy and dependency order bound to this template revision.
    pub workflow: super::workflow::Workflow,
    /// Slug from the `id` key; namespaces the template's firewall comments.
    pub id: String,
    /// Display name.
    pub name: String,
    /// One-line description.
    pub description: String,
    /// Packages to install.
    pub packages: Vec<TemplatePackage>,
    /// Firewall rules to ensure; `$cloudflare` sources expand per range.
    pub rules: Vec<TemplateRule>,
    /// `sshd_config` directive writes, applied through the sshd-core setters
    /// (`sshd -t` validated, backed up, `sudo -n` when not root). Not
    /// rollbackable: a rollback reports them left in place.
    pub sshd: Vec<SshdSetting>,
    /// Config files to create (skip-if-exists, never overwrite).
    pub files: Vec<TemplateFile>,
    /// Systemd units to deploy or manage.
    pub services: Vec<TemplateService>,
    /// Steps the user must do by hand.
    pub manual: Vec<String>,
    /// Named rule sets to apply alongside `rules`.
    pub presets: Vec<String>,
    /// Admin CIDRs; the escape hatch for the `cloudflare-ssh` preset.
    pub admin: Vec<IpNet>,
    /// Claim that SSH arrives through Cloudflare, satisfying the
    /// `cloudflare-ssh` escape-hatch requirement without admin CIDRs.
    pub ssh_via_cloudflare: bool,
}

/// One `[[packages]]` step with its resolved install method.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplatePackage {
    /// Package, crate, npm/bun/pnpm, or mise-tool name as the backend knows it.
    pub name: String,
    /// Backend-native method, version pin included when declared.
    pub method: InstallMethod,
    /// Executable to select from a direct archive.
    pub binary: Option<String>,
    /// Relative command links beside the installed executable.
    pub aliases: Vec<String>,
    /// Signed macOS application to preserve during a direct install.
    pub mac_bundle: Option<toride_apps::manifest::MacBundle>,
}

/// One `[[firewall]]` step before `$cloudflare` expansion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateRule {
    /// Allow, deny, limit, or reject.
    pub action: Action,
    /// Source address: any, one IP/CIDR, or the Cloudflare range list.
    pub from: TemplateAddress,
    /// Protocol filter; `any` maps to ufw's proto-less port rule.
    pub protocol: ProtocolFilter,
    /// Inbound, outbound, or routed.
    pub direction: Direction,
    /// Destination port, 1-65535.
    pub to_port: u16,
    /// Optional interface scope.
    pub interface: Option<String>,
    /// Optional free text carried after the managed comment prefix.
    pub comment: Option<String>,
}

/// Source address of a [`TemplateRule`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateAddress {
    /// Any source.
    Any,
    /// A single host IP.
    Ip(IpAddr),
    /// A CIDR network.
    Net(IpNet),
    /// Expands to one rule per live Cloudflare range.
    Cloudflare,
}

/// One `[[files]]` step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateFile {
    /// Destination path; may start with `~`.
    pub path: String,
    /// Exact bytes to write.
    pub content: String,
}

/// What a `[[services]]` step does to the unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    /// `systemctl enable`.
    Enabled,
    /// `systemctl disable`.
    Disabled,
    /// `systemctl start`.
    Started,
    /// `systemctl stop`.
    Stopped,
    /// `systemctl restart`.
    Restarted,
}

/// One `[[services]]` step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateService {
    /// Unit name ending in `.service`.
    pub name: String,
    /// Unit contents; `Some` deploys (reload + enable + start + verify)
    /// before `state` applies.
    pub contents: Option<String>,
    /// State to drive the unit to.
    pub state: ServiceState,
}

/// The template file as TOML sees it, before validation.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTemplate {
    #[serde(default)]
    workflow: super::workflow::Policy,
    template: String,
    id: String,
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    packages: Vec<RawPackage>,
    #[serde(default)]
    firewall: Vec<RawRule>,
    #[serde(default)]
    sshd: Vec<RawSshd>,
    #[serde(default)]
    files: Vec<RawFile>,
    #[serde(default)]
    services: Vec<RawService>,
    #[serde(default)]
    manual: Vec<RawManual>,
    #[serde(default)]
    presets: Vec<String>,
    #[serde(default)]
    admin_cidrs: Vec<String>,
    #[serde(default)]
    ssh_via_cloudflare: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPackage {
    health: Option<super::workflow::Health>,
    step: Option<String>,
    #[serde(default)]
    depends_on: Vec<String>,
    name: String,
    method: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    sha256: Option<String>,
    binary: Option<String>,
    #[serde(default)]
    aliases: Vec<String>,
    mac_bundle: Option<toride_apps::manifest::MacBundle>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    action: String,
    from: String,
    to_port: u16,
    #[serde(default = "default_rule_proto")]
    proto: String,
    #[serde(default = "default_rule_direction")]
    direction: String,
    #[serde(default)]
    interface: Option<String>,
    #[serde(default)]
    comment: Option<String>,
}

fn default_rule_proto() -> String {
    "tcp".to_string()
}

fn default_rule_direction() -> String {
    "in".to_string()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSshd {
    directive: String,
    value: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    step: Option<String>,
    #[serde(default)]
    depends_on: Vec<String>,
    path: String,
    content: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawService {
    step: Option<String>,
    #[serde(default)]
    depends_on: Vec<String>,
    name: String,
    #[serde(default)]
    contents: Option<String>,
    state: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManual {
    instructions: String,
}

/// Parse and validate one template file's bytes.
///
/// # Errors
///
/// [`TemplateError::Parse`] for malformed TOML or unknown keys;
/// [`TemplateError::Invalid`] for any schema or safety violation.
pub fn parse_template(path: &std::path::Path, text: &str) -> Result<UserTemplate, TemplateError> {
    let raw: RawTemplate = toml::from_str(text).map_err(|e| TemplateError::Parse {
        path: path.display().to_string(),
        detail: e.to_string(),
    })?;

    let mut template = validate(raw)?;
    template.workflow.revision = format!("{:x}", Sha256::digest(text.as_bytes()));
    Ok(template)
}

fn validate(raw: RawTemplate) -> Result<UserTemplate, TemplateError> {
    let id_for_error = slug_or_placeholder(&raw.id);

    if raw.template != TEMPLATE_SCHEMA_VERSION {
        return Err(invalid(
            &id_for_error,
            format!(
                "unsupported schema version {:?} (expected {TEMPLATE_SCHEMA_VERSION:?})",
                raw.template
            ),
        ));
    }
    if !valid_slug(&raw.id) {
        return Err(invalid(
            &id_for_error,
            "id must be lowercase alphanumerics and dashes, no leading or trailing \
             dash, no doubled dash, at most 48 characters",
        ));
    }
    let id = raw.id.clone();
    if raw.name.trim().is_empty() {
        return Err(invalid(&id, "name must not be empty"));
    }
    let step_count = raw.packages.len()
        + raw.firewall.len()
        + raw.sshd.len()
        + raw.files.len()
        + raw.services.len()
        + raw.manual.len()
        + raw.presets.len();
    if step_count == 0 {
        return Err(invalid(&id, "template declares no steps"));
    }

    let packages = raw
        .packages
        .iter()
        .map(|pkg| {
            parse_package_method(pkg, &id).map(|method| TemplatePackage {
                name: pkg.name.clone(),
                binary: pkg.binary.clone(),
                aliases: pkg.aliases.clone(),
                mac_bundle: pkg.mac_bundle.clone(),
                method,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let rules = raw
        .firewall
        .iter()
        .enumerate()
        .map(|(idx, rule)| parse_rule(rule, &id, idx))
        .collect::<Result<Vec<_>, _>>()?;
    let sshd = parse_sshd_steps(&raw.sshd, &id)?;
    let services = validate_services(&raw.services, &id)?;
    validate_files(&raw.files, &id)?;
    validate_manual(&raw.manual, &id)?;
    validate_presets(&raw.presets, &id)?;
    let admin = parse_admin_cidrs(&raw.admin_cidrs, &id)?;
    validate_cf_ssh_escape(&raw.presets, &admin, raw.ssh_via_cloudflare, &id)?;

    let workflow = compile_workflow(&raw)?;
    Ok(UserTemplate {
        workflow,
        id,
        name: raw.name,
        description: raw.description,
        packages,
        rules,
        sshd,
        files: raw
            .files
            .into_iter()
            .map(|f| TemplateFile {
                path: f.path,
                content: f.content,
            })
            .collect(),
        services,
        manual: raw.manual.into_iter().map(|m| m.instructions).collect(),
        presets: raw.presets,
        admin,
        ssh_via_cloudflare: raw.ssh_via_cloudflare,
    })
}

fn compile_workflow(raw: &RawTemplate) -> Result<super::workflow::Workflow, TemplateError> {
    use super::workflow::{Kind, Step, Workflow};
    let mut steps = Vec::new();
    for (i, pkg) in raw.packages.iter().enumerate() {
        steps.push(Step {
            key: pkg.step.clone().unwrap_or_else(|| pkg.name.clone()),
            kind: Kind::Package(i),
            needs: pkg.depends_on.clone(),
            health: pkg.health.clone(),
        });
    }
    if !raw.firewall.is_empty() || !raw.presets.is_empty() || !raw.sshd.is_empty() {
        steps.push(Step {
            key: "system-policy".into(),
            kind: Kind::System,
            needs: vec![],
            health: None,
        });
    }
    for (i, file) in raw.files.iter().enumerate() {
        steps.push(Step {
            key: file
                .step
                .clone()
                .unwrap_or_else(|| format!("file-{}", i + 1)),
            kind: Kind::File(i),
            needs: file.depends_on.clone(),
            health: None,
        });
    }
    for (i, service) in raw.services.iter().enumerate() {
        steps.push(Step {
            key: service
                .step
                .clone()
                .unwrap_or_else(|| format!("service-{}", i + 1)),
            kind: Kind::Service(i),
            needs: service.depends_on.clone(),
            health: None,
        });
    }
    Workflow::compile(raw.workflow.clone(), &steps).map_err(|e| invalid(&raw.id, e))
}

fn validate_services(
    services: &[RawService],
    id: &str,
) -> Result<Vec<TemplateService>, TemplateError> {
    services
        .iter()
        .map(|svc| {
            if !svc.name.ends_with(".service") {
                return Err(invalid(
                    id,
                    format!("service name {:?} must end in .service", svc.name),
                ));
            }
            let state = parse_service_state(&svc.state)
                .map_err(|detail| invalid(id, format!("service {:?}: {detail}", svc.name)))?;
            Ok(TemplateService {
                name: svc.name.clone(),
                contents: svc.contents.clone(),
                state,
            })
        })
        .collect()
}

fn validate_files(files: &[RawFile], id: &str) -> Result<(), TemplateError> {
    for file in files {
        if file.path.trim().is_empty() {
            return Err(invalid(id, "files.path must not be empty"));
        }
    }
    Ok(())
}

fn validate_manual(manual: &[RawManual], id: &str) -> Result<(), TemplateError> {
    for step in manual {
        if step.instructions.trim().is_empty() {
            return Err(invalid(id, "manual.instructions must not be empty"));
        }
    }
    Ok(())
}

fn validate_presets(presets: &[String], id: &str) -> Result<(), TemplateError> {
    for preset in presets {
        if !known_preset(preset) {
            return Err(invalid(
                id,
                format!(
                    "unknown preset {preset:?} (known: {})",
                    KNOWN_PRESETS.join(", ")
                ),
            ));
        }
    }
    Ok(())
}

fn parse_admin_cidrs(cidrs: &[String], id: &str) -> Result<Vec<IpNet>, TemplateError> {
    cidrs
        .iter()
        .map(|cidr| {
            cidr.parse::<IpNet>().map_err(|_| {
                invalid(
                    id,
                    format!(
                        "admin CIDR {cidr:?} is not a valid network (use e.g. \
                         203.0.113.7/32)"
                    ),
                )
            })
        })
        .collect()
}

fn validate_cf_ssh_escape(
    presets: &[String],
    admin: &[IpNet],
    ssh_via_cloudflare: bool,
    id: &str,
) -> Result<(), TemplateError> {
    if presets.iter().any(|p| p == "cloudflare-ssh") && admin.is_empty() && !ssh_via_cloudflare {
        return Err(invalid(
            id,
            "the cloudflare-ssh preset locks SSH to Cloudflare ranges: declare \
             admin_cidrs you can reach, or set ssh_via_cloudflare = true if \
             your SSH traffic actually arrives through Cloudflare",
        ));
    }
    Ok(())
}

fn slug_or_placeholder(id: &str) -> String {
    if id.is_empty() {
        String::from("?")
    } else {
        id.chars().take(48).collect()
    }
}

fn valid_slug(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 48
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !id.starts_with('-')
        && !id.ends_with('-')
        && !id.contains("--")
}

/// Construct a manager request using the same validation as a template.
///
/// # Errors
/// Returns an error for unsupported methods, versions or package names.
pub fn managed_package(
    method: &str,
    name: &str,
    version: Option<String>,
) -> Result<TemplatePackage, TemplateError> {
    let raw = RawPackage {
        health: None,
        step: None,
        depends_on: Vec::new(),
        name: name.into(),
        method: method.into(),
        version,
        url: None,
        sha256: None,
        binary: None,
        aliases: Vec::new(),
        mac_bundle: None,
    };
    Ok(TemplatePackage {
        method: parse_package_method(&raw, "install")?,
        name: raw.name,
        binary: None,
        aliases: Vec::new(),
        mac_bundle: None,
    })
}

fn validate_commands(pkg: &RawPackage, id: &str) -> Result<(), TemplateError> {
    if pkg.binary.is_some() || !pkg.aliases.is_empty() || pkg.mac_bundle.is_some() {
        let valid = |name: &str| {
            name.starts_with(|c: char| c.is_ascii_alphanumeric())
                && name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(&c))
        };
        if pkg.method != "direct"
            || !pkg.binary.as_deref().is_some_and(valid)
            || pkg
                .aliases
                .iter()
                .any(|a| !valid(a) || Some(a) == pkg.binary.as_ref())
        {
            return Err(invalid(
                id,
                "binary and aliases require direct installation with distinct, safe executable names",
            ));
        }
    }
    Ok(())
}

fn parse_package_method(pkg: &RawPackage, id: &str) -> Result<InstallMethod, TemplateError> {
    if pkg.name.trim().is_empty() || pkg.name.contains(char::is_whitespace) {
        return Err(invalid(
            id,
            format!("package name {:?} must be a single token", pkg.name),
        ));
    }
    validate_commands(pkg, id)?;
    let version_rejected = || {
        invalid(
            id,
            format!(
                "package {:?}: method {:?} takes no version pin",
                pkg.name, pkg.method
            ),
        )
    };
    if pkg.method != "direct" && (pkg.url.is_some() || pkg.sha256.is_some()) {
        return Err(invalid(
            id,
            format!(
                "package {:?}: url and sha256 belong to method \"direct\"; method \
                 {:?} installs through its own manager",
                pkg.name, pkg.method
            ),
        ));
    }

    match pkg.method.as_str() {
        "brew" | "cask" => {
            if pkg.version.is_some() {
                return Err(version_rejected());
            }
            Ok(InstallMethod::Homebrew {
                cask: pkg.method == "cask",
                token: pkg.name.clone(),
            })
        }
        family @ ("debian" | "ubuntu" | "fedora" | "arch" | "alpine") => {
            if pkg.version.is_some() {
                return Err(version_rejected());
            }
            Ok(InstallMethod::Distro {
                family: match family {
                    "debian" => DistroFamily::Debian,
                    "ubuntu" => DistroFamily::Ubuntu,
                    "fedora" => DistroFamily::Fedora,
                    "arch" => DistroFamily::Arch,
                    _ => DistroFamily::Alpine,
                },
                repo: None,
                package: pkg.name.clone(),
            })
        }
        "npm" => Ok(InstallMethod::Npm {
            package: pkg.name.clone(),
            version: pkg.version.clone(),
        }),
        "bun" => Ok(InstallMethod::Bun {
            package: pkg.name.clone(),
            version: pkg.version.clone(),
        }),
        "pnpm" => Ok(InstallMethod::Pnpm {
            package: pkg.name.clone(),
            version: pkg.version.clone(),
        }),
        "cargo" => Ok(InstallMethod::Cargo {
            crate_: pkg.name.clone(),
            version: pkg.version.clone(),
        }),
        "pipx" => {
            if pkg.version.is_some() {
                return Err(version_rejected());
            }
            Ok(InstallMethod::Pipx {
                package: pkg.name.clone(),
            })
        }
        "uv" => Ok(InstallMethod::Uv {
            package: pkg.name.clone(),
            version: pkg.version.clone(),
        }),
        "mise" => Ok(InstallMethod::Mise {
            tool: pkg.name.clone(),
            version: pkg.version.clone(),
        }),
        "direct" => parse_direct_method(pkg, id),
        other => Err(invalid(
            id,
            format!(
                "unknown package method {other:?} (known: brew, cask, debian, \
                 ubuntu, fedora, arch, alpine, npm, bun, pnpm, cargo, pipx, uv, mise, direct)"
            ),
        )),
    }
}

fn parse_direct_method(pkg: &RawPackage, id: &str) -> Result<InstallMethod, TemplateError> {
    if pkg.version.is_some() {
        return Err(invalid(
            id,
            format!(
                "package {:?}: method \"direct\" takes no version pin (the URL \
                 already names the exact artifact)",
                pkg.name
            ),
        ));
    }
    let Some(url) = pkg.url.as_deref() else {
        return Err(invalid(
            id,
            format!(
                "package {:?}: method \"direct\" requires url (the artifact's \
                 download address)",
                pkg.name
            ),
        ));
    };
    let Some(sha256) = pkg.sha256.as_deref() else {
        return Err(invalid(
            id,
            format!(
                "package {:?}: method \"direct\" requires sha256 (the artifact's \
                 64-hex digest, verified before install)",
                pkg.name
            ),
        ));
    };
    if url.trim().is_empty() {
        return Err(invalid(
            id,
            format!("package {:?}: url must not be empty", pkg.name),
        ));
    }
    if !ChecksumAlgo::Sha256.is_valid_digest(sha256) {
        return Err(invalid(
            id,
            format!(
                "package {:?}: sha256 must be exactly 64 hex characters",
                pkg.name
            ),
        ));
    }
    Ok(InstallMethod::Direct {
        url: url.to_string(),
        checksum: Some(Checksum {
            algo: ChecksumAlgo::Sha256,
            digest: sha256.to_ascii_lowercase(),
        }),
        arch: None,
    })
}

/// The registry `App` a template package plans and executes through: the
/// shared [`registry_app`] shape, with a `direct` package's claims made
/// honest against `target` — the method and artifact carry the target's
/// os/arch, so the direct pipeline cannot install a foreign-arch artifact,
/// and the artifact entry mirrors the declared url + sha256.
#[must_use]
pub fn package_app(package: &TemplatePackage, target: &Target) -> App {
    let mut app = registry_app(&package.name, &package.method);
    let InstallMethod::Direct { url, checksum, .. } = &package.method else {
        return app;
    };
    app.binaries.extend(package.binary.iter().cloned());
    app.install = InstallMethod::Direct {
        url: url.clone(),
        checksum: checksum.clone(),
        arch: Some(target.arch),
    };
    app.platforms = vec![Platform {
        os: target.os,
        arch: Some(target.arch),
        min_release: None,
    }];
    app.artifacts = vec![Artifact {
        url: url.clone(),
        checksum: checksum.clone(),
        os: Some(target.os),
        arch: Some(target.arch),
        kind: ArtifactKind::Bottle,
    }];
    app
}

fn parse_rule(rule: &RawRule, id: &str, idx: usize) -> Result<TemplateRule, TemplateError> {
    let action = match rule.action.as_str() {
        "allow" => Action::Allow,
        "deny" => Action::Deny,
        "limit" => Action::Limit,
        "reject" => Action::Reject,
        other => {
            return Err(invalid(
                id,
                format!(
                    "firewall step {idx}: unknown action {other:?} (known: allow, \
                     deny, limit, reject)"
                ),
            ));
        }
    };
    let protocol = match rule.proto.as_str() {
        "tcp" => ProtocolFilter::Specific(Protocol::Tcp),
        "udp" => ProtocolFilter::Specific(Protocol::Udp),
        "any" => ProtocolFilter::Any,
        other => {
            return Err(invalid(
                id,
                format!(
                    "firewall step {idx}: unknown proto {other:?} (known: tcp, udp, \
                     any)"
                ),
            ));
        }
    };
    let direction = match rule.direction.as_str() {
        "in" => Direction::In,
        "out" => Direction::Out,
        "routed" => Direction::Routed,
        other => {
            return Err(invalid(
                id,
                format!(
                    "firewall step {idx}: unknown direction {other:?} (known: in, \
                     out, routed)"
                ),
            ));
        }
    };
    let from = parse_address(&rule.from)
        .map_err(|detail| invalid(id, format!("firewall step {idx}: invalid from: {detail}")))?;
    if let Some(comment) = &rule.comment
        && (comment.contains("toride:") || comment.contains("preset:"))
    {
        return Err(invalid(
            id,
            format!(
                "firewall step {idx}: comment must not contain the managed \
                 namespaces toride: or preset: anywhere (deletes match by \
                 substring, so embedded namespaces would get the rule wiped)"
            ),
        ));
    }
    if rule
        .interface
        .as_deref()
        .is_some_and(|interface| interface.trim().is_empty())
    {
        return Err(invalid(
            id,
            format!("firewall step {idx}: interface must not be empty"),
        ));
    }

    Ok(TemplateRule {
        action,
        from,
        protocol,
        direction,
        to_port: rule.to_port,
        interface: rule.interface.clone(),
        comment: rule.comment.clone(),
    })
}

/// Validate `[[sshd]]` steps against the sshd-core allowlists through the
/// single shared field parser, so the template schema can never express a
/// directive/value pair the SSH screen cannot write.
fn parse_sshd_steps(steps: &[RawSshd], id: &str) -> Result<Vec<SshdSetting>, TemplateError> {
    steps
        .iter()
        .enumerate()
        .map(|(idx, step)| {
            sshd_setting_from_fields(&step.directive, &step.value).ok_or_else(|| {
                invalid(
                    id,
                    format!(
                        "sshd step {idx}: cannot apply {} = {} (allowed: \
                         PasswordAuthentication, PermitRootLogin, \
                         PubkeyAuthentication, X11Forwarding, AllowTcpForwarding, \
                         MaxAuthTries with 1..=100; Port is not writable from a \
                         template because no active listener can be verified)",
                        step.directive, step.value
                    ),
                )
            })
        })
        .collect()
}

fn parse_address(from: &str) -> Result<TemplateAddress, String> {
    match from {
        "any" => Ok(TemplateAddress::Any),
        "$cloudflare" => Ok(TemplateAddress::Cloudflare),
        other => {
            if let Ok(net) = other.parse::<IpNet>() {
                Ok(TemplateAddress::Net(net))
            } else if let Ok(ip) = other.parse::<IpAddr>() {
                Ok(TemplateAddress::Ip(ip))
            } else {
                Err(format!(
                    "{other:?} is not 'any', '$cloudflare', a CIDR, or an IP"
                ))
            }
        }
    }
}

fn parse_service_state(state: &str) -> Result<ServiceState, String> {
    match state {
        "enabled" => Ok(ServiceState::Enabled),
        "disabled" => Ok(ServiceState::Disabled),
        "started" => Ok(ServiceState::Started),
        "stopped" => Ok(ServiceState::Stopped),
        "restarted" => Ok(ServiceState::Restarted),
        other => Err(format!(
            "unknown service state {other:?} (known: enabled, disabled, started, \
             stopped, restarted)"
        )),
    }
}

/// Preset names a template may reference.
pub const KNOWN_PRESETS: &[&str] = &[
    "ssh",
    "web-public",
    "reverse-proxy",
    "tailscale",
    "wireguard",
    "tailscale-interface",
    "wireguard-interface",
    "cloudflare-allowlist",
    "cloudflare-ssh",
    "cloudflare-proxy",
    "traefik-dokploy",
    "monitoring",
];

fn known_preset(name: &str) -> bool {
    KNOWN_PRESETS.contains(&name)
}

/// Managed comment for `step` of `template_id`, with the range suffix for
/// expanded `$cloudflare` rules and the author's free text after the
/// namespace. The step index always ends with a delimiter so a
/// contains-based delete of one step's comment can never also match a
/// wider step's comment (`:1:` is not inside `:10:`); the `$cloudflare`
/// suffix likewise terminates its range index (`cf4:1:` is not inside
/// `cf4:10:`), so a `suffix` must always be delimiter-terminated.
#[must_use]
pub fn rule_comment(
    template_id: &str,
    step: usize,
    user: Option<&str>,
    suffix: Option<&str>,
) -> String {
    let mut comment = format!("{TPL_COMMENT_PREFIX}{template_id}:{step}:");
    if let Some(suffix) = suffix {
        comment.push_str(suffix);
    }
    if let Some(user) = user {
        comment.push(' ');
        comment.push_str(user);
    }
    comment
}

/// Wipe prefix covering every rule an apply of `template_id` manages.
#[must_use]
pub fn template_wipe_prefix(template_id: &str) -> String {
    format!("{TPL_COMMENT_PREFIX}{template_id}:")
}

impl UserTemplate {
    /// Every firewall rule this template applies: `[[firewall]]` steps with
    /// `$cloudflare` expanded to one rule per range, followed by each named
    /// preset's rules, as `(comment, spec)` pairs.
    ///
    /// # Errors
    ///
    /// [`TemplateError::Invalid`] when a rule fails ufw-kit validation, or
    /// [`TemplateError::Ufw`] when a Cloudflare preset cannot resolve
    /// against `ranges`.
    pub fn firewall_rules(
        &self,
        ranges: &CloudflareRanges,
    ) -> Result<Vec<(String, RuleSpec)>, TemplateError> {
        let mut out = Vec::new();

        for (idx, rule) in self.rules.iter().enumerate() {
            let sources: Vec<Address> = match rule.from {
                TemplateAddress::Cloudflare => {
                    let nets: Vec<IpNet> =
                        ranges.v4.iter().chain(ranges.v6.iter()).copied().collect();
                    if nets.is_empty() {
                        return Err(invalid(
                            &self.id,
                            "firewall rule uses from = \"$cloudflare\" but no \
                             ranges are available",
                        ));
                    }
                    nets.into_iter().map(Address::Net).collect()
                }
                TemplateAddress::Any => vec![Address::Any],
                TemplateAddress::Ip(ip) => vec![Address::Ip(ip)],
                TemplateAddress::Net(net) => vec![Address::Net(net)],
            };
            for source in &sources {
                let suffix = cloudflare_suffix(&rule.from, &sources, source);
                let comment =
                    rule_comment(&self.id, idx, rule.comment.as_deref(), suffix.as_deref());
                let spec = build_spec(rule, source.clone(), &comment).map_err(|e| {
                    invalid(
                        &self.id,
                        format!("firewall step {idx} failed validation: {e}"),
                    )
                })?;
                out.push((comment, spec));
            }
        }

        for preset in &self.presets {
            let rules = resolve_preset(preset, ranges, &self.admin)
                .map_err(|e| TemplateError::Plan(self.id.clone(), Box::new(e)))?
                .rules;
            for rule in rules {
                let comment = rule.comment.clone().unwrap_or_default();
                out.push((comment, rule));
            }
        }

        Ok(out)
    }
}

fn cloudflare_suffix(
    from: &TemplateAddress,
    sources: &[Address],
    source: &Address,
) -> Option<String> {
    if !matches!(from, TemplateAddress::Cloudflare) {
        return None;
    }
    let idx = sources
        .iter()
        .position(|s| matches!((s, source), (Address::Net(a), Address::Net(b)) if a == b))
        .unwrap_or(0);
    let is_v6 = matches!(source, Address::Net(IpNet::V6(_)));
    Some(if is_v6 {
        format!("cf6:{idx}:")
    } else {
        format!("cf4:{idx}:")
    })
}

fn build_spec(
    rule: &TemplateRule,
    from: Address,
    comment: &str,
) -> Result<RuleSpec, ufw_kit::Error> {
    let mut builder = RuleSpec::builder(rule.action)
        .direction(rule.direction)
        .from(from)
        .to_port(rule.to_port)
        .comment(comment);
    builder = match rule.protocol {
        ProtocolFilter::Any => builder.any_proto(),
        ProtocolFilter::Specific(protocol) => builder.proto(protocol),
    };
    if let Some(interface) = &rule.interface {
        builder = builder.on_interface(interface.clone());
    }
    builder.build()
}

fn resolve_preset(
    name: &str,
    ranges: &CloudflareRanges,
    admin: &[IpNet],
) -> Result<ufw_kit::presets::Preset, TemplateError> {
    let preset = match name {
        "ssh" => ufw_kit::presets::ssh(),
        "web-public" => ufw_kit::presets::web_public(),
        "reverse-proxy" => ufw_kit::presets::reverse_proxy(),
        "tailscale" => ufw_kit::presets::tailscale(),
        "wireguard" => ufw_kit::presets::wireguard(),
        "tailscale-interface" => ufw_kit::presets::tailscale_interface(),
        "wireguard-interface" => ufw_kit::presets::wireguard_interface(),
        "cloudflare-allowlist" => ufw_kit::presets::cloudflare_allowlist(),
        "traefik-dokploy" => ufw_kit::presets::traefik_dokploy(),
        "monitoring" => ufw_kit::presets::monitoring(),
        "cloudflare-ssh" => ufw_kit::cloudflare::cloudflare_ssh_lockdown(ranges, admin)?,
        "cloudflare-proxy" => ufw_kit::cloudflare::cloudflare_proxy(ranges)?,
        other => {
            return Err(invalid("?", format!("unknown preset {other:?}")));
        }
    };
    Ok(preset)
}

/// Whether any step of this template depends on live Cloudflare ranges.
#[must_use]
pub fn uses_cloudflare(template: &UserTemplate) -> bool {
    template
        .rules
        .iter()
        .any(|r| r.from == TemplateAddress::Cloudflare)
        || template
            .presets
            .iter()
            .any(|p| p == "cloudflare-ssh" || p == "cloudflare-proxy")
}

/// Prefixes the `cloudflare-*` presets manage, wiped before a re-apply so
/// stale rules (old ranges or old comment formats) cannot orphan.
#[must_use]
pub fn cf_preset_wipe_prefixes(presets: &[String]) -> Vec<&'static str> {
    let mut out = Vec::new();
    if presets.iter().any(|p| p == "cloudflare-ssh") {
        out.push(CF_SSH_COMMENT_PREFIX);
    }
    if presets.iter().any(|p| p == "cloudflare-proxy") {
        out.push(CF_PROXY_COMMENT_PREFIX);
    }
    if presets.iter().any(|p| p == "cloudflare-allowlist") {
        out.push(PRESET_CF_COMMENT_PREFIX);
    }
    out
}

/// Owned-string mirror of the setup-bundle config hint: exact bytes into a
/// fresh file, existing files never touched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileWriteOutcome {
    /// Path the bytes landed on, or the existing path left untouched.
    pub path: PathBuf,
    /// Whether bytes were written.
    pub written: bool,
}

/// Write `content` to `path` with the setup-hint contract: `O_EXCL` create
/// at 0600, existing files report untouched, no directories are created.
///
/// The path goes through [`toride_fs::expand_path`], so besides `~` it may
/// name `$HOME` and the four `$XDG_*` base-directory variables (brace forms
/// included). An XDG variable resolves to its specification default when
/// unset, so a template reads the same on a host that exports the variables
/// and one that does not.
///
/// # Errors
///
/// [`TemplateError::Fs`] when the destination cannot be created or written.
pub fn write_file_step(path: &str, content: &str) -> Result<FileWriteOutcome, TemplateError> {
    use std::io::{ErrorKind, Write};
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    let expanded = toride_fs::expand_path(path);
    if expanded.exists() {
        return Ok(FileWriteOutcome {
            path: expanded,
            written: false,
        });
    }
    let parent = expanded
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_name = format!(
        ".toride-tmp-{}-{seq}-{}",
        std::process::id(),
        expanded
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file")
    );
    let tmp_path = parent.join(tmp_name);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&tmp_path)
        .map_err(toride_fs::Error::Io)
        .map_err(TemplateError::Fs)?;
    let write_res = file
        .write_all(content.as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(TemplateError::Fs(toride_fs::Error::Io(e)));
    }
    let outcome = match std::fs::hard_link(&tmp_path, &expanded) {
        Ok(()) => Ok(FileWriteOutcome {
            path: expanded,
            written: true,
        }),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(FileWriteOutcome {
            path: expanded,
            written: false,
        }),
        Err(e) => Err(TemplateError::Fs(toride_fs::Error::Io(e))),
    };
    let _ = std::fs::remove_file(&tmp_path);
    outcome
}
