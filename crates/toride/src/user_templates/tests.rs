use std::path::Path;
use std::sync::Arc;

use ipnet::IpNet;
use tempfile::TempDir;

use super::exec::{
    ExecDeps, ExecPaths, RollbackOptions, ServiceRunner, apply_setup_row, apply_template,
    rollback_template,
};
use super::loader::load_user_templates;
use super::model::{
    TemplateAddress, TemplateError, UserTemplate, parse_template, rule_comment,
    template_wipe_prefix, write_file_step,
};
use super::plan::preview;
use crate::ssh_data::SshdSetting;
use toride_ssh::config::sshd::{PermitRootLogin, YesNo};

const VALID_TOML: &str = r#"
template = "1"
id = "web-base"
name = "Web server base"
description = "nginx behind Cloudflare with CF-scoped ports"

[[packages]]
name = "ripgrep"
method = "cargo"

[[firewall]]
action = "allow"
from = "203.0.113.0/24"
to_port = 22

[[firewall]]
action = "allow"
from = "$cloudflare"
to_port = 443
comment = "https edge"

[[files]]
path = "/tmp/toride-template-test/never/created.conf"
content = "key = 1"

[[manual]]
instructions = "point DNS at Cloudflare"
"#;

fn parse_str(text: &str) -> Result<UserTemplate, TemplateError> {
    parse_template(Path::new("test.toml"), text)
}

#[test]
fn valid_template_parses_with_all_steps() {
    let template = parse_str(VALID_TOML).unwrap();
    assert_eq!(template.id, "web-base");
    assert_eq!(template.packages.len(), 1);
    assert_eq!(template.rules.len(), 2);
    assert_eq!(template.files.len(), 1);
    assert_eq!(template.manual.len(), 1);
    assert_eq!(template.presets.len(), 0);
    assert_eq!(
        template.rules[0].from,
        TemplateAddress::Net("203.0.113.0/24".parse::<IpNet>().unwrap())
    );
    assert_eq!(template.rules[1].from, TemplateAddress::Cloudflare);
}

#[test]
fn wrong_schema_version_is_rejected() {
    let err =
        parse_str("template = \"2\"\nid = \"a\"\nname = \"n\"\n[[manual]]\ninstructions = \"x\"\n")
            .unwrap_err();
    assert!(err.to_string().contains("unsupported schema version"));
}

#[test]
fn invalid_slugs_are_rejected() {
    for id in ["", "-lead", "trail-", "double--dash", "UPPER", "with space"] {
        let text = format!(
            "template = \"1\"\nid = \"{id}\"\nname = \"n\"\n[[manual]]\ninstructions = \"x\"\n"
        );
        assert!(parse_str(&text).is_err(), "id {id:?} must be rejected");
    }
}

#[test]
fn unknown_keys_are_rejected() {
    let err = parse_str(
        "template = \"1\"\nid = \"a\"\nname = \"n\"\nnope = true\n[[manual]]\ninstructions = \"x\"\n",
    )
    .unwrap_err();
    assert!(matches!(err, TemplateError::Parse { .. }));
}

#[test]
fn empty_template_is_rejected() {
    let err = parse_str("template = \"1\"\nid = \"a\"\nname = \"n\"\n").unwrap_err();
    assert!(err.to_string().contains("declares no steps"));
}

#[test]
fn version_pin_on_brew_is_rejected() {
    let err = parse_str(
        "template = \"1\"\nid = \"a\"\nname = \"n\"\n[[packages]]\nname = \"rg\"\nmethod = \"brew\"\nversion = \"1\"\n",
    )
    .unwrap_err();
    assert!(err.to_string().contains("takes no version pin"));
}

#[test]
fn managed_comment_namespaces_are_rejected() {
    let err = parse_str(
        "template = \"1\"\nid = \"a\"\nname = \"n\"\n[[firewall]]\naction = \"allow\"\nfrom = \"any\"\nto_port = 80\ncomment = \"toride:tpl:steal\"\n",
    )
    .unwrap_err();
    assert!(err.to_string().contains("managed namespaces"));
}

/// Deletes match comments by substring, so a user comment that merely
/// CONTAINS a managed namespace would smuggle its rule into another flow's
/// wipe set (e.g. `toride:cf-ssh:` embedded mid-text). The guard must
/// reject embedded occurrences, not just leading ones.
#[test]
fn managed_comment_namespaces_are_rejected_anywhere_in_the_comment() {
    for comment in [
        "mirror toride:cf-ssh: rules",
        "see preset:ssh for the real one",
        "not toride:tpl:other:0 related",
    ] {
        let text = format!(
            "template = \"1\"\nid = \"a\"\nname = \"n\"\n[[firewall]]\naction = \"allow\"\nfrom = \"any\"\nto_port = 80\ncomment = \"{comment}\"\n"
        );
        let err = parse_str(&text).unwrap_err();
        assert!(
            err.to_string().contains("managed namespaces"),
            "comment {comment:?} must be rejected"
        );
    }
}

/// The step-index and range-index segments are terminated with a
/// delimiter, so a contains-based delete of one comment cannot also match
/// a wider index's comment.
#[test]
fn rule_comments_do_not_collide_across_step_indices() {
    for step in 1..=12 {
        let narrow = rule_comment("web", step, None, None);
        let wide = rule_comment("web", step * 10, None, None);
        assert!(
            !wide.contains(&narrow),
            "{narrow:?} must not match inside {wide:?}"
        );
        let suffixed = rule_comment("web", step, Some("edge"), Some("cf4:0:"));
        let wide_suffixed = rule_comment("web", step * 10, Some("edge"), Some("cf4:0:"));
        assert!(
            !wide_suffixed.contains(&suffixed),
            "{suffixed:?} must not match inside {wide_suffixed:?}"
        );
    }
    for idx in 1..=12 {
        let narrow = rule_comment("web", 1, None, Some(&format!("cf4:{idx}:")));
        let wide = rule_comment("web", 1, None, Some(&format!("cf4:{}:", idx * 10)));
        assert!(
            !wide.contains(&narrow),
            "{narrow:?} must not match inside {wide:?}"
        );
    }
}

#[test]
fn unknown_preset_is_rejected() {
    let err = parse_str("template = \"1\"\nid = \"a\"\nname = \"n\"\npresets = [\"nope\"]\n")
        .unwrap_err();
    assert!(err.to_string().contains("unknown preset"));
}

#[test]
fn cloudflare_ssh_without_escape_hatch_is_rejected() {
    let err =
        parse_str("template = \"1\"\nid = \"a\"\nname = \"n\"\npresets = [\"cloudflare-ssh\"]\n")
            .unwrap_err();
    assert!(err.to_string().contains("cloudflare-ssh"));
}

#[test]
fn cloudflare_ssh_accepts_admin_cidrs() {
    let template = parse_str(
        "template = \"1\"\nid = \"a\"\nname = \"n\"\npresets = [\"cloudflare-ssh\"]\nadmin_cidrs = [\"203.0.113.7/32\"]\n",
    )
    .unwrap();
    assert_eq!(template.admin.len(), 1);
}

#[test]
fn cloudflare_ssh_accepts_tunnel_claim() {
    let template = parse_str(
        "template = \"1\"\nid = \"a\"\nname = \"n\"\npresets = [\"cloudflare-ssh\"]\nssh_via_cloudflare = true\n",
    )
    .unwrap();
    assert!(template.ssh_via_cloudflare);
}

#[test]
fn invalid_admin_cidr_is_rejected() {
    let err = parse_str(
        "template = \"1\"\nid = \"a\"\nname = \"n\"\npresets = [\"cloudflare-ssh\"]\nadmin_cidrs = [\"not-a-cidr\"]\n",
    )
    .unwrap_err();
    assert!(err.to_string().contains("not a valid network"));
}

#[test]
fn service_names_must_end_in_service() {
    let err = parse_str(
        "template = \"1\"\nid = \"a\"\nname = \"n\"\n[[services]]\nname = \"nginx\"\nstate = \"enabled\"\n",
    )
    .unwrap_err();
    assert!(err.to_string().contains(".service"));
}

#[test]
fn cloudflare_rules_expand_per_range_with_stable_comments() {
    let template = parse_str(
        "template = \"1\"\nid = \"web\"\nname = \"n\"\n[[firewall]]\naction = \"allow\"\nfrom = \"$cloudflare\"\nto_port = 443\n",
    )
    .unwrap();
    let ranges = ufw_kit::cloudflare::embedded_fallback();
    let rules = template.firewall_rules(&ranges).unwrap();
    assert_eq!(rules.len(), ranges.v4.len());
    assert!(
        rules
            .iter()
            .all(|(c, _)| c.starts_with("toride:tpl:web:0:cf4:"))
    );
    assert_eq!(rules[0].0, "toride:tpl:web:0:cf4:0:");
    assert_eq!(
        rules[rules.len() - 1].0,
        format!("toride:tpl:web:0:cf4:{}:", rules.len() - 1)
    );
    let unique: std::collections::HashSet<_> = rules.iter().map(|(c, _)| c).collect();
    assert_eq!(unique.len(), rules.len());
}

/// `$cloudflare` expansion terminates the per-range suffix index, so a
/// contains-based delete of one range's comment cannot also match a wider
/// index's comment. Fails on the pre-termination `cf4:<idx>` suffixes
/// (`cf4:1` sits inside `cf4:10`).
#[test]
fn cloudflare_rule_comments_do_not_collide_across_range_indices() {
    let template = parse_str(
        "template = \"1\"\nid = \"web\"\nname = \"n\"\n[[firewall]]\naction = \"allow\"\nfrom = \"$cloudflare\"\nto_port = 443\n",
    )
    .unwrap();
    let v4: Vec<IpNet> = (0..12)
        .map(|i| format!("10.{i}.0.0/16").parse().unwrap())
        .collect();
    let v6: Vec<IpNet> = (0..3)
        .map(|i| format!("2400:cb00:{i}::/48").parse().unwrap())
        .collect();
    let ranges = ufw_kit::cloudflare::CloudflareRanges {
        v4,
        v6,
        source: ufw_kit::cloudflare::RangeSource::Live,
    };
    let rules = template.firewall_rules(&ranges).unwrap();
    assert_eq!(rules.len(), 15);

    let comments: Vec<String> = rules.iter().map(|(c, _)| c.clone()).collect();
    assert_eq!(comments[0], "toride:tpl:web:0:cf4:0:");
    assert_eq!(comments[11], "toride:tpl:web:0:cf4:11:");
    assert_eq!(comments[12], "toride:tpl:web:0:cf6:12:");
    assert_eq!(comments[14], "toride:tpl:web:0:cf6:14:");
    for a in &comments {
        assert!(
            a.starts_with(&template_wipe_prefix("web")),
            "{a:?} must sit inside the wipe prefix"
        );
        for b in &comments {
            assert!(
                a == b || !b.contains(a.as_str()),
                "{a:?} must not match inside {b:?}"
            );
        }
    }
}

#[test]
fn presets_append_after_template_rules() {
    let template = parse_str(
        "template = \"1\"\nid = \"web\"\nname = \"n\"\nadmin_cidrs = [\"203.0.113.7/32\"]\npresets = [\"ssh\"]\n[[firewall]]\naction = \"allow\"\nfrom = \"any\"\nto_port = 80\n",
    )
    .unwrap();
    let ranges = ufw_kit::cloudflare::embedded_fallback();
    let rules = template.firewall_rules(&ranges).unwrap();
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[1].0, "preset:ssh");
}

#[test]
fn cloudflare_ssh_preset_resolves_with_admin_ranges() {
    let template = parse_str(
        "template = \"1\"\nid = \"cf\"\nname = \"n\"\npresets = [\"cloudflare-ssh\"]\nadmin_cidrs = [\"203.0.113.7/32\"]\n",
    )
    .unwrap();
    let ranges = ufw_kit::cloudflare::embedded_fallback();
    let rules = template.firewall_rules(&ranges).unwrap();
    let expected = ranges.v4.len() + 1;
    assert_eq!(rules.len(), expected);
    assert!(
        rules
            .iter()
            .all(|(c, _)| c.starts_with("toride:cf-ssh:") || c.starts_with("toride:tpl:cf:"))
    );
}

#[test]
fn comment_and_wipe_helpers_are_consistent() {
    let comment = rule_comment("web", 0, Some("web edge"), Some("cf4:3:"));
    assert_eq!(comment, "toride:tpl:web:0:cf4:3: web edge");
    assert!(comment.starts_with(&template_wipe_prefix("web")));
}

#[test]
fn preview_renders_firewall_lines_and_flags_embedded_ranges() {
    let template = parse_str(VALID_TOML).unwrap();
    let ranges = ufw_kit::cloudflare::embedded_fallback();
    let target = toride_apps::Target::host();
    let shown = preview(&template, &ranges, &target).unwrap();

    assert!(
        shown
            .firewall
            .iter()
            .any(|line| line.contains("from 203.0.113.0/24") && line.contains("port 22"))
    );
    assert!(
        shown
            .firewall
            .iter()
            .all(|line| line.contains("toride:tpl:")),
        "firewall lines: {:#?}",
        shown.firewall
    );
    assert_eq!(shown.files.len(), 1);
    assert_eq!(shown.manual, vec!["point DNS at Cloudflare"]);
    assert!(
        shown
            .warnings
            .iter()
            .any(|w| w.contains("embedded 2024 snapshot"))
    );
}

#[test]
fn preview_reports_package_plan_failures_without_erroring() {
    let template = parse_str(
        "template = \"1\"\nid = \"p\"\nname = \"n\"\n[[packages]]\nname = \"rg\"\nmethod = \"cargo\"\n",
    )
    .unwrap();
    let ranges = ufw_kit::cloudflare::embedded_fallback();
    let shown = preview(&template, &ranges, &toride_apps::Target::host()).unwrap();
    assert_eq!(shown.packages.len(), 1);
    assert!(shown.packages[0].plan.is_ok());
}

#[test]
fn loader_reads_sorted_toml_files_and_reports_broken_ones() {
    let dir = TempDir::new().unwrap();
    std::fs::write(dir.path().join("b-second.toml"), VALID_TOML).unwrap();
    std::fs::write(dir.path().join("a-first.toml"), "not toml at all [").unwrap();
    std::fs::write(dir.path().join("c-ignored.txt"), VALID_TOML).unwrap();

    let loaded = load_user_templates(dir.path());
    assert_eq!(loaded.len(), 2);
    assert!(loaded[0].template.is_err());
    assert_eq!(loaded[1].id(), Some("web-base"));
}

#[test]
fn missing_templates_dir_is_empty() {
    let dir = TempDir::new().unwrap();
    assert!(load_user_templates(&dir.path().join("absent")).is_empty());
}

#[test]
fn shipped_example_templates_parse() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/examples");
    let loaded = load_user_templates(&dir);
    assert!(
        loaded.len() >= 2,
        "expected the shipped examples: {loaded:?}"
    );
    for entry in &loaded {
        let template = entry
            .template
            .as_ref()
            .unwrap_or_else(|e| panic!("shipped example {} must parse: {e}", entry.path.display()));
        assert!(
            !template.id.is_empty(),
            "example {} parsed with an empty id",
            entry.path.display()
        );
    }
}

#[test]
fn write_file_step_creates_new_and_skips_existing() {
    let dir = TempDir::new().unwrap();
    let target = dir.path().join("fresh.conf");
    let target = target.display().to_string();

    let first = write_file_step(&target, "one\n").unwrap();
    assert!(first.written);
    assert_eq!(std::fs::read_to_string(&first.path).unwrap(), "one\n");

    let second = write_file_step(&target, "two\n").unwrap();
    assert!(!second.written);
    assert_eq!(std::fs::read_to_string(&second.path).unwrap(), "one\n");
}

#[test]
fn write_file_step_resolves_xdg_variables() {
    struct Restore(Option<std::ffi::OsString>);
    impl Drop for Restore {
        fn drop(&mut self) {
            // SAFETY: declared after the lock guard, so this runs first and
            // the lock is still held.
            unsafe {
                match &self.0 {
                    Some(value) => std::env::set_var("XDG_CONFIG_HOME", value),
                    None => std::env::remove_var("XDG_CONFIG_HOME"),
                }
            }
        }
    }

    let _lock = crate::test_env::lock_blocking();
    let dir = TempDir::new().unwrap();
    std::fs::create_dir(dir.path().join("tool")).unwrap();
    // SAFETY: the crate env lock is held for the whole test, so no other test
    // in this binary reads or writes the environment meanwhile.
    let previous = std::env::var_os("XDG_CONFIG_HOME");
    unsafe { std::env::set_var("XDG_CONFIG_HOME", dir.path()) };
    let _restore = Restore(previous);

    let braced = write_file_step("${XDG_CONFIG_HOME}/tool/config", "x\n").unwrap();
    let bare = write_file_step("$XDG_CONFIG_HOME/tool/bare", "y\n").unwrap();

    assert!(braced.written);
    assert_eq!(braced.path, dir.path().join("tool").join("config"));
    assert_eq!(std::fs::read_to_string(&braced.path).unwrap(), "x\n");
    assert!(bare.written, "the unbraced form resolves too");
}

struct FakeWorld {
    deps: ExecDeps,
    paths: ExecPaths,
    _data: TempDir,
    _units: TempDir,
    _apps_fake: Arc<toride_runner::FakeRunner>,
    _service_fake: Arc<toride_runner::FakeRunner>,
    direct_dir: Option<TempDir>,
}

fn ufw_status_fake() -> ufw_kit::command::FakeRunner {
    ufw_kit::command::FakeRunner::new().respond(
        "ufw",
        &[],
        Ok(ufw_kit::spec::CommandResult {
            stdout: "Status: inactive\n".to_string(),
            stderr: String::new(),
            exit_code: Some(0),
        }),
    )
}

fn service_active_fake() -> toride_runner::FakeRunner {
    toride_runner::FakeRunner::new().push_response(toride_runner::CommandOutput::new(
        "active".to_string(),
        String::new(),
        Some(0),
    ))
}

fn fake_world_with(
    ufw_fake: ufw_kit::command::FakeRunner,
    service_fake: Arc<toride_runner::FakeRunner>,
) -> FakeWorld {
    fake_world_in(ufw_fake, service_fake, None)
}

/// A world whose direct downloads install into a test-owned directory, so a
/// direct package never writes the host's `~/.local/bin`.
fn fake_world_with_direct_dir(
    ufw_fake: ufw_kit::command::FakeRunner,
    service_fake: Arc<toride_runner::FakeRunner>,
    direct_dir: TempDir,
) -> FakeWorld {
    fake_world_in(ufw_fake, service_fake, Some(direct_dir))
}

fn fake_world_in(
    ufw_fake: ufw_kit::command::FakeRunner,
    service_fake: Arc<toride_runner::FakeRunner>,
    direct_dir: Option<TempDir>,
) -> FakeWorld {
    let data = TempDir::new().unwrap();
    let units = TempDir::new().unwrap();
    let apps_fake = Arc::new(toride_runner::FakeRunner::new());
    let deps = ExecDeps {
        apps_runner: toride_apps::CommandRunner::new(apps_fake.clone()),
        ufw: ufw_kit::Ufw::with_runner(ufw_fake),
        ufw_paths: ufw_kit::paths::UfwPaths::with_root(&data.path().join("root")),
        service_runner: ServiceRunner::Shared(service_fake.clone()),
        units_root: Some(units.path().to_path_buf()),
        manifest_path: Some(data.path().join("manifest.json").display().to_string()),
        direct_install_dir: direct_dir.as_ref().map(|dir| dir.path().to_path_buf()),
    };
    let paths = ExecPaths::under(data.path());
    FakeWorld {
        deps,
        paths,
        _data: data,
        _units: units,
        _apps_fake: apps_fake,
        _service_fake: service_fake,
        direct_dir,
    }
}

// A successful command alone is insufficient. The post-install inventory
// must also report the package, and uninstall must clear it.
#[derive(Default)]
struct Inventory(std::sync::Mutex<std::collections::BTreeSet<String>>);
impl toride_runner::Runner for Inventory {
    fn run(
        &self,
        spec: &toride_runner::CommandSpec,
    ) -> toride_runner::Result<toride_runner::CommandOutput> {
        let mut inventory = self.0.lock().unwrap();
        let args = spec.args.join(" ");
        let program = spec.program.as_str();
        let output = match (program, args.as_str()) {
            ("cargo", "install --list") if inventory.contains(program) => {
                "hello-fake v1.0.0:\n    hello-fake\n"
            }
            ("bun", "pm -g ls") if inventory.contains(program) => {
                "/x/install/global node_modules (1)\n└── typescript@5.4.5\n"
            }
            ("pnpm", "ls -g --json --depth 0") if inventory.contains(program) => {
                r#"[{"dependencies":{"@types/node":{"version":"20.0.0"}}}]"#
            }
            (_, "install --list" | "pm -g ls" | "ls -g --json --depth 0") => "",
            (_, a) if a.starts_with("add ") || a.starts_with("install ") => {
                inventory.insert(program.to_owned());
                ""
            }
            (_, a) if a.starts_with("remove ") || a.starts_with("uninstall ") => {
                inventory.remove(program);
                ""
            }
            _ => "",
        };
        Ok(toride_runner::CommandOutput::from_stdout(output))
    }
}
fn verified_world() -> FakeWorld {
    let mut world = fake_world();
    world.deps.apps_runner = toride_apps::CommandRunner::new(Arc::new(Inventory::default()));
    world
}

fn fake_world() -> FakeWorld {
    fake_world_with(ufw_status_fake(), Arc::new(service_active_fake()))
}

fn firewall_only_template(id: &str) -> UserTemplate {
    parse_str(&format!(
        "template = \"1\"\nid = \"{id}\"\nname = \"n\"\n[[firewall]]\naction = \"allow\"\nfrom = \"any\"\nto_port = 80\n"
    ))
    .unwrap()
}

#[test]
fn apply_template_applies_firewall_and_persists_state() {
    let world = fake_world();
    let template = firewall_only_template("fw-only");
    let ranges = ufw_kit::cloudflare::embedded_fallback();

    let outcome = apply_template(&template, &ranges, &world.deps, &world.paths).unwrap();
    assert_eq!(outcome.firewall_actions.len(), 1);
    assert!(outcome.firewall_backup_dir.is_some());
    assert!(outcome.state.is_some());
    let state_path = world.paths.state_dir.join("fw-only.json");
    assert!(state_path.exists());
}

#[test]
fn apply_template_is_idempotent_on_reapply() {
    let world = fake_world();
    let template = firewall_only_template("fw-reapply");
    let ranges = ufw_kit::cloudflare::embedded_fallback();

    apply_template(&template, &ranges, &world.deps, &world.paths).unwrap();
    let second = apply_template(&template, &ranges, &world.deps, &world.paths).unwrap();
    assert_eq!(second.firewall_actions.len(), 1);
    assert!(second.state.is_some());
}

#[test]
fn rollback_removes_state_and_reports_deleted_rules() {
    let world = fake_world();
    let template = firewall_only_template("fw-rollback");
    let ranges = ufw_kit::cloudflare::embedded_fallback();

    apply_template(&template, &ranges, &world.deps, &world.paths).unwrap();
    let rolled = rollback_template(
        "fw-rollback",
        &world.deps,
        &world.paths,
        RollbackOptions::default(),
    )
    .unwrap();
    assert_eq!(rolled.rules_deleted.len(), 1);
    assert!(
        rolled.rules_deleted[0]
            .0
            .starts_with("toride:tpl:fw-rollback:")
    );
    assert!(!world.paths.state_dir.join("fw-rollback.json").exists());

    let again = rollback_template(
        "fw-rollback",
        &world.deps,
        &world.paths,
        RollbackOptions::default(),
    );
    assert!(matches!(
        again,
        Err(TemplateError::NoApplyState(ref id)) if id == "fw-rollback"
    ));
}

/// A `[[files]]` failure after the firewall step must not lose the apply:
/// the state persisted right after the firewall has to make the partial
/// apply rollbackable instead of erroring `NoApplyState`.
#[test]
fn failed_file_step_after_firewall_still_records_apply_state() {
    let world = fake_world();
    let template = parse_str(
        "template = \"1\"\nid = \"partial\"\nname = \"n\"\n[[firewall]]\naction = \"allow\"\nfrom = \"any\"\nto_port = 80\n[[files]]\npath = \"/tmp/toride-template-test/absent-parent-dir/never.conf\"\ncontent = \"x\"\n",
    )
    .unwrap();
    let ranges = ufw_kit::cloudflare::embedded_fallback();

    let result = apply_template(&template, &ranges, &world.deps, &world.paths);
    assert!(result.is_err(), "missing parent dir must fail the apply");

    let body = std::fs::read_to_string(world.paths.state_dir.join("partial.json")).unwrap();
    let state: super::exec::TemplateApplyState = serde_json::from_str(&body).unwrap();
    assert_eq!(state.rule_comments.len(), 1);
    assert!(state.backup_dir.is_some());

    let rolled = rollback_template(
        "partial",
        &world.deps,
        &world.paths,
        RollbackOptions::default(),
    )
    .unwrap();
    assert_eq!(rolled.rules_deleted.len(), 1);
    assert!(!world.paths.state_dir.join("partial.json").exists());
}

/// An ensure failure at rule k+1 must not lose rules 1..k: the record is
/// persisted as each rule lands, so the partial firewall apply stays
/// rollbackable.
#[test]
fn failed_rule_ensure_still_records_the_rules_ensured_so_far() {
    let template = parse_str(
        "template = \"1\"\nid = \"partial-fw\"\nname = \"n\"\n[[firewall]]\naction = \"allow\"\nfrom = \"any\"\nto_port = 80\n[[firewall]]\naction = \"allow\"\nfrom = \"any\"\nto_port = 443\n",
    )
    .unwrap();
    let ranges = ufw_kit::cloudflare::embedded_fallback();
    let rules = template.firewall_rules(&ranges).unwrap();
    let second_args = ufw_kit::rule::render_rule_args(&rules[1].1);
    let second_args: Vec<&str> = second_args.iter().map(String::as_str).collect();
    let world = fake_world_with(
        ufw_status_fake().respond_err("ufw", &second_args, "simulated rule add failure", 1),
        Arc::new(service_active_fake()),
    );

    let result = apply_template(&template, &ranges, &world.deps, &world.paths);
    assert!(
        result.is_err(),
        "the scripted second-rule failure must abort the apply"
    );

    let body = std::fs::read_to_string(world.paths.state_dir.join("partial-fw.json")).unwrap();
    let state: super::exec::TemplateApplyState = serde_json::from_str(&body).unwrap();
    assert_eq!(state.rule_comments, vec![rules[0].0.clone()]);
    assert!(state.backup_dir.is_some());

    let rolled = rollback_template(
        "partial-fw",
        &world.deps,
        &world.paths,
        RollbackOptions::default(),
    )
    .unwrap();
    assert_eq!(rolled.rules_deleted.len(), 1);
    assert!(!world.paths.state_dir.join("partial-fw.json").exists());
}

/// A unit that deployed but whose subsequent state step failed must already
/// be in the on-disk record, or rollback cannot stop and disable it.
#[test]
fn failed_service_state_after_deploy_still_records_the_deployed_unit() {
    let service_fake = service_active_fake().respond_err(
        toride_runner::CommandSpec::new("systemctl").args(["restart", "--", "fake.service"]),
        toride_runner::Error::Other("simulated restart failure".into()),
    );
    let world = fake_world_with(ufw_status_fake(), Arc::new(service_fake));
    let template = parse_str(
        "template = \"1\"\nid = \"svc-boundary\"\nname = \"n\"\n[[services]]\nname = \"fake.service\"\ncontents = \"[Unit]\\nDescription=fake\\n\"\nstate = \"restarted\"\n",
    )
    .unwrap();
    let ranges = ufw_kit::cloudflare::embedded_fallback();

    let result = apply_template(&template, &ranges, &world.deps, &world.paths);
    assert!(
        result.is_err(),
        "the scripted restart failure must abort the apply"
    );

    let body = std::fs::read_to_string(world.paths.state_dir.join("svc-boundary.json")).unwrap();
    let state: super::exec::TemplateApplyState = serde_json::from_str(&body).unwrap();
    assert_eq!(state.services_deployed, vec!["fake.service".to_string()]);

    let rolled = rollback_template(
        "svc-boundary",
        &world.deps,
        &world.paths,
        RollbackOptions::default(),
    )
    .unwrap();
    assert!(
        rolled
            .service_actions
            .iter()
            .any(|a| a.contains("fake.service"))
    );
    assert!(!world.paths.state_dir.join("svc-boundary.json").exists());
}

#[test]
fn apply_template_installs_packages_through_the_facade() {
    let world = verified_world();
    let template = parse_str(
        "template = \"1\"\nid = \"pkg\"\nname = \"n\"\n[[packages]]\nname = \"hello-fake\"\nmethod = \"cargo\"\n",
    )
    .unwrap();
    let ranges = ufw_kit::cloudflare::embedded_fallback();

    let outcome = apply_template(&template, &ranges, &world.deps, &world.paths).unwrap();
    assert!(
        !outcome.packages_installed.is_empty() || !outcome.packages_present.is_empty(),
        "expected a fake install to land: {outcome:?}"
    );
    assert!(outcome.packages_failed.is_empty(), "{outcome:?}");
}

#[test]
fn apply_template_writes_files_and_deploys_services() {
    let world = fake_world();
    let dir = TempDir::new().unwrap();
    let conf = dir.path().join("unit.conf").display().to_string();
    let template = parse_str(&format!(
        "template = \"1\"\nid = \"svc\"\nname = \"n\"\n[[files]]\npath = \"{conf}\"\ncontent = \"hello\\n\"\n[[services]]\nname = \"fake.service\"\nstate = \"started\"\n[[services]]\nname = \"deploy.service\"\ncontents = \"[Unit]\\nDescription=fake\\n\"\nstate = \"enabled\"\n"
    ))
    .unwrap();
    let ranges = ufw_kit::cloudflare::embedded_fallback();

    let outcome = apply_template(&template, &ranges, &world.deps, &world.paths).unwrap();
    assert_eq!(outcome.files_written.len(), 1);
    assert_eq!(std::fs::read_to_string(&conf).unwrap(), "hello\n");
    assert!(
        outcome
            .service_actions
            .iter()
            .any(|line| line.contains("started fake.service"))
    );
    assert!(
        outcome
            .service_actions
            .iter()
            .any(|line| line.contains("deployed deploy.service"))
    );
    assert!(outcome.state.is_some());
    let state = outcome.state.unwrap();
    assert_eq!(state.services_deployed, vec!["deploy.service".to_string()]);
}

#[test]
fn setup_row_executes_hints_manual_and_firewall() {
    let world = fake_world();
    let dir = TempDir::new().unwrap();
    let hint_path = dir.path().join("hint.conf").display().to_string();
    let actions = vec![
        crate::setup_bundles::InstallAction::Hint(crate::setup_bundles::ConfigHint {
            id: "test-hint",
            title: "Test hint",
            content: "wrapper = \"sccache\"\n",
            path: hint_path.clone(),
            shell: None,
            on_exists: crate::setup_bundles::OnExists::Skip,
        }),
        crate::setup_bundles::InstallAction::Manual {
            instructions: "run me by hand",
        },
        crate::setup_bundles::InstallAction::Firewall {
            spec: crate::setup_bundles::FirewallRule {
                port: 8443,
                protocol: crate::setup_bundles::FirewallProtocol::Tcp,
                allow: true,
            },
        },
    ];

    let outcome = apply_setup_row("test-row", &actions, &world.deps, &world.paths).unwrap();
    assert_eq!(outcome.hints_written.len(), 1);
    assert_eq!(
        std::fs::read_to_string(&hint_path).unwrap(),
        "wrapper = \"sccache\"\n"
    );
    assert_eq!(outcome.manual, vec!["run me by hand"]);
    assert_eq!(outcome.firewall_actions.len(), 1);

    let body = std::fs::read_to_string(world.paths.state_dir.join("test-row.json")).unwrap();
    let state: super::exec::TemplateApplyState = serde_json::from_str(&body).unwrap();
    assert_eq!(
        state.rule_comments,
        vec!["toride:setup:test-row:2:".to_string()]
    );
    assert!(state.backup_dir.is_some());
}

// ── [[sshd]] steps ────────────────────────────────────────────────────────

const SSHD_TOML: &str = r#"
template = "1"
id = "sshd-hard"
name = "n"

[[sshd]]
directive = "PasswordAuthentication"
value = "no"

[[sshd]]
directive = "permitrootlogin"
value = "prohibit-password"

[[sshd]]
directive = "MaxAuthTries"
value = "3"
"#;

/// The template schema must parse exactly what the SSH screen can write: the
/// shared field parser is the single allowlist (typed sshd-core values).
#[test]
fn sshd_steps_parse_against_the_shared_allowlist() {
    let template = parse_str(SSHD_TOML).unwrap();
    assert_eq!(
        template.sshd,
        vec![
            SshdSetting::PasswordAuthentication(YesNo::No),
            SshdSetting::PermitRootLogin(PermitRootLogin::ProhibitPassword),
            SshdSetting::MaxAuthTries(3),
        ]
    );
}

#[test]
fn sshd_step_rejects_port_and_unknown_directives() {
    for directive in ["Port", "Ciphers", "ListenAddress"] {
        let text = format!(
            "template = \"1\"\nid = \"a\"\nname = \"n\"\n[[sshd]]\ndirective = \"{directive}\"\nvalue = \"2222\"\n"
        );
        let err = parse_str(&text).unwrap_err();
        let message = err.to_string();
        assert!(
            message.contains("cannot apply"),
            "{directive} must be rejected with the allowed set: {message}"
        );
        if directive == "Port" {
            assert!(
                message.contains("not writable from a template"),
                "the Port refusal must explain the listener guard: {message}"
            );
        }
    }
}

#[test]
fn sshd_step_rejects_out_of_allowlist_values() {
    for (directive, value) in [
        ("PasswordAuthentication", "maybe"),
        ("PasswordAuthentication", ""),
        ("PermitRootLogin", "without-password"),
        ("PermitRootLogin", "forced-commands-only"),
        ("MaxAuthTries", "0"),
        ("MaxAuthTries", "101"),
        ("MaxAuthTries", "junk"),
    ] {
        let text = format!(
            "template = \"1\"\nid = \"a\"\nname = \"n\"\n[[sshd]]\ndirective = \"{directive}\"\nvalue = \"{value}\"\n"
        );
        let err = parse_str(&text).unwrap_err();
        assert!(
            err.to_string().contains("cannot apply"),
            "{directive} = {value:?} must be rejected"
        );
    }
}

#[test]
fn sshd_step_rejects_unknown_fields() {
    let err = parse_str(
        "template = \"1\"\nid = \"a\"\nname = \"n\"\n[[sshd]]\ndirective = \"X11Forwarding\"\nvalue = \"no\"\ncomment = \"x\"\n",
    )
    .unwrap_err();
    assert!(matches!(err, TemplateError::Parse { .. }));
}

#[test]
fn preview_renders_sshd_lines_and_privilege_warning() {
    let template = parse_str(SSHD_TOML).unwrap();
    let ranges = ufw_kit::cloudflare::embedded_fallback();
    let shown = preview(&template, &ranges, &toride_apps::Target::host()).unwrap();

    assert_eq!(shown.sshd.len(), 3);
    assert!(
        shown
            .sshd
            .iter()
            .any(|line| line.contains("PasswordAuthentication") && line.contains("\"no\""))
    );
    assert!(
        shown
            .sshd
            .iter()
            .any(|line| line.contains("PermitRootLogin") && line.contains("\"prohibit-password\""))
    );
    assert!(
        shown
            .warnings
            .iter()
            .any(|w| w.contains("/etc/ssh/sshd_config") && w.contains("sudo -n"))
    );
    assert!(
        shown.warnings.iter().any(|w| w.contains("does NOT undo")),
        "the warning must disclose that rollback leaves sshd changes in place"
    );
}

/// A `[[sshd]]` step executes through `sshd::edit` on the calling thread.
/// The save path targets the live `/etc/ssh/sshd_config` and cannot be
/// redirected in tests, so the exec wiring is pinned with a setter REFUSAL:
/// `MaxAuthTries` 0 (inserted directly, the shared parser rejects it earlier)
/// is refused by the setter before any privileged action, and the refusal
/// text — not a SudoFailed/SshdNotFound variant — proves the edit closure
/// short-circuited before the save. The mutation itself is covered by the
/// pure `apply_sshd_setting` tests in `ssh_data`.
#[test]
fn failed_sshd_step_aborts_the_apply_with_the_setter_refusal() {
    let world = fake_world();
    let mut template = parse_str(
        "template = \"1\"\nid = \"sshd-refusal\"\nname = \"n\"\n[[sshd]]\ndirective = \"X11Forwarding\"\nvalue = \"no\"\n",
    )
    .unwrap();
    template.sshd.insert(0, SshdSetting::MaxAuthTries(0));

    let ranges = ufw_kit::cloudflare::embedded_fallback();
    let err = apply_template(&template, &ranges, &world.deps, &world.paths).unwrap_err();
    assert!(
        matches!(err, TemplateError::Exec(ref id, _) if id == "sshd-refusal"),
        "an sshd failure aborts the apply: {err:?}"
    );
    assert!(
        err.to_string().contains("allowed range"),
        "the setter's own refusal must surface: {err}"
    );
    assert!(
        !world.paths.state_dir.join("sshd-refusal.json").exists(),
        "an aborted sshd-only apply records no state"
    );
}

/// Pre-`[[sshd]]` apply-state records must still deserialize: the new field
/// is informational and defaults to empty.
#[test]
fn legacy_apply_state_without_sshd_field_still_loads() {
    let legacy = r#"{"template_id":"old","applied_at":1,"rule_comments":["toride:tpl:old:0:"],"backup_dir":null,"packages_installed":[],"services_deployed":[],"services_enabled":[],"services_started":[]}"#;
    let state: super::exec::TemplateApplyState = serde_json::from_str(legacy).unwrap();
    assert_eq!(state.template_id, "old");
    assert_eq!(state.sshd_applied, [] as [String; 0]);
}

/// Records written before uninstall mode existed must still load: the
/// manifest-key list defaults to empty and rollback re-derives the ids.
#[test]
fn legacy_apply_state_without_package_ids_still_loads() {
    let legacy = r#"{"template_id":"old","applied_at":1,"rule_comments":[],"backup_dir":null,"packages_installed":["some-pkg"],"services_deployed":[],"services_enabled":[],"services_started":[]}"#;
    let state: super::exec::TemplateApplyState = serde_json::from_str(legacy).unwrap();
    assert_eq!(state.packages_installed, vec!["some-pkg".to_string()]);
    assert_eq!(state.packages_installed_ids, Vec::<String>::new());
}

// ── [[packages]] method = "direct" ────────────────────────────────────────

use toride_apps::{InstallMethod, Os, Target};
use toride_registry::{ArtifactKind, Checksum, ChecksumAlgo, Platform};

use super::model::package_app;

/// sha256 of the bytes the test server serves (`b"hello"`).
const HELLO_SHA256: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
const HELLO_BYTES: &[u8] = b"hello";

fn direct_toml(name: &str, url: &str, sha256: &str) -> String {
    format!(
        "template = \"1\"\nid = \"d\"\nname = \"n\"\n[[packages]]\nname = \"{name}\"\nmethod = \"direct\"\nurl = \"{url}\"\nsha256 = \"{sha256}\"\n"
    )
}

#[test]
fn direct_package_parses_with_url_and_sha256() {
    let template = parse_str(&direct_toml(
        "hello-tool",
        "https://example.test/hello-tool",
        "2CF24DBA5FB0A30E26E83B2AC5B9E29E1B161E5C1FA7425E73043362938B9824",
    ))
    .unwrap();
    assert_eq!(
        template.packages[0].method,
        InstallMethod::Direct {
            url: "https://example.test/hello-tool".to_string(),
            checksum: Some(Checksum {
                algo: ChecksumAlgo::Sha256,
                digest: HELLO_SHA256.to_string(),
            }),
            arch: None,
        }
    );
}

#[test]
fn direct_package_requires_both_url_and_sha256() {
    let head = "template = \"1\"\nid = \"d\"\nname = \"n\"\n[[packages]]\nname = \"hello-tool\"\nmethod = \"direct\"\n";
    let no_url = parse_str(&format!("{head}sha256 = \"{HELLO_SHA256}\"\n")).unwrap_err();
    assert!(
        no_url.to_string().contains("requires url"),
        "missing url must be refused: {no_url}"
    );
    let no_sha = parse_str(&format!(
        "{head}url = \"https://example.test/hello-tool\"\n"
    ))
    .unwrap_err();
    assert!(
        no_sha.to_string().contains("requires sha256"),
        "missing sha256 must be refused: {no_sha}"
    );
}

#[test]
fn direct_package_rejects_a_malformed_sha256() {
    for sha256 in [
        "abc",
        &"a".repeat(63),
        &"a".repeat(65),
        &format!("{}g", "a".repeat(63)),
    ] {
        let text = direct_toml("hello-tool", "https://example.test/hello-tool", sha256);
        let err = parse_str(&text).unwrap_err();
        assert!(
            err.to_string().contains("64 hex characters"),
            "sha256 {sha256:?} must be refused: {err}"
        );
    }
}

#[test]
fn direct_package_takes_no_version_pin() {
    let text = format!(
        "template = \"1\"\nid = \"d\"\nname = \"n\"\n[[packages]]\nname = \"hello-tool\"\nmethod = \"direct\"\nurl = \"https://example.test/hello-tool\"\nsha256 = \"{HELLO_SHA256}\"\nversion = \"1.0\"\n"
    );
    let err = parse_str(&text).unwrap_err();
    assert!(
        err.to_string().contains("takes no version pin"),
        "the URL already names the artifact: {err}"
    );
}

#[test]
fn url_and_sha256_are_rejected_on_manager_methods() {
    for (method, extra) in [
        ("cargo", "url = \"https://example.test/hello-tool\"\n"),
        ("bun", "url = \"https://example.test/hello-tool\"\n"),
        ("pnpm", "sha256 = \"a\"\n"),
        ("brew", "sha256 = \"a\"\n"),
        (
            "mise",
            "url = \"https://example.test/hello-tool\"\nsha256 = \"b\"\n",
        ),
    ] {
        let text = format!(
            "template = \"1\"\nid = \"d\"\nname = \"n\"\n[[packages]]\nname = \"hello-tool\"\nmethod = \"{method}\"\n{extra}"
        );
        let err = parse_str(&text).unwrap_err();
        assert!(
            err.to_string().contains("belong to method \"direct\""),
            "method {method:?} must refuse direct-only fields: {err}"
        );
    }
}

#[test]
fn package_app_claims_only_the_planning_target_for_direct() {
    let template = parse_str(&direct_toml(
        "hello-tool",
        "https://example.test/hello-tool",
        HELLO_SHA256,
    ))
    .unwrap();
    let target = Target::new(Os::Linux, toride_registry::Arch::X86_64);
    let app = package_app(&template.packages[0], &target);
    assert_eq!(
        app.install,
        InstallMethod::Direct {
            url: "https://example.test/hello-tool".to_string(),
            checksum: Some(Checksum {
                algo: ChecksumAlgo::Sha256,
                digest: HELLO_SHA256.to_string(),
            }),
            arch: Some(toride_registry::Arch::X86_64),
        }
    );
    assert_eq!(
        app.platforms,
        vec![Platform {
            os: Os::Linux,
            arch: Some(toride_registry::Arch::X86_64),
            min_release: None,
        }]
    );
    assert_eq!(app.artifacts.len(), 1);
    assert_eq!(app.artifacts[0].url, "https://example.test/hello-tool");
    assert_eq!(app.artifacts[0].os, Some(Os::Linux));
    assert_eq!(app.artifacts[0].kind, ArtifactKind::Bottle);
    assert_eq!(
        app.artifacts[0].checksum.as_ref().unwrap().digest,
        HELLO_SHA256
    );

    let managed = parse_str(
        "template = \"1\"\nid = \"d\"\nname = \"n\"\n[[packages]]\nname = \"rg\"\nmethod = \"cargo\"\n",
    )
    .unwrap();
    let app = package_app(&managed.packages[0], &target);
    assert!(app.platforms.is_empty(), "manager methods claim nothing");
    assert!(
        app.artifacts.is_empty(),
        "manager methods carry no artifact"
    );
}

#[test]
fn preview_shows_the_direct_url_and_checksum() {
    let template = parse_str(&direct_toml(
        "hello-tool",
        "https://example.test/hello-tool",
        HELLO_SHA256,
    ))
    .unwrap();
    let shown = preview(
        &template,
        &ufw_kit::cloudflare::embedded_fallback(),
        &Target::host(),
    )
    .unwrap();
    assert_eq!(shown.packages.len(), 1);
    let summary = shown.packages[0].plan.as_ref().unwrap();
    assert!(
        summary.contains("https://example.test/hello-tool"),
        "the plan must name the download: {summary}"
    );
    assert!(
        summary.contains(HELLO_SHA256),
        "the plan must show the checksum verification: {summary}"
    );
    assert!(
        shown
            .warnings
            .iter()
            .any(|w| w.contains("sha256") && w.contains("refused")),
        "the preview must disclose the checksum gate: {:?}",
        shown.warnings
    );
}

#[test]
fn preview_reports_an_unsupported_direct_archive() {
    let template = parse_str(&direct_toml(
        "hello-tool",
        "https://example.test/hello-tool.tar.bz2",
        HELLO_SHA256,
    ))
    .unwrap();
    let shown = preview(
        &template,
        &ufw_kit::cloudflare::embedded_fallback(),
        &Target::host(),
    )
    .unwrap();
    let reason = shown.packages[0].plan.as_ref().unwrap_err();
    assert!(
        reason.contains("cannot extract"),
        "a .tar.bz2 artifact is refused at plan time: {reason}"
    );
}

// ── [[packages]] methods = "bun" and "pnpm" ────────────────────────────

fn bun_pnpm_package_toml(name: &str, method: &str, version: Option<&str>) -> String {
    let version_line = version.map_or_else(String::new, |v| format!("version = \"{v}\"\n"));
    format!(
        "template = \"1\"\nid = \"d\"\nname = \"n\"\n[[packages]]\nname = \"{name}\"\nmethod = \"{method}\"\n{version_line}"
    )
}

#[test]
fn bun_and_pnpm_packages_parse_with_and_without_version() {
    for (name, method, version, expected) in [
        (
            "typescript",
            "bun",
            None,
            InstallMethod::Bun {
                package: "typescript".to_string(),
                version: None,
            },
        ),
        (
            "typescript",
            "bun",
            Some("5.4.5"),
            InstallMethod::Bun {
                package: "typescript".to_string(),
                version: Some("5.4.5".to_string()),
            },
        ),
        (
            "typescript",
            "pnpm",
            None,
            InstallMethod::Pnpm {
                package: "typescript".to_string(),
                version: None,
            },
        ),
        (
            "typescript",
            "pnpm",
            Some("5.4.5"),
            InstallMethod::Pnpm {
                package: "typescript".to_string(),
                version: Some("5.4.5".to_string()),
            },
        ),
        (
            "@types/node",
            "pnpm",
            Some("22.0.0"),
            InstallMethod::Pnpm {
                package: "@types/node".to_string(),
                version: Some("22.0.0".to_string()),
            },
        ),
        (
            "@types/node",
            "bun",
            Some("22.0.0"),
            InstallMethod::Bun {
                package: "@types/node".to_string(),
                version: Some("22.0.0".to_string()),
            },
        ),
    ] {
        let template =
            parse_str(&bun_pnpm_package_toml(name, method, version)).unwrap_or_else(|e| {
                panic!("method {method:?} package {name:?} must parse: {e}");
            });
        assert_eq!(template.packages.len(), 1);
        assert_eq!(template.packages[0].name, name);
        assert_eq!(template.packages[0].method, expected);
    }
}

#[test]
fn bun_and_pnpm_preview_shows_the_planned_global_install() {
    let template = parse_str(
        "template = \"1\"\nid = \"d\"\nname = \"n\"\n\
         [[packages]]\nname = \"typescript\"\nmethod = \"bun\"\nversion = \"5.4.5\"\n\
         [[packages]]\nname = \"@types/node\"\nmethod = \"pnpm\"\n",
    )
    .unwrap();
    let shown = preview(
        &template,
        &ufw_kit::cloudflare::embedded_fallback(),
        &Target::host(),
    )
    .unwrap();
    assert_eq!(shown.packages.len(), 2);
    let bun_summary = shown.packages[0].plan.as_ref().unwrap();
    assert!(bun_summary.contains("[bun]"), "bun plan: {bun_summary}");
    assert!(
        bun_summary.contains("install bun package `typescript@5.4.5` globally"),
        "bun plan must show the pinned global install: {bun_summary}"
    );
    assert!(
        bun_summary.contains("bun add -g typescript@5.4.5"),
        "bun plan must show the argv: {bun_summary}"
    );
    let pnpm_summary = shown.packages[1].plan.as_ref().unwrap();
    assert!(pnpm_summary.contains("[pnpm]"), "pnpm plan: {pnpm_summary}");
    assert!(
        pnpm_summary.contains("install pnpm package `@types/node` globally"),
        "pnpm plan must show the global install: {pnpm_summary}"
    );
    assert!(
        pnpm_summary.contains("pnpm add -g @types/node"),
        "pnpm plan must show the argv: {pnpm_summary}"
    );
}

#[test]
fn bun_and_pnpm_preview_refuses_non_exact_versions_and_non_names() {
    for (name, method, version, needle) in [
        (
            "typescript",
            "bun",
            Some("latest"),
            "not spelled like an exact version",
        ),
        (
            "typescript",
            "bun",
            Some("^1.5.0"),
            "not spelled like an exact version",
        ),
        (
            "--allow-build",
            "pnpm",
            None,
            "not spelled like `name` or `@scope/name`",
        ),
        (
            "cowsay@1.5.0",
            "bun",
            Some("1.5.0"),
            "not spelled like `name` or `@scope/name`",
        ),
    ] {
        let template =
            parse_str(&bun_pnpm_package_toml(name, method, version)).unwrap_or_else(|e| {
                panic!("method {method:?} package {name:?} must parse before preview: {e}");
            });
        let shown = preview(
            &template,
            &ufw_kit::cloudflare::embedded_fallback(),
            &Target::host(),
        )
        .unwrap();
        let reason = shown.packages[0].plan.as_ref().unwrap_err();
        assert!(
            reason.contains(needle),
            "method {method:?} name {name:?} version {version:?} must be refused with {needle:?}: {reason}"
        );
    }
}

#[test]
fn unknown_package_method_error_lists_bun_and_pnpm() {
    let err = parse_str(&bun_pnpm_package_toml("typescript", "wat", None)).unwrap_err();
    let message = err.to_string();
    assert!(
        message.contains("npm, bun, pnpm"),
        "unknown-method error must list bun and pnpm after npm: {message}"
    );
    assert!(message.contains("bun"), "{message}");
    assert!(message.contains("pnpm"), "{message}");
}

#[test]
fn bun_and_pnpm_package_app_claims_no_platforms_or_artifacts() {
    let target = Target::new(Os::Linux, toride_registry::Arch::X86_64);
    for (method, expected) in [
        (
            "bun",
            InstallMethod::Bun {
                package: "typescript".to_string(),
                version: Some("5.4.5".to_string()),
            },
        ),
        (
            "pnpm",
            InstallMethod::Pnpm {
                package: "typescript".to_string(),
                version: Some("5.4.5".to_string()),
            },
        ),
    ] {
        let template =
            parse_str(&bun_pnpm_package_toml("typescript", method, Some("5.4.5"))).unwrap();
        let app = package_app(&template.packages[0], &target);
        assert_eq!(app.install, expected);
        assert!(
            app.platforms.is_empty(),
            "method {method:?} must claim no platforms"
        );
        assert!(
            app.artifacts.is_empty(),
            "method {method:?} must carry no artifact"
        );
    }
}

// ── rollback package uninstall ───────────────────────────────────────────

fn serve_bytes_once(body: &'static [u8], name: &str) -> String {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}/{name}");
    std::thread::spawn(move || {
        if let Ok((mut sock, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf);
            let header = format!(
                "HTTP/1.0 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(header.as_bytes());
            let _ = sock.write_all(body);
            let _ = sock.flush();
        }
    });
    url
}

fn direct_exec_template(id: &str, url: &str) -> UserTemplate {
    parse_str(&format!(
        "template = \"1\"\nid = \"{id}\"\nname = \"n\"\n[[packages]]\nname = \"hello-tool\"\nmethod = \"direct\"\nurl = \"{url}\"\nsha256 = \"{HELLO_SHA256}\"\n"
    ))
    .unwrap()
}

/// The full direct pipeline through `apply_template`: the download comes
/// from a loopback server, the binary lands in the test-owned install dir,
/// and the apply state records the manifest key for the uninstall rollback.
#[test]
fn apply_template_installs_a_direct_package_into_the_test_dir() {
    let dir = TempDir::new().unwrap();
    let url = serve_bytes_once(HELLO_BYTES, "hello-tool");
    let world = fake_world_with_direct_dir(ufw_status_fake(), Arc::new(service_active_fake()), dir);
    let template = direct_exec_template("direct-exec", &url);
    let ranges = ufw_kit::cloudflare::embedded_fallback();

    let outcome = apply_template(&template, &ranges, &world.deps, &world.paths).unwrap();
    assert!(outcome.packages_failed.is_empty(), "{outcome:?}");
    assert_eq!(outcome.packages_installed.len(), 1, "{outcome:?}");
    let state = outcome.state.unwrap();
    assert_eq!(state.packages_installed, vec!["hello-tool".to_string()]);
    assert_eq!(state.packages_installed_ids, vec!["hello-tool".to_string()]);
    let binary = world.direct_dir.as_ref().unwrap().path().join("hello-tool");
    assert_eq!(std::fs::read(&binary).unwrap(), HELLO_BYTES);
}

/// Uninstall-mode rollback removes exactly the recorded packages and
/// nothing else: the manifest record replays, the binary goes, the state
/// file goes.
#[cfg(unix)]
#[test]
fn rollback_with_uninstall_removes_the_recorded_packages() {
    let dir = TempDir::new().unwrap();
    let url = serve_bytes_once(HELLO_BYTES, "hello-tool");
    let world = fake_world_with_direct_dir(ufw_status_fake(), Arc::new(service_active_fake()), dir);
    let mut template = direct_exec_template("direct-uninstall", &url);
    let dir = world.direct_dir.as_ref().unwrap().path();
    template.packages[0].binary = Some("hello-tool".into());
    template.packages[0].aliases = vec!["hello".into(), "existing".into(), "changed".into()];
    std::os::unix::fs::symlink("hello-tool", dir.join("existing")).unwrap();
    let ranges = ufw_kit::cloudflare::embedded_fallback();
    apply_template(&template, &ranges, &world.deps, &world.paths).unwrap();

    assert_eq!(
        std::fs::read_link(dir.join("hello")).unwrap(),
        std::path::Path::new("hello-tool")
    );
    std::fs::remove_file(dir.join("changed")).unwrap();
    std::fs::write(dir.join("changed"), "user file").unwrap();
    let rolled = rollback_template(
        "direct-uninstall",
        &world.deps,
        &world.paths,
        RollbackOptions {
            uninstall_packages: true,
        },
    )
    .unwrap();
    assert!(!dir.join("hello").is_symlink());
    assert!(dir.join("existing").is_symlink());
    assert_eq!(
        std::fs::read_to_string(dir.join("changed")).unwrap(),
        "user file"
    );
    assert!(rolled.packages_failed.is_empty(), "{rolled:?}");
    assert_eq!(rolled.packages_uninstalled.len(), 1, "{rolled:?}");
    assert!(
        rolled.packages_uninstalled[0].contains("hello-tool"),
        "{rolled:?}"
    );
    assert!(
        rolled.packages_left.is_empty(),
        "uninstall mode reports nothing left: {rolled:?}"
    );
    assert!(
        !world
            .direct_dir
            .as_ref()
            .unwrap()
            .path()
            .join("hello-tool")
            .exists(),
        "the installed binary must be gone"
    );
    assert!(
        !world.paths.state_dir.join("direct-uninstall.json").exists(),
        "the apply record must be removed"
    );
}

/// Default rollback keeps the packages and reports them left-installed.
#[test]
fn rollback_without_uninstall_reports_packages_left() {
    let world = fake_world();
    let template = parse_str(
        "template = \"1\"\nid = \"pkg-left\"\nname = \"n\"\n[[packages]]\nname = \"hello-fake\"\nmethod = \"cargo\"\n",
    )
    .unwrap();
    let ranges = ufw_kit::cloudflare::embedded_fallback();
    apply_template(&template, &ranges, &world.deps, &world.paths).unwrap();

    let rolled = rollback_template(
        "pkg-left",
        &world.deps,
        &world.paths,
        RollbackOptions::default(),
    )
    .unwrap();
    assert_eq!(rolled.packages_left, vec!["hello-fake".to_string()]);
    assert!(
        rolled.packages_uninstalled.is_empty(),
        "default mode uninstalls nothing: {rolled:?}"
    );
    assert!(rolled.packages_failed.is_empty(), "{rolled:?}");
}

/// A recorded package the facade knows nothing about (record gone, or a
/// legacy record without manifest keys) degrades to a per-package failure
/// line: the rule and service undo still run, and the state file is
/// retained with ONLY the failed package so a retry can replay it.
#[test]
fn rollback_uninstall_degrades_to_failure_lines_without_blocking_the_undo() {
    let world = fake_world();
    let state = serde_json::json!({
        "template_id": "ghost",
        "applied_at": 1,
        "rule_comments": ["toride:tpl:ghost:0:"],
        "backup_dir": null,
        "packages_installed": ["ghost-pkg"],
        "services_started": ["ghost.service"],
        "services_deployed": [],
        "services_enabled": []
    });
    std::fs::create_dir_all(&world.paths.state_dir).unwrap();
    std::fs::write(
        world.paths.state_dir.join("ghost.json"),
        serde_json::to_string_pretty(&state).unwrap(),
    )
    .unwrap();

    let rolled = rollback_template(
        "ghost",
        &world.deps,
        &world.paths,
        RollbackOptions {
            uninstall_packages: true,
        },
    )
    .unwrap();
    assert_eq!(rolled.rules_deleted.len(), 1, "{rolled:?}");
    assert!(
        rolled
            .service_actions
            .iter()
            .any(|a| a.contains("ghost.service")),
        "the service undo must still run: {rolled:?}"
    );
    assert_eq!(rolled.packages_failed.len(), 1, "{rolled:?}");
    assert!(
        rolled.packages_failed[0].contains("ghost-pkg"),
        "the unrecorded package must degrade to a failure line: {rolled:?}"
    );
    assert!(
        rolled.packages_uninstalled.is_empty(),
        "the unrecorded package cannot uninstall: {rolled:?}"
    );
    let body = std::fs::read_to_string(world.paths.state_dir.join("ghost.json"))
        .expect("a failed package rollback retains the apply record for retry");
    let remaining: super::exec::TemplateApplyState = serde_json::from_str(&body).unwrap();
    assert_eq!(remaining.packages_installed, vec!["ghost-pkg".to_string()]);
    assert!(
        remaining.rule_comments.is_empty(),
        "the firewall undo already succeeded and must not replay: {remaining:?}"
    );
    assert!(
        remaining.services_started.is_empty(),
        "the successful service undo must not replay: {remaining:?}"
    );
}

/// A direct package whose plan refuses (an archive the pipeline cannot
/// extract) degrades to a package failure line at exec time, without any
/// network activity.
#[test]
fn failed_direct_plan_degrades_to_a_package_failure_line() {
    let world = fake_world();
    let template = direct_exec_template(
        "direct-refused",
        "https://never-contacted.invalid/hello-tool.tar.bz2",
    );
    let ranges = ufw_kit::cloudflare::embedded_fallback();

    let outcome = apply_template(&template, &ranges, &world.deps, &world.paths).unwrap();
    assert!(
        outcome.packages_installed.is_empty(),
        "a refused plan installs nothing: {outcome:?}"
    );
    assert_eq!(outcome.packages_failed.len(), 1, "{outcome:?}");
    assert!(
        outcome.packages_failed[0].contains("cannot extract"),
        "{outcome:?}"
    );
    let body = std::fs::read_to_string(world.paths.state_dir.join("direct-refused.json")).unwrap();
    let state: super::exec::TemplateApplyState = serde_json::from_str(&body).unwrap();
    assert!(
        state.packages_installed.is_empty(),
        "the refused package must not be recorded as installed"
    );
}

/// A failing hint (here: missing parent directory) must be recorded in
/// `outcome.failed` and must NOT abort the row: later steps still run.
#[test]
fn setup_row_continues_past_a_failing_hint_and_records_it() {
    let world = fake_world();
    let dir = TempDir::new().unwrap();
    let bad_path = dir.path().join("absent").join("hint.conf");
    let good_path = dir.path().join("good.conf");
    let hint = |id: &'static str, path: std::path::PathBuf| {
        crate::setup_bundles::InstallAction::Hint(crate::setup_bundles::ConfigHint {
            id,
            title: "Test hint",
            content: "wrapper = \"sccache\"\n",
            path: path.display().to_string(),
            shell: None,
            on_exists: crate::setup_bundles::OnExists::Skip,
        })
    };
    let actions = vec![
        hint("bad-hint", bad_path.clone()),
        hint("good-hint", good_path.clone()),
        crate::setup_bundles::InstallAction::Manual {
            instructions: "run me by hand",
        },
    ];

    let outcome = apply_setup_row("hint-row", &actions, &world.deps, &world.paths).unwrap();
    assert_eq!(outcome.failed.len(), 1, "{outcome:?}");
    assert!(outcome.failed[0].contains("bad-hint"), "{outcome:?}");
    assert_eq!(outcome.hints_written, vec![good_path]);
    assert!(outcome.hints_skipped.is_empty(), "{outcome:?}");
    assert_eq!(outcome.manual, vec!["run me by hand".to_string()]);
}

/// A rollback whose service stop fails retains the apply record with
/// only the un-undone work; a retry (here the FIFO fake's next response
/// succeeds) completes and removes the record.
#[test]
fn failing_service_rollback_retains_state_and_retry_succeeds() {
    let service_fake = toride_runner::FakeRunner::new()
        .push_result(Err(toride_runner::Error::Other(
            "simulated stop failure".into(),
        )))
        .push_response(toride_runner::CommandOutput::new(
            String::new(),
            String::new(),
            Some(0),
        ));
    let world = fake_world_with(ufw_status_fake(), Arc::new(service_fake));
    let state = serde_json::json!({
        "template_id": "svc-retry",
        "applied_at": 1,
        "rule_comments": ["toride:tpl:svc-retry:0:"],
        "backup_dir": "/tmp/svc-retry-backup",
        "packages_installed": [],
        "sshd_applied": ["set MaxAuthTries = \"3\""]
        ,
        "services_started": ["fake.service"],
        "services_deployed": [],
        "services_enabled": []
    });
    std::fs::create_dir_all(&world.paths.state_dir).unwrap();
    std::fs::write(
        world.paths.state_dir.join("svc-retry.json"),
        serde_json::to_string_pretty(&state).unwrap(),
    )
    .unwrap();

    let first = rollback_template(
        "svc-retry",
        &world.deps,
        &world.paths,
        RollbackOptions::default(),
    )
    .unwrap();
    assert_eq!(first.service_failures.len(), 1, "{first:?}");
    assert!(
        first.service_failures[0].contains("fake.service"),
        "{first:?}"
    );

    let body = std::fs::read_to_string(world.paths.state_dir.join("svc-retry.json"))
        .expect("a failed rollback retains the apply record for retry");
    let remaining: super::exec::TemplateApplyState = serde_json::from_str(&body).unwrap();
    assert_eq!(remaining.services_started, vec!["fake.service".to_string()]);
    assert!(remaining.rule_comments.is_empty(), "{remaining:?}");
    assert!(remaining.backup_dir.is_none(), "{remaining:?}");
    assert_eq!(
        remaining.sshd_applied,
        vec!["set MaxAuthTries = \"3\"".to_string()]
    );

    let retried = rollback_template(
        "svc-retry",
        &world.deps,
        &world.paths,
        RollbackOptions::default(),
    )
    .unwrap();
    assert!(retried.service_failures.is_empty(), "{retried:?}");
    assert!(
        retried
            .service_actions
            .iter()
            .any(|a| a.contains("stopped fake.service")),
        "{retried:?}"
    );
    assert!(!world.paths.state_dir.join("svc-retry.json").exists());
}

/// Re-applying a template whose packages now report `Present` must not
/// rewrite `packages_installed` to empty: the prior record's packages
/// stay recorded for rollback.
#[test]
fn reapply_preserves_previously_recorded_packages() {
    let world = fake_world();
    let prior = serde_json::json!({
        "template_id": "reapply-pkg",
        "applied_at": 1,
        "rule_comments": [],
        "backup_dir": null,
        "packages_installed": ["keep-me"],
        "packages_installed_ids": ["keep-me"],
        "services_deployed": [],
        "services_enabled": [],
        "services_started": []
    });
    std::fs::create_dir_all(&world.paths.state_dir).unwrap();
    std::fs::write(
        world.paths.state_dir.join("reapply-pkg.json"),
        serde_json::to_string_pretty(&prior).unwrap(),
    )
    .unwrap();
    let template = parse_str(
        "template = \"1\"\nid = \"reapply-pkg\"\nname = \"n\"\n[[packages]]\nname = \"hello-fake\"\nmethod = \"cargo\"\n",
    )
    .unwrap();
    let ranges = ufw_kit::cloudflare::embedded_fallback();

    apply_template(&template, &ranges, &world.deps, &world.paths).unwrap();

    let body = std::fs::read_to_string(world.paths.state_dir.join("reapply-pkg.json")).unwrap();
    let state: super::exec::TemplateApplyState = serde_json::from_str(&body).unwrap();
    assert!(
        state.packages_installed.contains(&"keep-me".to_string()),
        "re-apply must preserve prior packages_installed: {state:?}"
    );
}

/// Exec-level bun/pnpm: a template declaring both methods applies
/// through the fake world (no package failures) and rolls back cleanly.
#[test]
fn bun_and_pnpm_template_applies_and_rolls_back_through_the_fake_world() {
    // Backend detection probes the real PATH (`which bun`/`pnpm`); stub
    // executables on a prepended PATH attach both backends. The commands
    // themselves still run through the fake world runner, never the stubs.
    struct RestorePath(Option<std::ffi::OsString>);
    impl Drop for RestorePath {
        fn drop(&mut self) {
            // SAFETY: declared after the lock guard, so this runs first and
            // the lock is still held.
            unsafe {
                match &self.0 {
                    Some(value) => std::env::set_var("PATH", value),
                    None => std::env::remove_var("PATH"),
                }
            }
        }
    }

    let _guard = crate::test_env::lock_blocking();
    let stub_dir = TempDir::new().unwrap();
    for name in ["bun", "pnpm"] {
        let stub = stub_dir.path().join(name);
        std::fs::write(&stub, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
    let original_path = std::env::var_os("PATH");
    let mut path_entries = vec![stub_dir.path().to_path_buf()];
    if let Some(original) = &original_path {
        path_entries.extend(std::env::split_paths(original));
    }
    // SAFETY: the crate env lock is held for the whole test, so no other test
    // in this binary reads or writes the environment meanwhile.
    unsafe { std::env::set_var("PATH", std::env::join_paths(path_entries).unwrap()) };
    let _restore = RestorePath(original_path);
    let world = verified_world();
    let template = parse_str(
        "template = \"1\"\nid = \"bun-pnpm-exec\"\nname = \"n\"\n[[packages]]\nname = \"typescript\"\nmethod = \"bun\"\nversion = \"5.4.5\"\n[[packages]]\nname = \"@types/node\"\nmethod = \"pnpm\"\n",
    )
    .unwrap();
    let ranges = ufw_kit::cloudflare::embedded_fallback();

    let outcome = apply_template(&template, &ranges, &world.deps, &world.paths).unwrap();
    assert!(outcome.packages_failed.is_empty(), "{outcome:?}");
    assert_eq!(
        outcome.packages_installed.len() + outcome.packages_present.len(),
        2,
        "both the bun and the pnpm package must be accounted for: {outcome:?}"
    );
    assert!(world.paths.state_dir.join("bun-pnpm-exec.json").exists());

    let rolled = rollback_template(
        "bun-pnpm-exec",
        &world.deps,
        &world.paths,
        RollbackOptions::default(),
    )
    .unwrap();
    assert!(rolled.service_failures.is_empty(), "{rolled:?}");
    assert!(rolled.packages_failed.is_empty(), "{rolled:?}");
    assert!(!world.paths.state_dir.join("bun-pnpm-exec.json").exists());
}

/// The sshd seam pins incremental persistence: step 1 succeeds and is
/// persisted to the apply record before step 2 fails.
#[test]
fn sshd_steps_persist_each_success_before_a_later_failure() {
    let world = fake_world();
    let mut state = super::exec::TemplateApplyState {
        template_id: "sshd-persist".to_string(),
        applied_at: 1,
        rule_comments: Vec::new(),
        sshd_applied: Vec::new(),
        backup_dir: None,
        packages_installed: Vec::new(),
        packages_installed_ids: Vec::new(),
        services_deployed: Vec::new(),
        services_enabled: Vec::new(),
        services_started: Vec::new(),
        journal: super::workflow::Journal::default(),
    };
    let mut outcome = super::exec::ApplyOutcome::default();
    let steps = vec![
        SshdSetting::PasswordAuthentication(YesNo::No),
        SshdSetting::MaxAuthTries(3),
    ];
    let mut calls = 0;
    let result = super::exec::apply_sshd_steps(
        &steps,
        "sshd-persist",
        &mut state,
        &mut outcome,
        &world.paths,
        |_| {
            calls += 1;
            if calls == 1 {
                Ok(())
            } else {
                Err(toride_ssh::Error::HomeNotFound)
            }
        },
    );
    assert!(
        matches!(result, Err(TemplateError::Exec(ref id, _)) if id == "sshd-persist"),
        "the second step's failure must abort: {result:?}"
    );
    let body = std::fs::read_to_string(world.paths.state_dir.join("sshd-persist.json"))
        .expect("the successful first sshd step must be persisted");
    let persisted: super::exec::TemplateApplyState = serde_json::from_str(&body).unwrap();
    assert_eq!(
        persisted.sshd_applied,
        vec!["set PasswordAuthentication = \"no\"".to_string()]
    );
    assert_eq!(outcome.sshd_actions.len(), 1);
}

#[test]
fn direct_archive_commands_are_validated() {
    let base = direct_toml("tool", "https://example.test/tool.tar.gz", HELLO_SHA256);
    let tpl = parse_str(&format!("{base}\nbinary = 'tool'\naliases = ['t']")).unwrap();
    assert_eq!(
        package_app(&tpl.packages[0], &Target::host()).binaries,
        ["tool"]
    );
    for invalid in [
        "binary = '../tool'",
        "aliases = ['t']",
        "binary = 'tool'\naliases = ['/etc/file']",
        "binary = 'tool'\naliases = ['tool']",
    ] {
        assert!(parse_str(&format!("{base}\n{invalid}")).is_err());
    }
}

#[test]
fn successful_manager_exit_without_inventory_is_unhealthy() {
    let world = fake_world();
    let t=parse_str("template='1'\nid='missing'\nname='Missing'\n[[packages]]\nname='hello-fake'\nmethod='cargo'").unwrap();
    let outcome = apply_template(
        &t,
        &ufw_kit::cloudflare::embedded_fallback(),
        &world.deps,
        &world.paths,
    )
    .unwrap();
    assert_eq!(outcome.packages_failed.len(), 1);
    let state = outcome.state.unwrap();
    assert_eq!(
        state.journal.steps["hello-fake"].status,
        super::workflow::Status::Unhealthy
    );
    assert_eq!(state.packages_installed, ["hello-fake"]);
}
