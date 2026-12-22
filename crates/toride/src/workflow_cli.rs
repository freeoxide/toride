//! Noninteractive entry points for the same workflow used by Templates.
use color_eyre::eyre::{Result, ensure, eyre};
use std::{collections::BTreeSet, env, fs, path::Path};
use toride::user_templates::{
    ExecDeps, ExecPaths, UserTemplate,
    exec::recovery::{
        blockers, checkpoint, inspect_health, migration_plan, privilege_blocker, repair_hint,
        run_template_selected,
    },
    parse_template, plan_target, preview, uses_cloudflare,
    workflow::{Mode, Status},
};
use ufw_kit::cloudflare::{embedded_fallback, fetch_cloudflare_ranges_with_defaults};

const USAGE: &str = "toride plan FILE | migrate FILE | health FILE [--history] [--live] | apply FILE --yes [--bootstrap] | resume FILE --yes | heal FILE --yes [--step STEP]...";

fn show_plan(t: &UserTemplate) -> Result<()> {
    let preview = preview(t, &embedded_fallback(), &plan_target())?;
    println!(
        "{} · {:?} checks · up to {} direct download retries",
        t.name, t.workflow.policy.verification, t.workflow.policy.retries
    );
    for step in &t.workflow.steps {
        println!(
            "{} {:?}  requires {:?}  check {:?}",
            step.key, step.kind, step.needs, step.health
        );
    }
    for pkg in preview.packages {
        println!(
            "{}  {}",
            pkg.name,
            pkg.plan.unwrap_or_else(|why| format!("REFUSED {why}"))
        );
    }
    for file in preview.files {
        println!("Create if missing  {}", file.path);
    }
    for action in preview
        .firewall
        .iter()
        .chain(&preview.sshd)
        .chain(&preview.services)
    {
        println!("Privileged  {action}");
    }
    if let Some(note) = privilege_blocker(t) {
        println!("Permission  {note}");
    }
    for warning in preview.warnings {
        println!("Warning  {warning}");
    }
    for manual in preview.manual {
        println!("Manual  {manual}");
    }
    Ok(())
}

fn health(t: &UserTemplate, paths: &ExecPaths, history: bool, live: bool) -> Result<()> {
    if live {
        let items = inspect_health(t, &ExecDeps::system(), paths)?;
        let mut complete = true;
        println!("Live health for {}", t.id);
        for item in &items {
            let recorded = item
                .recorded
                .as_ref()
                .map_or_else(|| "none".into(), |r| format!("{:?}", r.status));
            let version = item
                .recorded
                .as_ref()
                .and_then(|r| r.version.as_deref())
                .unwrap_or("unknown");
            println!(
                "{}  live {:?}  recorded {recorded}  version {version}",
                item.key, item.live
            );
            if let Some(diag) = &item.diagnostic {
                println!("  {diag}");
            }
            if let Some(hint) = repair_hint(item.live, item.previous_good_version.as_deref()) {
                println!("  {hint}");
            }
            complete &= item.live == Status::Complete;
        }
        ensure!(complete, "live health incomplete");
        return Ok(());
    }
    let state = checkpoint(t, paths)?.ok_or_else(|| eyre!("no checkpoint for {}", t.id))?;
    if history {
        for event in &state.journal.history {
            println!(
                "{} {} {:?} {:?}",
                event.report.time, event.key, event.report.status, event.report.version
            );
        }
    }
    ensure!(
        state.journal.revision == t.workflow.revision,
        "template changed since last apply"
    );
    let mut complete = true;
    println!("Last recorded results for {}", t.id);
    for step in &t.workflow.steps {
        if let Some(report) = state.journal.steps.get(&step.key) {
            println!(
                "{}  {:?}  attempts {}  version {}",
                step.key,
                report.status,
                report.attempts,
                report.version.as_deref().unwrap_or("unknown")
            );
            let prev = state
                .journal
                .history
                .iter()
                .rev()
                .find(|event| {
                    event.key == step.key
                        && event.report.status == Status::Complete
                        && event.report.version.is_some()
                        && event.report.version != report.version
                })
                .and_then(|event| event.report.version.as_deref());
            if let Some(hint) = repair_hint(report.status, prev) {
                println!("  {hint}");
            }
            complete &= report.status == Status::Complete;
        } else {
            println!("{}  pending", step.key);
            complete = false;
        }
    }
    ensure!(complete, "workflow incomplete");
    Ok(())
}

fn show_migrations(t: &UserTemplate, paths: &ExecPaths) -> Result<()> {
    let items = migration_plan(t, &ExecDeps::system(), paths)?;
    if items.is_empty() {
        println!("No migrations required for {}", t.id);
        return Ok(());
    }
    println!("Migration plan for {}", t.id);
    for item in items {
        println!(
            "{} ({})  {:?}  {} -> {}",
            item.key,
            item.package,
            item.kind,
            item.current_backend.as_deref().unwrap_or("none"),
            item.requested_backend
        );
        if item.current_version.is_some() || item.requested_version.is_some() {
            println!(
                "  version {} -> {}",
                item.current_version.as_deref().unwrap_or("unknown"),
                item.requested_version.as_deref().unwrap_or("unpinned")
            );
        }
        println!("  {}", item.guidance);
    }
    Ok(())
}

fn parse_heal_flags(flags: &[String]) -> Result<(bool, BTreeSet<String>)> {
    let mut yes = false;
    let mut steps = BTreeSet::new();
    let mut iter = flags.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--yes" => yes = true,
            "--step" => {
                let name = iter.next().ok_or_else(|| eyre!(USAGE))?;
                steps.insert(name.clone());
            }
            _ => return Err(eyre!(USAGE)),
        }
    }
    Ok((yes, steps))
}

fn parse_run_flags(
    verb: &str,
    flags: &[String],
) -> Result<(Option<Mode>, Option<BTreeSet<String>>, bool)> {
    let bootstrap = flags == ["--yes", "--bootstrap"] || flags == ["--bootstrap", "--yes"];
    let (mode, only_steps) = match verb {
        "plan" => {
            ensure!(flags.is_empty(), USAGE);
            (None, None)
        }
        "apply" => {
            if bootstrap {
                ensure!(
                    cfg!(target_os = "macos"),
                    "--bootstrap is only supported on macOS"
                );
            } else {
                ensure!(flags == ["--yes"], USAGE);
            }
            (Some(Mode::Apply), None)
        }
        "resume" => {
            ensure!(flags == ["--yes"], USAGE);
            (Some(Mode::Resume), None)
        }
        "heal" => {
            let (yes, steps) = parse_heal_flags(flags)?;
            ensure!(yes, USAGE);
            (
                Some(Mode::Heal),
                if steps.is_empty() { None } else { Some(steps) },
            )
        }
        _ => return Err(eyre!(USAGE)),
    };
    Ok((mode, only_steps, bootstrap))
}

pub(super) fn run(verb: &str) -> Result<()> {
    let args: Vec<_> = env::args().skip(2).collect();
    if args == ["--help"] {
        println!("{USAGE}");
        return Ok(());
    }
    let Some((file, flags)) = args.split_first() else {
        return Err(eyre!(USAGE));
    };
    let t = parse_template(Path::new(file), &fs::read_to_string(file)?)?;
    let paths = ExecPaths::system().ok_or_else(|| eyre!("no application data directory"))?;
    if verb == "migrate" {
        ensure!(flags.is_empty(), USAGE);
        return show_migrations(&t, &paths);
    }
    if verb == "health" {
        let mut history = false;
        let mut live = false;
        for flag in flags {
            match flag.as_str() {
                "--history" => history = true,
                "--live" => live = true,
                _ => return Err(eyre!(USAGE)),
            }
        }
        return health(&t, &paths, history, live);
    }
    let (mode, only_steps, bootstrap) = parse_run_flags(verb, flags)?;
    show_plan(&t)?;
    let problems = blockers(&t);
    for problem in &problems {
        eprintln!("Blocked  {problem}");
    }
    let Some(mode) = mode else {
        ensure!(
            problems.is_empty(),
            "preflight found {} blockers",
            problems.len()
        );
        return Ok(());
    };
    if bootstrap && !problems.is_empty() {
        ensure!(
            problems.iter().all(|e| e.starts_with("missing manager ")),
            "resolve preflight blockers before bootstrap"
        );
        #[cfg(target_os = "macos")]
        for pkg in &t.packages {
            crate::mac_install::prepare_template(&pkg.method)?;
        }
    }
    let ranges = if uses_cloudflare(&t) {
        let cache = toride_fs::xdg::cache_dir().map(|p| p.join("toride/cloudflare"));
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(fetch_cloudflare_ranges_with_defaults(cache.as_deref()))
    } else {
        embedded_fallback()
    };
    let out = run_template_selected(&t, &ranges, &ExecDeps::system(), &paths, mode, only_steps.as_ref())?;
    for detail in &out.packages_failed {
        eprintln!("{detail}");
    }
    for warning in &out.warnings {
        eprintln!("Warning  {warning}");
    }
    let health_result = health(&t, &paths, false, false);
    if !out.packages_failed.is_empty() {
        let first = &out.packages_failed[0];
        let extra = out.packages_failed.len() - 1;
        if extra > 0 {
            return Err(eyre!("package failed: {first} (+{extra} more)"));
        }
        return Err(eyre!("package failed: {first}"));
    }
    health_result
}
