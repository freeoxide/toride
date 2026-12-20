//! Noninteractive entry points for the same workflow used by Templates.
use color_eyre::eyre::{Result, ensure, eyre};
use std::{env, fs, path::Path};
use toride::user_templates::{
    ExecDeps, ExecPaths, UserTemplate,
    exec::recovery::{blockers, checkpoint, run_template},
    parse_template, plan_target, preview, uses_cloudflare,
    workflow::{Mode, Status},
};
use ufw_kit::cloudflare::{embedded_fallback, fetch_cloudflare_ranges_with_defaults};

const USAGE: &str = "toride plan FILE | health FILE [--history] | apply FILE --yes [--bootstrap] | resume FILE --yes | heal FILE --yes";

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
    for warning in preview.warnings {
        println!("Warning  {warning}");
    }
    for manual in preview.manual {
        println!("Manual  {manual}");
    }
    Ok(())
}

fn health(t: &UserTemplate, paths: &ExecPaths, history: bool) -> Result<()> {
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
            if report.status == Status::Unhealthy
                && let Some(last) = state.journal.history.iter().rev().find(|event| {
                    event.key == step.key
                        && event.report.status == Status::Complete
                        && event.report.version.is_some()
                        && event.report.version != report.version
                })
            {
                println!(
                    "  Previous successful version {}. Review compatibility before pinning it in the template.",
                    last.report.version.as_deref().unwrap_or_default()
                );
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
    if verb == "health" {
        ensure!(flags.is_empty() || flags == ["--history"], USAGE);
        return health(&t, &paths, !flags.is_empty());
    }
    show_plan(&t)?;
    let bootstrap = flags == ["--yes", "--bootstrap"] || flags == ["--bootstrap", "--yes"];
    let problems = blockers(&t);
    for problem in &problems {
        eprintln!("Blocked  {problem}");
    }
    if verb == "plan" {
        ensure!(flags.is_empty(), USAGE);
        ensure!(
            problems.is_empty(),
            "preflight found {} blockers",
            problems.len()
        );
        return Ok(());
    }
    ensure!(
        flags == ["--yes"] || (verb == "apply" && bootstrap && cfg!(target_os = "macos")),
        USAGE
    );
    if bootstrap {
        ensure!(
            problems.iter().all(|e| e.starts_with("missing manager ")),
            "resolve preflight blockers before bootstrap"
        );
        #[cfg(target_os = "macos")]
        for pkg in &t.packages {
            crate::mac_install::prepare_template(&pkg.method)?;
        }
    }
    let mode = match verb {
        "apply" => Mode::Apply,
        "resume" => Mode::Resume,
        "heal" => Mode::Heal,
        _ => return Err(eyre!(USAGE)),
    };
    let ranges = if uses_cloudflare(&t) {
        let cache = toride_fs::xdg::cache_dir().map(|p| p.join("toride/cloudflare"));
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(fetch_cloudflare_ranges_with_defaults(cache.as_deref()))
    } else {
        embedded_fallback()
    };
    let out = run_template(&t, &ranges, &ExecDeps::system(), &paths, mode)?;
    for detail in &out.packages_failed {
        eprintln!("{detail}");
    }
    for warning in &out.warnings {
        eprintln!("Warning  {warning}");
    }
    health(&t, &paths, false)
}
