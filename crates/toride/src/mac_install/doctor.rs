use super::{AdminPrompt, bootstrap, brew, extract_host, provision, remote, tools_ready};
use color_eyre::eyre::{Result, ensure, eyre};
use std::{
    env,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const USAGE: &str =
    "Usage: toride doctor [--host SSH_HOST] [--fix] [--admin-prompt gui|terminal|stdin]";
const BREW_CONFIG_TIMEOUT: Duration = Duration::from_secs(60);

struct DoctorReport {
    tools_ok: bool,
    brew_path: Option<std::path::PathBuf>,
    brew_on_path: bool,
    brew_runtime_ok: bool,
}

fn check_brew_runtime(binary: &Path) -> bool {
    let Ok(mut child) = Command::new(binary)
        .arg("config")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let deadline = Instant::now() + BREW_CONFIG_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
            Ok(None) | Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

fn inspect() -> DoctorReport {
    let tools_ok = tools_ready();
    let brew_path = brew();
    let brew_on_path = toride_runner::discovery::find_binary("brew").is_ok();
    let brew_runtime_ok = brew_path.as_deref().is_some_and(check_brew_runtime);
    DoctorReport {
        tools_ok,
        brew_path,
        brew_on_path,
        brew_runtime_ok,
    }
}

fn print_report(report: &DoctorReport) {
    println!(
        "{} Apple Command Line Tools",
        if report.tools_ok { "[ok]" } else { "[missing]" }
    );
    match &report.brew_path {
        Some(path) => println!("[ok] Homebrew installed ({})", path.display()),
        None => println!("[missing] Homebrew installed"),
    }
    println!(
        "{} Homebrew on SSH/shell PATH",
        if report.brew_on_path {
            "[ok]"
        } else {
            "[missing]"
        }
    );
    if report.brew_path.is_some() {
        println!(
            "{} Homebrew runtime initialized",
            if report.brew_runtime_ok {
                "[ok]"
            } else {
                "[fail]"
            }
        );
    }
}

fn parse_flags(args: &[String]) -> Result<(bool, AdminPrompt)> {
    let mut fix = false;
    let mut auth = AdminPrompt::Gui;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--fix" => fix = true,
            "--admin-prompt" => {
                let mode = iter.next().ok_or_else(|| eyre!("{USAGE}"))?;
                auth = match mode.as_str() {
                    "gui" => AdminPrompt::Gui,
                    "terminal" => AdminPrompt::Terminal,
                    "stdin" => AdminPrompt::Stdin,
                    _ => return Err(eyre!("{USAGE}")),
                };
            }
            _ => return Err(eyre!("{USAGE}")),
        }
    }
    Ok((fix, auth))
}

fn apply_fixes(report: &DoctorReport, auth: AdminPrompt) -> Result<()> {
    if !report.tools_ok || report.brew_path.is_none() {
        bootstrap(auth)?;
    }
    if let Some(binary) = brew() {
        if toride_runner::discovery::find_binary("brew").is_err()
            && let Some(dir) = binary.parent()
            && matches!(dir.to_str(), Some("/opt/homebrew/bin" | "/usr/local/bin"))
        {
            provision::persist_dir(dir)?;
        }
        let status = Command::new(&binary).arg("config").status()?;
        ensure!(status.success(), "brew config exited with {status}");
    }
    Ok(())
}

pub(super) fn run() -> Result<()> {
    let args: Vec<_> = env::args().skip(2).collect();
    if args == ["--help"] {
        println!("{USAGE}");
        return Ok(());
    }
    let (host, rest) = extract_host(args)?;
    if let Some(host) = host {
        return remote::run(&host, "doctor", &rest);
    }
    let (fix, auth) = parse_flags(&rest)?;
    let mut report = inspect();
    if fix {
        apply_fixes(&report, auth)?;
        report = inspect();
        print_report(&report);
        if !report.brew_on_path {
            eprintln!(
                "Note: Homebrew is still not on PATH for this shell; open a new shell or reload your shell profile."
            );
        }
        ensure!(
            report.tools_ok && report.brew_path.is_some() && report.brew_runtime_ok,
            "doctor --fix could not resolve all issues"
        );
        return Ok(());
    }
    print_report(&report);
    if !report.tools_ok
        || report.brew_path.is_none()
        || !report.brew_on_path
        || !report.brew_runtime_ok
    {
        return Err(eyre!(
            "environment check found issues; rerun with `toride doctor --fix`"
        ));
    }
    Ok(())
}

#[test]
fn parses_doctor_flags() {
    let args = |items: &[&str]| {
        items
            .iter()
            .map(|s| (*s).to_owned())
            .collect::<Vec<String>>()
    };
    assert_eq!(parse_flags(&args(&[])).unwrap(), (false, AdminPrompt::Gui));
    assert_eq!(
        parse_flags(&args(&["--fix", "--admin-prompt", "stdin"])).unwrap(),
        (true, AdminPrompt::Stdin)
    );
    assert!(parse_flags(&args(&["--unknown"])).is_err());
    assert!(parse_flags(&args(&["--admin-prompt"])).is_err());
}
