//! macOS cask installation. macOS owns all credential prompts.
use color_eyre::eyre::{Result, ensure, eyre};
use std::{env, path::Path, process::Command};
use toride::user_templates::{TemplatePackage, package_app};
use toride_apps::{AppInstallOptions, Apps, AppsBlocking, EnsureAppOutcome, InstallMethod, Target};

const PKG: &str = "https://github.com/Homebrew/brew/releases/download/7.0.21/Homebrew.pkg";
const SHA256: &str = "e202a560faad3b2e81c734789dccdfd7bd60f511eff15861d9e9c4464cce773b";

fn valid_token(token: &str) -> bool {
    token.starts_with(|c: char| c.is_ascii_alphanumeric())
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-+@._".contains(&b))
}

fn tools_ready() -> bool {
    Command::new("/usr/bin/xcode-select")
        .arg("-p")
        .output()
        .is_ok_and(|o| o.status.success())
        && Command::new("/usr/bin/xcrun")
            .args(["--find", "git"])
            .output()
            .is_ok_and(|o| o.status.success())
}

fn checked(cmd: &mut Command) -> Result<()> {
    let status = cmd.status()?;
    ensure!(status.success(), "{cmd:?} exited with {status}");
    Ok(())
}

fn brew() -> Option<std::path::PathBuf> {
    toride_runner::discovery::find_binary("brew")
        .ok()
        .or_else(|| {
            ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"]
                .into_iter()
                .map(std::path::PathBuf::from)
                .find(|p| p.is_file())
        })
}

fn download(pkg: &Path) -> Result<()> {
    eprintln!("Downloading Homebrew from {PKG}");
    checked(
        Command::new("/usr/bin/curl")
            .args([
                "--proto",
                "=https",
                "-fsSL",
                "--retry",
                "2",
                "--max-time",
                "900",
                "-o",
            ])
            .arg(pkg)
            .arg(PKG),
    )?;
    Ok(())
}

fn verify(pkg: &Path) -> Result<()> {
    let digest = Command::new("/usr/bin/shasum")
        .args(["-a", "256"])
        .arg(pkg)
        .output()?;
    ensure!(
        digest.status.success()
            && std::str::from_utf8(&digest.stdout)?
                .split_whitespace()
                .next()
                == Some(SHA256),
        "Homebrew SHA-256 mismatch"
    );
    checked(
        Command::new("/usr/sbin/pkgutil")
            .arg("--check-signature")
            .arg(pkg),
    )?;
    checked(
        Command::new("/usr/sbin/spctl")
            .args(["-a", "-t", "install"])
            .arg(pkg),
    )?;
    Ok(())
}

fn latest_tools(list: &str) -> Option<&str> {
    list.lines()
        .filter_map(|line| {
            let label = line.trim().strip_prefix("* Label: ")?;
            let suffix = label.strip_prefix("Command Line Tools for Xcode ")?;
            let version = suffix
                .split('-')
                .next()?
                .split('.')
                .map(str::parse::<u32>)
                .collect::<Result<Vec<_>, _>>()
                .ok()?;
            Some((version, label))
        })
        .max_by_key(|(v, _)| v.clone())
        .map(|(_, label)| label)
}

const AUTHORIZE: &str = r#"on run argv
    set cmd to "/bin/sh -c " & quoted form of (item 1 of argv) & " toride"
    repeat with i from 2 to 4
        set cmd to cmd & " " & quoted form of (item i of argv)
    end repeat
    do shell script cmd with administrator privileges with prompt (item 5 of argv)
end run"#;

fn bootstrap() -> Result<()> {
    let need_brew = brew().is_none();
    let need_tools = !tools_ready();
    let prompt = match (need_tools, need_brew) {
        (false, false) => return Ok(()),
        (true, true) => "Toride needs permission to install Apple Command Line Tools and Homebrew.",
        (true, false) => "Toride needs permission to install Apple Command Line Tools.",
        (false, true) => "Toride needs permission to install Homebrew.",
    };
    let label = if need_tools {
        let list = Command::new("/usr/sbin/softwareupdate")
            .arg("--list")
            .env("LC_ALL", "C")
            .output()?;
        ensure!(
            list.status.success(),
            "Apple Software Update could not list available tools"
        );
        latest_tools(std::str::from_utf8(&list.stdout)?)
            .ok_or_else(|| eyre!("Apple did not offer Command Line Tools. Check Software Update."))?
            .to_owned()
    } else {
        String::new()
    };
    let dir = tempfile::tempdir()?;
    let pkg = dir.path().join("Homebrew.pkg");
    if need_brew {
        let cache = toride_fs::xdg::cache_dir().map(|p| p.join("toride/Homebrew-7.0.21.pkg"));
        if let Some(source) = cache.filter(|p| p.is_file()) {
            std::fs::copy(source, &pkg)?;
        } else {
            download(&pkg)?;
        }
        verify(&pkg)?;
    }
    eprintln!("{prompt}");
    let status = Command::new("/usr/bin/osascript")
        .args([
            "-e",
            AUTHORIZE,
            include_str!("mac_prerequisites.sh"),
            &label,
        ])
        .arg(if need_brew {
            pkg.as_path()
        } else {
            Path::new("")
        })
        .args([SHA256, prompt])
        .status()?;
    ensure!(
        status.success(),
        "macOS authorization cancelled or prerequisite installation failed"
    );
    ensure!(
        tools_ready() && brew().is_some(),
        "Prerequisites incomplete. Retry with --bootstrap"
    );
    Ok(())
}

#[test]
fn selects_only_latest_apple_tools() {
    assert_eq!(
        latest_tools(
            "* Label: macOS 27\n* Label: Command Line Tools for Xcode 26.10-26.10\n* Label: Command Line Tools for Xcode 26.9-26.9"
        ),
        Some("Command Line Tools for Xcode 26.10-26.10")
    );
    assert_eq!(latest_tools("* Label: Safari"), None);
}

pub(super) fn run() -> Result<()> {
    let usage = "Usage: toride install --cask TOKEN [--bootstrap]";
    let args: Vec<_> = env::args().skip(2).collect();
    ensure!(
        matches!(args.len(), 2 | 3)
            && args[0] == "--cask"
            && valid_token(&args[1])
            && (args.len() == 2 || args[2] == "--bootstrap"),
        "{usage}"
    );
    let token = &args[1];
    if args.len() == 3 {
        bootstrap()?;
    }
    let binary = brew().ok_or_else(|| eyre!("Missing Homebrew. Retry with --bootstrap"))?;
    if toride_runner::discovery::find_binary("brew").is_err() {
        // Restart with a process-local PATH so detection and execution agree.
        use std::os::unix::process::CommandExt;
        let path = env::var_os("PATH").unwrap_or_default();
        let paths = std::iter::once(
            binary
                .parent()
                .ok_or_else(|| eyre!("Invalid brew path"))?
                .to_owned(),
        )
        .chain(env::split_paths(&path));
        ensure!(
            std::os::unix::fs::PermissionsExt::mode(&binary.metadata()?.permissions()) & 0o111 != 0,
            "brew is not executable"
        );
        return Err(Command::new(env::current_exe()?)
            .args(["install", "--cask", token])
            .env("PATH", env::join_paths(paths)?)
            .exec()
            .into());
    }
    let app = package_app(
        &TemplatePackage {
            name: token.clone(),
            method: InstallMethod::Homebrew {
                token: token.clone(),
                cask: true,
            },
        },
        &Target::host(),
    );
    let runner = toride_apps::CommandRunner::builder()
        .runner(std::sync::Arc::new(
            toride_runner::DuctRunner::builder()
                .default_timeout(std::time::Duration::from_secs(1800))
                .build(),
        ))
        .build();
    // First launch can print Ruby download progress. Complete it on a command
    // that succeeds with an empty inventory before probing individual tokens.
    runner.run_checked_sync(toride_apps::command(
        "brew",
        ["list", "--cask", "--versions"],
    ))?;
    let mut apps = AppsBlocking::new(Apps::builder().runner(runner).detect_backends()?.build()?);
    eprintln!("Installing {token} through Toride's Homebrew backend");
    match apps.ensure_installed(&app, AppInstallOptions::new())? {
        EnsureAppOutcome::Installed { .. } => println!("Installed {token}"),
        EnsureAppOutcome::AlreadyPresent(_) => println!("{token} already present"),
    }
    Ok(())
}

#[test]
fn cask_tokens_exclude_options_and_paths() {
    assert!(valid_token("google-chrome"));
    for bad in ["", "--force", "../foo", "x;y", "a b"] {
        assert!(!valid_token(bad));
    }
}
