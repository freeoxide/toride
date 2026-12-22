mod doctor;
mod provision;
mod remote;
use color_eyre::eyre::{Result, ensure, eyre};
use std::{
    env,
    io::{IsTerminal, Write},
    path::Path,
    process::Command,
};
use toride::user_templates::{
    TemplatePackage, ensure_aliases, managed_package, package_app, parse_template,
};
use toride_apps::{AppInstallOptions, Apps, AppsBlocking, EnsureAppOutcome, InstallMethod, Target};

const PKG: &str = "https://github.com/Homebrew/brew/releases/download/7.0.21/Homebrew.pkg";
const SHA256: &str = "e202a560faad3b2e81c734789dccdfd7bd60f511eff15861d9e9c4464cce773b";
pub(super) const AUTH_SENTINEL: &str = "TORIDE_AUTH_REQUIRED";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AdminPrompt {
    Gui,
    Terminal,
    Stdin,
}

fn valid_token(token: &str) -> bool {
    token.starts_with(|c: char| c.is_ascii_alphanumeric())
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-+@._".contains(&b))
}

fn valid_brew_token(token: &str) -> bool {
    if valid_token(token) {
        return true;
    }
    let mut parts = token.split('/');
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some(owner), Some(tap), Some(name), None)
            if valid_token(owner) && valid_token(tap) && valid_token(name)
    )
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

fn run_sudo_prerequisites(
    sudo_args: &[&str],
    label: &str,
    need_brew: bool,
    pkg: &Path,
) -> Result<std::process::ExitStatus> {
    Ok(Command::new("/usr/bin/sudo")
        .args(sudo_args)
        .arg("/bin/sh")
        .arg("-c")
        .arg(include_str!("mac_prerequisites.sh"))
        .arg("toride")
        .arg(label)
        .arg(if need_brew { pkg } else { Path::new("") })
        .arg(SHA256)
        .status()?)
}

fn bootstrap(auth: AdminPrompt) -> Result<()> {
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
    let status = match auth {
        AdminPrompt::Terminal => {
            ensure!(
                std::io::stdin().is_terminal(),
                "--admin-prompt terminal needs an interactive SSH terminal"
            );
            eprintln!("macOS will ask for your administrator password in this terminal.");
            let mut sudo_auth = Command::new("/usr/bin/sudo").arg("-v").spawn()?;
            ensure!(sudo_auth.wait()?.success(), "sudo authorization failed");
            run_sudo_prerequisites(&["-n"], &label, need_brew, &pkg)?
        }
        AdminPrompt::Stdin => {
            let cached = Command::new("/usr/bin/sudo")
                .args(["-n", "-v"])
                .status()?
                .success();
            if cached {
                run_sudo_prerequisites(&["-n"], &label, need_brew, &pkg)?
            } else {
                eprintln!("{AUTH_SENTINEL}");
                let _ = std::io::stderr().flush();
                // why: macOS tty_tickets does not cache sudo -v across invocations without a TTY.
                run_sudo_prerequisites(&["-S", "-p", ""], &label, need_brew, &pkg)?
            }
        }
        AdminPrompt::Gui => Command::new("/usr/bin/osascript")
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
            .status()?,
    };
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

const USAGE: &str = "Usage: toride install [--host SSH_HOST] [--via brew|cask|mise|cargo|npm|bun|pnpm|pipx|uv|direct] NAME [--bootstrap] [--admin-prompt gui|terminal|stdin] [--no-path]
       toride install [--host SSH_HOST] --from PACKAGE.toml [--bootstrap] [--no-path]
       toride install [--host SSH_HOST] --cask TOKEN [--bootstrap] [--admin-prompt gui|terminal|stdin]";

fn from_template(path: &Path, text: &str) -> Result<TemplatePackage> {
    let mut template = parse_template(path, text)?;
    ensure!(
        template.packages.len() == 1
            && template.workflow.steps.iter().all(|s| s.health.is_none())
            && template.files.is_empty()
            && template.services.is_empty()
            && template.rules.is_empty()
            && template.presets.is_empty()
            && template.manual.is_empty()
            && template.sshd.is_empty(),
        "expected a package-only template with one package, use toride apply for health checks"
    );
    Ok(template.packages.remove(0))
}

fn resolve_with_options(
    args: &[String],
    bootstrap: bool,
    auth: AdminPrompt,
) -> Result<TemplatePackage> {
    if let [token] = args
        && valid_token(token)
        && let Some(root) = toride_fs::xdg::config_dir()
    {
        let file = root.join("toride/packages").join(format!("{token}.toml"));
        if file.try_exists()? {
            eprintln!("Using package definition {}", file.display());
            return from_template(&file, &std::fs::read_to_string(&file)?);
        }
    }
    let (method, token) = match args {
        [flag, path] if flag == "--from" => {
            return from_template(Path::new(path), &std::fs::read_to_string(path)?);
        }
        [flag, token] if flag == "--cask" => ("cask", token),
        [flag, method, token] if flag == "--via" => (method.as_str(), token),
        [token] => (
            match token.as_str() {
                "google-chrome" | "slack" | "visual-studio-code" => "cask",
                "herdr-core" => "direct",
                "node" | "python" | "go" => "mise",
                name if name.starts_with("node@")
                    || name.starts_with("python@")
                    || name.starts_with("go@") =>
                {
                    "mise"
                }
                _ => provision::discover(token, bootstrap, auth)?,
            },
            token,
        ),
        _ => return Err(eyre!("{USAGE}")),
    };
    if method == "direct" {
        ensure!(
            token == "herdr-core",
            "unknown direct package, use --from PACKAGE.toml"
        );
        #[cfg(target_arch = "x86_64")]
        return from_template(
            Path::new("herdr-intel.toml"),
            include_str!("herdr-intel.toml"),
        );
        #[cfg(not(target_arch = "x86_64"))]
        return from_template(
            Path::new("herdr-core.toml"),
            include_str!("herdr-core.toml"),
        );
    }
    ensure!(
        matches!(
            method,
            "brew" | "cask" | "mise" | "cargo" | "npm" | "bun" | "pnpm" | "pipx" | "uv"
        ),
        "{USAGE}"
    );
    ensure!(!token.starts_with('-') && !token.is_empty(), "{USAGE}");
    if matches!(method, "brew" | "cask") {
        ensure!(valid_brew_token(token), "{USAGE}");
        return Ok(managed_package(method, token, None)?);
    }
    let (name, version) = match token.rsplit_once('@') {
        Some((name, version)) if !name.is_empty() => {
            ensure!(!version.is_empty(), "missing version");
            (name, Some(version.to_owned()))
        }
        _ => (token.as_str(), None),
    };
    Ok(managed_package(method, name, version)?)
}

pub(super) fn prepare_template(method: &InstallMethod) -> Result<()> {
    if matches!(method, InstallMethod::Homebrew { .. }) {
        prepare_brew(true, AdminPrompt::Gui)
    } else {
        provision::prepare(method, true, true, AdminPrompt::Gui)
    }
}

fn prepare_brew(allow_bootstrap: bool, auth: AdminPrompt) -> Result<()> {
    if allow_bootstrap {
        bootstrap(auth)?;
    }
    let binary = brew().ok_or_else(|| eyre!("Missing Homebrew. Retry with --bootstrap"))?;
    if toride_runner::discovery::find_binary("brew").is_err() {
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
            .args(env::args_os().skip(1))
            .env("PATH", env::join_paths(paths)?)
            .env("TORIDE_ADDED_BREW_PATH", "1")
            .exec()
            .into());
    }
    Ok(())
}

fn extract_host(args: Vec<String>) -> Result<(Option<String>, Vec<String>)> {
    let mut host = None;
    let mut rest = Vec::with_capacity(args.len());
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        if arg == "--host" {
            ensure!(host.is_none(), "{USAGE}");
            let value = iter.next().ok_or_else(|| eyre!("{USAGE}"))?;
            host = Some(value);
        } else {
            rest.push(arg);
        }
    }
    Ok((host, rest))
}

fn parse_trailing_flags(args: &mut Vec<String>) -> (bool, bool, AdminPrompt) {
    let mut allow_bootstrap = false;
    let mut manage_path = true;
    let mut auth = AdminPrompt::Gui;
    while let Some(arg) = args.last() {
        match arg.as_str() {
            "--bootstrap" if !allow_bootstrap => allow_bootstrap = true,
            "--no-path" if manage_path => manage_path = false,
            "terminal" if args.len() >= 2 && args[args.len() - 2] == "--admin-prompt" => {
                auth = AdminPrompt::Terminal;
                args.pop();
                args.pop();
                continue;
            }
            "stdin" if args.len() >= 2 && args[args.len() - 2] == "--admin-prompt" => {
                auth = AdminPrompt::Stdin;
                args.pop();
                args.pop();
                continue;
            }
            "gui" if args.len() >= 2 && args[args.len() - 2] == "--admin-prompt" => {
                auth = AdminPrompt::Gui;
                args.pop();
                args.pop();
                continue;
            }
            _ => break,
        }
        args.pop();
    }
    (allow_bootstrap, manage_path, auth)
}

pub(super) fn doctor() -> Result<()> {
    doctor::run()
}

pub(super) fn run() -> Result<()> {
    let args: Vec<_> = env::args().skip(2).collect();
    if args == ["--help"] {
        println!("{USAGE}");
        return Ok(());
    }
    let (host, mut args) = extract_host(args)?;
    if let Some(host) = host {
        return remote::run(&host, "install", &args);
    }
    let (allow_bootstrap, manage_path, auth) = parse_trailing_flags(&mut args);
    let package = resolve_with_options(&args, allow_bootstrap, auth)?;
    let token = &package.name;
    let app = package_app(&package, &Target::host());
    let plan =
        toride_apps::plan_install(&app, &Target::host(), &toride_apps::InstallOptions::new())?;
    eprintln!("{}", plan.summary());
    if let Some(bundle) = &package.mac_bundle {
        eprintln!(
            "Verifying {} against {} (team {})",
            bundle.name, bundle.identifier, bundle.team
        );
    }
    let brew_kind = match package.method {
        InstallMethod::Homebrew { cask, .. } => Some(if cask { "--cask" } else { "--formula" }),
        _ => None,
    };
    if brew_kind.is_some() {
        prepare_brew(allow_bootstrap, auth)?;
    } else {
        provision::prepare(&package.method, allow_bootstrap, manage_path, auth)?;
    }
    let runner = toride_apps::CommandRunner::builder()
        .runner(std::sync::Arc::new(
            toride_runner::DuctRunner::builder()
                .default_timeout(std::time::Duration::from_mins(30))
                .build(),
        ))
        .build();
    // why: Homebrew's first Ruby command downloads portable Ruby; `brew config` always runs Ruby (unlike `brew list --formula`) so progress output never truncates token probes.
    if brew_kind.is_some() {
        runner.run_checked_sync(toride_apps::command("brew", ["config"]))?;
    }
    let _workflow_lock = toride::user_templates::ExecPaths::system()
        .map(|paths| toride::user_templates::exec::recovery::lock(&paths))
        .transpose()
        .map_err(|e| eyre!("cannot lock package operations: {e}"))?;
    let mut apps = AppsBlocking::new(Apps::builder().runner(runner).detect_backends()?.build()?);

    if let Some((_, record)) = apps.records().into_iter().find(|(id, _)| **id == app.id) {
        ensure!(
            record.backend == plan.backend,
            "{token} is already tracked via {}",
            record.backend
        );
        if let toride_apps::NativeIds::Homebrew { cask, .. } = record.ids {
            ensure!(
                Some(if cask { "--cask" } else { "--formula" }) == brew_kind,
                "existing Homebrew record has a different package kind"
            );
        }
    }
    let version = toride::user_templates::exec::package_version(&package.method);
    let result = if let Some(bundle) = &package.mac_bundle {
        apps.ensure_mac_bundle(&app, bundle)?
    } else {
        apps.ensure_installed(&app, AppInstallOptions::new().version(version))?
    };
    ensure_aliases(&package, &mut apps)
        .map_err(|e| eyre!("{token} installed but alias setup failed: {e}"))?;
    if manage_path {
        provision::persist(&package.method)
            .map_err(|error| eyre!("{token} installed, PATH setup failed: {error}"))?;
    }
    match result {
        EnsureAppOutcome::Installed { warning, .. } => {
            if let Some(warning) = warning {
                eprintln!("Warning: {warning}");
            }
            println!("Installed {token}");
        }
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
    assert!(valid_brew_token("google-chrome"));
    assert!(valid_brew_token("kunobi-ninja/kunobi/kache"));
    assert!(valid_brew_token("hashicorp/tap/terraform"));
    for bad in [
        "",
        "--force",
        "../foo",
        "a/b",
        "a/b/c/d",
        "/a/b/c",
        "a//b/c",
        "a/-b/c",
        "a/b/x;y",
    ] {
        assert!(!valid_brew_token(bad));
    }
}

#[test]
fn resolves_managers_and_pins() {
    let resolve = |args: &[String]| resolve_with_options(args, false, AdminPrompt::Gui);
    for method in [
        "brew", "cask", "mise", "npm", "bun", "pnpm", "cargo", "pipx", "uv",
    ] {
        let package = resolve(&["--via".into(), method.into(), "demo".into()]).unwrap();
        assert_eq!(package, managed_package(method, "demo", None).unwrap());
    }
    assert_eq!(
        resolve(&["node@24".into()]).unwrap(),
        managed_package("mise", "node", Some("24".into())).unwrap()
    );
    assert_eq!(
        resolve(&["--via".into(), "npm".into(), "@scope/pkg@1.2.3".into()]).unwrap(),
        managed_package("npm", "@scope/pkg", Some("1.2.3".into())).unwrap()
    );
    assert!(resolve(&["--via".into(), "direct".into(), "unknown".into()]).is_err());
}

#[test]
fn extracts_host_from_any_position() {
    let args = |items: &[&str]| items.iter().map(|s| (*s).to_owned()).collect();
    assert_eq!(
        extract_host(args(&["--host", "m1", "--via", "brew", "jq"])).unwrap(),
        (Some("m1".into()), args(&["--via", "brew", "jq"]))
    );
    assert_eq!(
        extract_host(args(&["--cask", "google-chrome", "--host", "user@m1.local"])).unwrap(),
        (
            Some("user@m1.local".into()),
            args(&["--cask", "google-chrome"])
        )
    );
    assert!(extract_host(args(&["--host"])).is_err());
    assert!(extract_host(args(&["--host", "a", "--host", "b"])).is_err());
}
