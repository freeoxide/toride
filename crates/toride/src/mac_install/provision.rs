use super::{AdminPrompt, InstallMethod, brew, checked, valid_token};
use color_eyre::eyre::{Result, ensure, eyre};
use std::{
    env, fs,
    io::{Read, Write},
    os::unix::{fs::OpenOptionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::Command,
};

pub(super) fn discover(token: &str, bootstrap: bool, auth: AdminPrompt) -> Result<&'static str> {
    ensure!(
        valid_token(token),
        "invalid package name, use --via for a manager-specific name"
    );
    super::prepare_brew(bootstrap, auth)?;
    let output = Command::new("brew")
        .args(["info", "--json=v2", token])
        .output()?;
    ensure!(
        output.status.success(),
        "Homebrew could not resolve {token}. Specify --via or --from. {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let info: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    let present = |key: &str| info[key].as_array().is_some_and(|v| !v.is_empty());
    match (present("formulae"), present("casks")) {
        (true, false) => Ok("brew"),
        (false, true) => Ok("cask"),
        _ => Err(eyre!(
            "no unique Homebrew match for {token}, specify --via brew or --via cask"
        )),
    }
}

fn available(name: &str) -> bool {
    toride_runner::discovery::find_binary(name).is_ok()
}

fn manager(method: &InstallMethod) -> Option<(&'static str, &'static str, &'static str)> {
    Some(match method {
        InstallMethod::Mise { .. } => ("mise", "brew", "mise"),
        InstallMethod::Cargo { .. } => ("cargo", "brew", "rust"),
        InstallMethod::Npm { .. } => ("npm", "brew", "node"),
        InstallMethod::Pnpm { .. } => ("pnpm", "brew", "pnpm"),
        InstallMethod::Bun { .. } => ("bun", "npm", "bun"),
        InstallMethod::Uv { .. } => ("uv", "brew", "uv"),
        InstallMethod::Pipx { .. } => ("pipx", "brew", "pipx"),
        _ => return None,
    })
}

fn install_manager(via: &str, package: &str, manage_path: bool, auth: AdminPrompt) -> Result<()> {
    eprintln!("Installing prerequisite {package} via Toride ({via})");
    let mut cmd = Command::new(env::current_exe()?);
    cmd.args(["install", "--via", via, package, "--bootstrap"]);
    if !manage_path {
        cmd.arg("--no-path");
    }
    match auth {
        AdminPrompt::Gui => {}
        AdminPrompt::Terminal => {
            cmd.args(["--admin-prompt", "terminal"]);
        }
        AdminPrompt::Stdin => {
            cmd.args(["--admin-prompt", "stdin"]);
        }
    }
    checked(&mut cmd)
}

fn home() -> Result<PathBuf> {
    dirs::home_dir().ok_or_else(|| eyre!("home directory unavailable"))
}

fn output_dir(method: &InstallMethod) -> Option<&'static str> {
    match method {
        InstallMethod::Direct { .. } | InstallMethod::Uv { .. } | InstallMethod::Pipx { .. } => {
            Some(".local/bin")
        }
        InstallMethod::Cargo { .. } => Some(".cargo/bin"),
        InstallMethod::Bun { .. } => Some(".bun/bin"),
        InstallMethod::Pnpm { .. } => Some("Library/pnpm"),
        InstallMethod::Mise { .. } => Some(".local/share/mise/shims"),
        _ => None,
    }
}

fn in_path(dir: &Path) -> bool {
    env::split_paths(&env::var_os("PATH").unwrap_or_default()).any(|p| p == dir)
}

fn restart_with(dir: &Path, pnpm: bool) -> Result<()> {
    let mut command = Command::new(env::current_exe()?);
    let path = env::var_os("PATH").unwrap_or_default();
    if !in_path(dir) {
        command.env(
            "PATH",
            env::join_paths(std::iter::once(dir.to_owned()).chain(env::split_paths(&path)))?,
        );
    }
    if pnpm {
        command.env("PNPM_HOME", dir);
    }
    Err(command.args(env::args_os().skip(1)).exec().into())
}

pub(super) fn prepare(
    method: &InstallMethod,
    bootstrap: bool,
    manage_path: bool,
    auth: AdminPrompt,
) -> Result<()> {
    let Some((binary, via, package)) = manager(method) else {
        return Ok(());
    };
    if binary == "pnpm" {
        let dir = env::var_os("PNPM_HOME")
            .map(PathBuf::from)
            .unwrap_or(home()?.join("Library/pnpm"));
        ensure!(dir.is_absolute(), "PNPM_HOME must be absolute");
        if !in_path(&dir) || env::var_os("PNPM_HOME").is_none() {
            fs::create_dir_all(&dir)?;
            restart_with(&dir, true)?;
        }
    }
    if !available(binary) {
        for relative in [".local/bin", ".cargo/bin", ".bun/bin"] {
            let dir = home()?.join(relative);
            if !in_path(&dir) && dir.join(binary).is_file() {
                restart_with(&dir, false)?;
            }
        }
        if brew().is_some() {
            super::prepare_brew(false, AdminPrompt::Gui)?;
        }
    }
    if binary == "pnpm" && !available("node") {
        ensure!(bootstrap, "pnpm needs Node. Retry with --bootstrap");
        super::prepare_brew(true, auth)?;
        install_manager("brew", "node", manage_path, auth)?;
    }
    if available(binary) {
        return Ok(());
    }
    ensure!(bootstrap, "Missing {binary}. Retry with --bootstrap");
    if via == "brew" || !available("npm") {
        super::prepare_brew(true, auth)?;
    }
    if available(binary) {
        return Ok(());
    }
    install_manager(via, package, manage_path, auth)?;
    ensure!(
        available(binary),
        "{package} installed but {binary} is not on PATH. Check your package manager prefix"
    );
    Ok(())
}

fn append_profile(profile: &Path, expr: &str, fish: bool) -> Result<()> {
    let snippet = if fish {
        format!("fish_add_path --append \"{expr}\"")
    } else {
        format!(
            "case \":$PATH:\" in\n  *\":{expr}:\"*) ;;\n  *) export PATH=\"$PATH:{expr}\" ;;\nesac"
        )
    };
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .read(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(profile)?;
    ensure!(
        file.metadata()?.is_file(),
        "{} is not a regular shell profile",
        profile.display()
    );

    let mut original = String::new();
    file.read_to_string(&mut original)?;
    if !original.contains(&snippet) {
        file.write_all(format!("\n# Added by Toride\n{snippet}\n").as_bytes())?;
        eprintln!("Added {expr} to {} for new shells", profile.display());
    }
    Ok(())
}

fn shell_profile(home: &Path, expr: &str) -> Result<(PathBuf, bool)> {
    let shell = env::var("SHELL").unwrap_or_else(|_| "/bin/zsh".into());
    match shell.rsplit('/').next() {
        Some("zsh") => Ok((
            env::var_os("ZDOTDIR")
                .map_or_else(|| home.to_path_buf(), PathBuf::from)
                .join(".zshenv"),
            false,
        )),
        Some("bash") => {
            let file = [".bash_profile", ".bash_login", ".profile"]
                .into_iter()
                .map(|name| home.join(name))
                .find(|p| p.exists())
                .unwrap_or_else(|| home.join(".bash_profile"));
            Ok((file, false))
        }
        Some("fish") => {
            let dir = home.join(".config/fish/conf.d");
            fs::create_dir_all(&dir)?;
            Ok((dir.join("toride.fish"), true))
        }
        _ => Err(eyre!("unsupported shell {shell}. Add {expr} to PATH")),
    }
}

pub(super) fn persist_dir(dir: &Path) -> Result<()> {
    let home = home()?;
    let expr = dir.display().to_string();
    let (profile, fish) = shell_profile(&home, &expr)?;
    append_profile(&profile, &expr, fish)
}

pub(super) fn persist(method: &InstallMethod) -> Result<()> {
    let home = home()?;
    let expr = if let Some(relative) = output_dir(method) {
        let dir = home.join(relative);
        if in_path(&dir) && !matches!(method, InstallMethod::Pnpm { .. }) {
            return Ok(());
        }
        if matches!(method, InstallMethod::Pnpm { .. })
            && env::var_os("PNPM_HOME").is_some_and(|p| Path::new(&p) != dir)
        {
            return Ok(());
        }
        format!("$HOME/{relative}")
    } else if matches!(
        method,
        InstallMethod::Homebrew { .. } | InstallMethod::Npm { .. }
    ) {
        let Some(binary) = brew() else { return Ok(()) };
        let Some(dir) = binary.parent() else {
            return Ok(());
        };
        if !matches!(dir.to_str(), Some("/opt/homebrew/bin" | "/usr/local/bin"))
            || env::var_os("TORIDE_ADDED_BREW_PATH").is_none()
        {
            return Ok(());
        }
        dir.display().to_string()
    } else {
        return Ok(());
    };
    let (profile, fish) = shell_profile(&home, &expr)?;
    append_profile(&profile, &expr, fish)
}

#[test]
fn profile_is_additive_and_idempotent() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join(".zshenv");
    fs::write(&file, "export KEEP=1").unwrap();
    for _ in 0..2 {
        append_profile(&file, "$HOME/.local/bin", false).unwrap();
    }
    let text = fs::read_to_string(&file).unwrap();
    assert!(text.starts_with("export KEEP=1\n"));
    assert_eq!(text.matches("Added by Toride").count(), 1);
}
