use color_eyre::eyre::{Result, ensure};

#[cfg(windows)]
const USAGE: &str = "Usage: toride install herdr-core [--no-path] [--no-start]\nBy default, start Herdr in your desktop session now and at sign-in.";
#[cfg(target_os = "linux")]
const USAGE: &str = "Usage: toride install herdr-core [--no-path]";

pub(super) fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(2).collect();
    if args == ["--help"] {
        println!("{USAGE}");
        return Ok(());
    }
    ensure!(
        args.first().is_some_and(|arg| arg == "herdr-core"),
        "{USAGE}"
    );
    let mut manage_path = true;
    #[cfg(windows)]
    let mut start = true;
    for arg in &args[1..] {
        match arg.as_str() {
            "--no-path" if manage_path => manage_path = false,
            #[cfg(windows)]
            "--no-start" if start => start = false,
            _ => color_eyre::eyre::bail!("{USAGE}"),
        }
    }
    #[cfg(windows)]
    {
        let dir = super::windows_install::install(manage_path)?;
        if start {
            super::windows_desktop::configure(&dir.join("hc.exe"))?;
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    install_linux()
}

#[cfg(target_os = "linux")]
fn install_linux() -> Result<()> {
    use toride::user_templates::{ensure_aliases, package_app, parse_template};
    use toride_apps::{AppInstallOptions, Apps, AppsBlocking, Target};
    let (arch, digest) = match std::env::consts::ARCH {
        "x86_64" => (
            "x86_64",
            "c2779a183d8dae5183e08a3492b7fcb24e95d5da26386428365a884a9c02066d",
        ),
        "aarch64" => (
            "aarch64",
            "7ea2d4a3ed1d5b8b93331f72666aabf6e219dc73c1791a84ab4ff4a6ef93483d",
        ),
        other => color_eyre::eyre::bail!("unsupported Herdr Core architecture: {other}"),
    };
    let recipe = format!(
        r#"template = "1"
id = "herdr-core"
name = "Herdr Core"
[[packages]]
name = "herdr-core"
method = "direct"
url = "https://releases.herdr.dev/core/0.1.23/herdr-core-linux-{arch}.tar.gz"
sha256 = "{digest}"
binary = "herdr-core"
aliases = ["hc"]
"#
    );
    let template = parse_template(std::path::Path::new("herdr-core.toml"), &recipe)?;
    let package = &template.packages[0];
    let app = package_app(package, &Target::host());
    let mut apps = AppsBlocking::new(
        Apps::builder()
            .direct(toride_apps::backends::DirectBackend::new()?)
            .build()?,
    );
    apps.ensure_installed(&app, AppInstallOptions::new())?;
    ensure_aliases(package, &mut apps)?;
    println!("Herdr Core installed. Run ~/.local/bin/hc --version to verify.");
    Ok(())
}
