//! Exercise the CLI against an isolated brew executable without touching the host.
#![cfg(target_os = "macos")]

use std::{fs, os::unix::fs::PermissionsExt, process::Command};

#[test]
fn cask_install_records_and_reuses_the_install() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let brew = root.join("brew");
    fs::write(
        &brew,
        r#"#!/bin/sh
echo "$*" >> "$HOME/commands"
case "$*" in
    "list --cask --versions") echo "Downloading portable Ruby" >&2; exit 0;;
    "list --cask --versions google-chrome")
        if test -e "$HOME/installed"; then echo "google-chrome 1.0"; else
            echo "Error: Cask 'google-chrome' is not installed." >&2
            exit 1
        fi;;
    "list --formula --versions google-chrome") exit 1;;
    "install --cask google-chrome") touch "$HOME/installed";;
    *) exit 99;;
esac
"#,
    )?;
    fs::set_permissions(&brew, fs::Permissions::from_mode(0o755))?;
    for expected in ["Installed google-chrome", "google-chrome already present"] {
        let output = Command::new(env!("CARGO_BIN_EXE_toride"))
            .env_clear()
            .env("HOME", root)
            .env("XDG_DATA_HOME", root.join("data"))
            .env("PATH", format!("{}:/usr/bin:/bin", root.display()))
            .args(["install", "--cask", "google-chrome"])
            .output()?;
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8(output.stdout)?.contains(expected));
    }
    let commands = fs::read_to_string(root.join("commands"))?;
    assert_eq!(commands.lines().next(), Some("list --cask --versions"));
    assert_eq!(
        commands
            .lines()
            .filter(|s| *s == "install --cask google-chrome")
            .count(),
        1
    );
    assert!(
        fs::read_to_string(root.join("data/toride/apps-manifest.json"))?.contains("google-chrome")
    );
    Ok(())
}

#[test]
fn automatic_formula_install_and_explicit_retry() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let brew = root.join("brew");
    fs::write(
        &brew,
        r#"#!/bin/sh
case "$*" in
    "info --json=v2 ripgrep") echo '{"formulae":[{"name":"ripgrep"}],"casks":[]}';;
    "list --formula --versions") exit 0;;
    "list --formula --versions ripgrep")
        if test -e "$HOME/installed"; then echo "ripgrep 14.1.0"; else
            exit 1
        fi;;
    "list --cask --versions ripgrep") exit 1;;
    "install ripgrep") mkdir "$HOME/installed";;
    *) echo "unexpected brew $*" >&2; exit 99;;
esac
"#,
    )?;
    fs::set_permissions(&brew, fs::Permissions::from_mode(0o755))?;
    for (args, expected) in [
        (vec!["install", "ripgrep"], "Installed ripgrep"),
        (
            vec!["install", "--via", "brew", "ripgrep"],
            "ripgrep already present",
        ),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_toride"))
            .env_clear()
            .env("HOME", root)
            .env("XDG_DATA_HOME", root.join("data"))
            .env("PATH", format!("{}:/usr/bin:/bin", root.display()))
            .args(args)
            .output()?;
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8(output.stdout)?.contains(expected));
    }
    Ok(())
}

#[test]
fn missing_npm_bootstraps_node_before_installing_package() -> Result<(), Box<dyn std::error::Error>>
{
    // Never exercise the real macOS authorization UI in a fixture.
    if !Command::new("/usr/bin/xcrun")
        .args(["--find", "git"])
        .output()?
        .status
        .success()
    {
        return Ok(());
    }
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    fs::write(
        root.join("brew"),
        r#"#!/bin/sh
echo "brew $*" >> "$HOME/commands"
case "$*" in
    "list --formula --versions") exit 0;;
    "list --formula --versions node") test -x "$HOME/npm" && echo "node 24.0.0";;
    "list --cask --versions node") exit 1;;
    "install node") mv "$HOME/npm.stub" "$HOME/npm";;
    *) exit 99;;
esac
"#,
    )?;
    fs::write(
        root.join("npm.stub"),
        r#"#!/bin/sh
echo "npm $*" >> "$HOME/commands"
case "$*" in
    "list --global --depth=0 --json")
        if test -e "$HOME/done"; then echo '{"dependencies":{"typescript":{"version":"5.5.0"}}}'; else echo '{}'; fi;;
    "install -g typescript") touch "$HOME/done";;
    *) exit 99;;
esac
"#,
    )?;
    for name in ["brew", "npm.stub"] {
        fs::set_permissions(root.join(name), fs::Permissions::from_mode(0o755))?;
    }
    let output = Command::new(env!("CARGO_BIN_EXE_toride"))
        .env_clear()
        .env("HOME", root)
        .env("XDG_DATA_HOME", root.join("data"))
        .env("PATH", format!("{}:/usr/bin:/bin", root.display()))
        .args(["install", "--via", "npm", "typescript", "--bootstrap"])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    let log = fs::read_to_string(root.join("commands"))?;
    assert!(
        log.find("brew install node").unwrap() < log.find("npm install -g typescript").unwrap()
    );
    let records = fs::read_to_string(root.join("data/toride/apps-manifest.json"))?;
    assert!(records.contains("node") && records.contains("typescript"));
    Ok(())
}

#[test]
fn named_recipe_resolves_without_brew_and_rejects_extra_steps()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let packages = root.join("toride/packages");
    fs::create_dir_all(&packages)?;
    let recipe = packages.join("formatter.toml");
    let definition = "template='1'\nid='formatter'\nname='Formatter'\n[[packages]]\nname='prettier'\nmethod='npm'\n";
    fs::write(&recipe, definition)?;
    fs::write(
        root.join("npm"),
        "#!/bin/sh\necho '{\"dependencies\":{\"prettier\":{\"version\":\"3.0.0\"}}}'\n",
    )?;
    fs::set_permissions(root.join("npm"), fs::Permissions::from_mode(0o755))?;
    let mut command = Command::new(env!("CARGO_BIN_EXE_toride"));
    command
        .env_clear()
        .env("HOME", root)
        .env("XDG_CONFIG_HOME", root)
        .env("XDG_DATA_HOME", root.join("data"))
        .env("PATH", format!("{}:/usr/bin:/bin", root.display()))
        .args(["install", "formatter", "--no-path"]);
    let output = command.output()?;
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8(output.stdout)?.contains("prettier already present"));
    fs::write(
        recipe,
        format!("{definition}[[files]]\npath='/tmp/extra'\ncontent='ignored'\n"),
    )?;
    assert!(!command.output()?.status.success());
    assert!(!root.join(".zshenv").exists());
    Ok(())
}
