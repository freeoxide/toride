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
