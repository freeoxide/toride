//! Run explicitly on a network-connected x64 Windows machine.
#![cfg(all(windows, target_arch = "x86_64"))]

use std::process::Command;

#[test]
fn rejects_unknown_packages_before_opening_the_tui() {
    let output = Command::new(env!("CARGO_BIN_EXE_toride"))
        .args(["install", "unknown"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Usage: toride install"));
}

#[test]
#[ignore = "downloads the pinned Herdr Core Windows release"]
fn installs_and_reinstalls_without_shell_utilities() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("Programs/herdr-core");
    for _ in 0..2 {
        let output = Command::new(env!("CARGO_BIN_EXE_toride"))
            .args(["install", "herdr-core", "--no-path", "--no-start"])
            .env("LOCALAPPDATA", temp.path())
            .env("PATH", "")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        for file in [
            "herdr-core.exe",
            "hc.exe",
            "conpty/conpty.dll",
            "conpty/x64/OpenConsole.exe",
        ] {
            assert!(dir.join(file).is_file(), "missing {file}");
        }
        let version = Command::new(dir.join("hc.exe"))
            .arg("--version")
            .output()
            .unwrap();
        assert!(version.status.success(), "{version:?}");
        assert!(String::from_utf8_lossy(&version.stdout).contains("0.1.23"));
    }
}
