//! End-to-end template runs against a loopback release and disposable home.
#![cfg(unix)]
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    path::Path,
    process::{Command, Output},
};
use tempfile::TempDir;

fn run(root: &Path, verb: &str) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_toride"));
    cmd.env_clear()
        .env("HOME", root)
        .env("XDG_DATA_HOME", root.join("data"))
        .env("PATH", "/usr/bin:/bin")
        .arg(verb)
        .arg(root.join("work.toml"));
    if !matches!(verb, "plan" | "health") {
        cmd.arg("--yes");
    }
    cmd.output().unwrap()
}
fn release(bytes: &'static [u8], responses: Vec<u16>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/demo", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for status in responses {
            let (mut socket, _) = listener.accept().unwrap();
            let mut buf = [0; 4096];
            let _ = socket.read(&mut buf);
            write!(
                socket,
                "HTTP/1.0 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                bytes.len()
            )
            .unwrap();
            let _ = socket.write_all(bytes);
        }
    });
    url
}
fn fixture(root: &Path, url: &str, bytes: &[u8]) -> String {
    let digest = format!("{:x}", Sha256::digest(bytes));
    let template = format!(
        r#"template="1"
id="work"
name="Work"
[workflow]
verification="quick"
retries=1
[[packages]]
name="demo"
method="direct"
binary="demo"
depends_on=["configure"]
sha256="{digest}"
url="{url}"
[packages.health]
check="version"
contains="1.2.3"
timeout=2
[[files]]
step="configure"
path="{0}/before"
content="private configuration"
[[files]]
step="configure-demo"
depends_on=["demo"]
path="{0}/dependent"
content="dependent"
[[files]]
step="downstream"
depends_on=["configure-demo"]
path="{0}/downstream"
content="next"
[[files]]
step="independent"
path="{0}/independent"
content="done"
"#,
        root.display()
    );
    fs::write(root.join("work.toml"), &template).unwrap();
    template
}

#[test]
fn provider_regression_blocks_only_the_dependent_branch() {
    if toride::user_templates::process_is_root() {
        return;
    }
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let bad = b"#!/bin/sh\ntest -f \"$HOME/fixed\" || exit 1\necho demo 1.2.3\n";
    let text = fixture(root, &release(bad, vec![200]), bad);
    let plan = run(root, "plan");
    assert!(plan.status.success(), "{plan:?}");
    assert!(!root.join("before").exists() && !root.join("data").exists());
    let out = run(root, "apply");
    assert!(!out.status.success(), "{out:?}");
    let report = String::from_utf8_lossy(&out.stdout);
    assert!(
        report.contains("demo  Unhealthy") && report.contains("downstream  Blocked"),
        "{out:?}"
    );
    assert!(root.join("before").exists() && root.join("independent").exists());
    assert!(!root.join("dependent").exists());
    let saved = fs::read_to_string(root.join("data/toride/templates-state/work.json")).unwrap();
    assert!(!saved.contains("private configuration") && !saved.contains("broken"));
    fs::write(root.join("work.toml"), format!("{text}\n# edited")).unwrap();
    let stale = run(root, "resume");
    assert!(
        String::from_utf8_lossy(&stale.stderr).contains("matching checkpoint"),
        "{stale:?}"
    );
    fs::write(root.join("work.toml"), text).unwrap();
    fs::write(root.join("before"), "user edit").unwrap();
    fs::write(root.join("fixed"), "yes").unwrap();
    let resumed = run(root, "resume");
    assert!(resumed.status.success(), "{resumed:?}");
    assert_eq!(
        fs::read_to_string(root.join("before")).unwrap(),
        "user edit"
    );
    assert!(root.join("downstream").exists());
}

#[test]
fn retry_then_repair_a_damaged_recorded_executable() {
    if toride::user_templates::process_is_root() {
        return;
    }
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let good = b"#!/bin/sh\necho demo 1.2.3\n";
    fixture(root, &release(good, vec![503, 200, 200]), good);
    let out = run(root, "apply");
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("demo  Complete  attempts 2"));
    let bin = root.join(".local/bin/demo");
    fs::write(&bin, b"#!/bin/sh\nexit 1\n").unwrap();
    let healed = run(root, "heal");
    assert!(healed.status.success(), "{healed:?}");
    assert_eq!(fs::read(bin).unwrap(), good);
    assert!(run(root, "health").status.success());
}

#[test]
fn invalid_graph_and_bad_digest_never_run_the_executable() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let text = fixture(root, &release(b"wrong", vec![200]), b"right");
    for invalid in [
        text.replace("depends_on=[\"configure\"]", "depends_on=[\"downstream\"]"),
        text.replace("depends_on=[\"configure\"]", "depends_on=[\"unknown\"]"),
        text.replace("retries=1", "retries=99"),
    ] {
        fs::write(root.join("work.toml"), invalid).unwrap();
        assert!(!run(root, "plan").status.success());
    }
    fs::write(
        root.join("work.toml"),
        text.replace(
            "check=\"version\"\ncontains=\"1.2.3\"",
            "check=\"executable\"",
        ),
    )
    .unwrap();
    let out = run(root, "apply");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("demo  Integrity  attempts 1"),
        "{out:?}"
    );
    assert!(!root.join(".local/bin/demo").exists());
}

#[test]
fn killed_download_releases_lock_and_resumes_from_checkpoint() {
    use std::process::Stdio;
    use std::time::{Duration, Instant};
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}/demo", listener.local_addr().unwrap());
    let text = fixture(root, &url, b"hello");
    fs::write(
        root.join("work.toml"),
        text.replace(
            "check=\"version\"\ncontains=\"1.2.3\"",
            "check=\"executable\"",
        ),
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_toride"))
        .env_clear()
        .env("HOME", root)
        .env("PATH", "/usr/bin:/bin")
        .env("XDG_DATA_HOME", root.join("data"))
        .arg("apply")
        .arg(root.join("work.toml"))
        .arg("--yes")
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let first = loop {
        if let Ok((socket, _)) = listener.accept() {
            break socket;
        }
        if Instant::now() > deadline || child.try_wait().unwrap().is_some() {
            let _ = child.kill();
            let _ = child.wait();
            panic!("first download did not start");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let locked = run(root, "resume");
    child.kill().unwrap();
    child.wait().unwrap();
    drop(first);
    assert!(
        String::from_utf8_lossy(&locked.stderr).contains("cannot lock"),
        "{locked:?}"
    );
    let saved = run(root, "health");
    assert!(
        String::from_utf8_lossy(&saved.stdout).contains("demo  Running"),
        "{saved:?}"
    );
    fs::write(root.join("before"), "user change").unwrap();
    listener.set_nonblocking(false).unwrap();
    std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut buf = [0; 4096];
        let _ = socket.read(&mut buf);
        socket
            .write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhello")
            .unwrap();
    });
    let resumed = run(root, "resume");
    assert!(resumed.status.success(), "{resumed:?}");
    assert_eq!(
        fs::read_to_string(root.join("before")).unwrap(),
        "user change"
    );
    assert!(root.join("downstream").exists());
}

#[test]
fn live_health_detects_damage_and_step_heal_repairs_selected_step() {
    if toride::user_templates::process_is_root() {
        return;
    }
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let good = b"#!/bin/sh\necho demo 1.2.3\n";
    fixture(root, &release(good, vec![200, 200]), good);
    let out = run(root, "apply");
    assert!(out.status.success(), "{out:?}");

    let bin = root.join(".local/bin/demo");
    fs::write(&bin, b"#!/bin/sh\nexit 1\n").unwrap();

    let live = Command::new(env!("CARGO_BIN_EXE_toride"))
        .env_clear()
        .env("HOME", root)
        .env("XDG_DATA_HOME", root.join("data"))
        .env("PATH", "/usr/bin:/bin")
        .args(["health", root.join("work.toml").to_str().unwrap(), "--live"])
        .output()
        .unwrap();
    assert!(!live.status.success(), "{live:?}");
    let live_out = String::from_utf8_lossy(&live.stdout);
    assert!(
        live_out.contains("demo  live Unhealthy") && live_out.contains("damaged:"),
        "{live:?}"
    );

    let bad_step = Command::new(env!("CARGO_BIN_EXE_toride"))
        .env_clear()
        .env("HOME", root)
        .env("XDG_DATA_HOME", root.join("data"))
        .env("PATH", "/usr/bin:/bin")
        .args([
            "heal",
            root.join("work.toml").to_str().unwrap(),
            "--yes",
            "--step",
            "does-not-exist",
        ])
        .output()
        .unwrap();
    assert!(!bad_step.status.success(), "{bad_step:?}");
    assert!(
        String::from_utf8_lossy(&bad_step.stderr).contains("unknown step"),
        "{bad_step:?}"
    );

    let healed = Command::new(env!("CARGO_BIN_EXE_toride"))
        .env_clear()
        .env("HOME", root)
        .env("XDG_DATA_HOME", root.join("data"))
        .env("PATH", "/usr/bin:/bin")
        .args([
            "heal",
            root.join("work.toml").to_str().unwrap(),
            "--yes",
            "--step",
            "demo",
        ])
        .output()
        .unwrap();
    assert!(healed.status.success(), "{healed:?}");
    assert_eq!(fs::read(bin).unwrap(), good);
}

#[test]
fn migrate_plan_reports_direct_artifact_change_without_mutating_state() {
    if toride::user_templates::process_is_root() {
        return;
    }
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let good = b"#!/bin/sh\necho demo 1.2.3\n";
    let template = fixture(root, &release(good, vec![200]), good);
    let out = run(root, "apply");
    assert!(out.status.success(), "{out:?}");

    let clean = Command::new(env!("CARGO_BIN_EXE_toride"))
        .env_clear()
        .env("HOME", root)
        .env("XDG_DATA_HOME", root.join("data"))
        .env("PATH", "/usr/bin:/bin")
        .args(["migrate", root.join("work.toml").to_str().unwrap()])
        .output()
        .unwrap();
    assert!(clean.status.success(), "{clean:?}");
    assert!(
        String::from_utf8_lossy(&clean.stdout).contains("No migrations required"),
        "{clean:?}"
    );

    let other_digest = format!("{:x}", Sha256::digest(b"different-artifact"));
    let old_digest = format!("{:x}", Sha256::digest(good));
    fs::write(
        root.join("work.toml"),
        template.replace(&old_digest, &other_digest),
    )
    .unwrap();
    let changed = Command::new(env!("CARGO_BIN_EXE_toride"))
        .env_clear()
        .env("HOME", root)
        .env("XDG_DATA_HOME", root.join("data"))
        .env("PATH", "/usr/bin:/bin")
        .args(["migrate", root.join("work.toml").to_str().unwrap()])
        .output()
        .unwrap();
    assert!(changed.status.success(), "{changed:?}");
    assert!(
        String::from_utf8_lossy(&changed.stdout).contains("DirectArtifactChange"),
        "{changed:?}"
    );
    assert_eq!(fs::read(root.join(".local/bin/demo")).unwrap(), good);
}
