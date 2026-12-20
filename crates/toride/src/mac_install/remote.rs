use color_eyre::eyre::{Result, ensure, eyre};
use std::{
    fmt::Write as _,
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
};
use zeroize::Zeroizing;

const KEYCHAIN_SERVICE: &str = "toride-remote";

const REMOTE_PROMPT: &str = r#"on run argv
    set r to display dialog (item 1 of argv) with title "Toride Remote Authorization" default answer "" with hidden answer buttons {"Cancel", "Once", "Save to Keychain"} default button "Save to Keychain"
    return (button returned of r) & linefeed & (text returned of r)
end run"#;

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && !host.starts_with('-')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._@:-".contains(&b))
}

fn shell_quote(arg: &str) -> String {
    format!("'{}'", arg.replace('\'', "'\\''"))
}

fn strip_admin_prompt(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--admin-prompt" {
            let _ = iter.next();
        } else {
            out.push(arg.clone());
        }
    }
    out
}

fn build_remote_command(subcommand: &str, args: &[String]) -> String {
    let mut parts = vec![
        "PATH=\"$HOME/.local/bin:$PATH\"".to_owned(),
        "toride".to_owned(),
        subcommand.to_owned(),
    ];
    for arg in strip_admin_prompt(args) {
        parts.push(shell_quote(&arg));
    }
    parts.push("--admin-prompt".to_owned());
    parts.push("stdin".to_owned());
    parts.join(" ")
}

fn hex_encode(bytes: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(bytes.len() * 2));
    for byte in bytes {
        let _ = write!(&mut *out, "{byte:02x}");
    }
    out
}

fn keychain_get(host: &str) -> Option<Zeroizing<String>> {
    let output = Command::new("/usr/bin/security")
        .args([
            "find-generic-password",
            "-s",
            KEYCHAIN_SERVICE,
            "-a",
            host,
            "-w",
        ])
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    Some(Zeroizing::new(
        text.trim_end_matches(['\r', '\n']).to_owned(),
    ))
}

fn keychain_set(host: &str, password: &str) -> Result<()> {
    let hex = hex_encode(password.as_bytes());
    let mut child = Command::new("/usr/bin/security")
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let line = Zeroizing::new(format!(
            "add-generic-password -U -s {KEYCHAIN_SERVICE} -a {host} -X {}\n",
            hex.as_str()
        ));
        stdin.write_all(line.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    ensure!(
        output.status.success(),
        "failed to save password to macOS Keychain: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

fn prompt_local(host: &str) -> Result<(Zeroizing<String>, bool)> {
    let prompt = format!("Enter administrator password for {host} (requested by Toride):");
    let output = Command::new("/usr/bin/osascript")
        .args(["-e", REMOTE_PROMPT, &prompt])
        .output()?;
    ensure!(
        output.status.success(),
        "local administrator authorization cancelled"
    );
    let text = Zeroizing::new(String::from_utf8(output.stdout)?);
    let trimmed = text.trim_end_matches(['\r', '\n']);
    let (button, password) = trimmed
        .split_once('\n')
        .ok_or_else(|| eyre!("unexpected authorization dialog response"))?;
    Ok((
        Zeroizing::new(password.to_owned()),
        button == "Save to Keychain",
    ))
}

fn obtain_password(host: &str) -> Result<(Zeroizing<String>, bool)> {
    if let Some(password) = keychain_get(host) {
        return Ok((password, true));
    }
    let (password, save) = prompt_local(host)?;
    if save {
        keychain_set(host, &password)?;
    }
    Ok((password, false))
}

pub(super) fn run(host: &str, subcommand: &str, forward_args: &[String]) -> Result<()> {
    ensure!(valid_host(host), "invalid SSH host: {host}");
    let remote_cmd = build_remote_command(subcommand, forward_args);
    let mut child = Command::new("/usr/bin/ssh")
        .args(["-o", "BatchMode=yes", "--", host, &remote_cmd])
        .stdin(Stdio::piped())
        .stdout(Stdio::inherit())
        .stderr(Stdio::piped())
        .spawn()?;

    let mut child_stdin = child.stdin.take();
    let child_stderr = child
        .stderr
        .take()
        .ok_or_else(|| eyre!("ssh stderr unavailable"))?;

    let mut from_keychain = false;
    let mut reader = BufReader::new(child_stderr);
    let mut line = String::new();
    while reader.read_line(&mut line)? > 0 {
        if line.trim() == super::AUTH_SENTINEL {
            if let Some(mut stdin) = child_stdin.take() {
                let (password, cached) = match obtain_password(host) {
                    Ok(pair) => pair,
                    Err(err) => {
                        drop(stdin);
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(err);
                    }
                };
                from_keychain = cached;
                stdin.write_all(password.as_bytes())?;
                stdin.write_all(b"\n")?;
                stdin.flush()?;
            }
        } else {
            let mut stderr = std::io::stderr().lock();
            let _ = stderr.write_all(line.as_bytes());
            let _ = stderr.flush();
        }
        line.clear();
    }
    drop(child_stdin);

    let status = child.wait()?;
    if !status.success() {
        if from_keychain {
            eprintln!(
                "Hint: if the saved Keychain password for {host} changed, remove it with:\n  security delete-generic-password -s {KEYCHAIN_SERVICE} -a {host}"
            );
        }
        return Err(eyre!("remote {subcommand} on {host} failed with {status}"));
    }
    Ok(())
}

#[test]
fn validates_ssh_hosts() {
    for good in ["m1", "user@m1.local", "admin@192.168.1.10", "mac_studio:22"] {
        assert!(valid_host(good), "{good}");
    }
    for bad in ["", "-oProxyCommand=x", "m1;rm -rf /", "m1 host", "m1\n"] {
        assert!(!valid_host(bad), "{bad}");
    }
}

#[test]
fn builds_escaped_remote_command_and_overrides_admin_prompt() {
    let args: Vec<String> = [
        "--via",
        "mise",
        "rust",
        "--bootstrap",
        "--admin-prompt",
        "terminal",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(
        build_remote_command("install", &args),
        "PATH=\"$HOME/.local/bin:$PATH\" toride install '--via' 'mise' 'rust' '--bootstrap' --admin-prompt stdin"
    );
}

#[test]
fn encodes_password_hex() {
    assert_eq!(hex_encode(b"a' b\n").as_str(), "612720620a");
}
