use super::*;
use crate::command::FakeRunner;

#[expect(clippy::unnecessary_wraps, reason = "respond() consumes Result values")]
fn ok_result(stdout: &str) -> Result<CommandResult> {
    Ok(CommandResult {
        stdout: stdout.into(),
        stderr: String::new(),
        exit_code: Some(0),
    })
}

#[expect(clippy::unnecessary_wraps, reason = "respond() consumes Result values")]
fn fail_result(stderr: &str) -> Result<CommandResult> {
    Ok(CommandResult {
        stdout: String::new(),
        stderr: stderr.into(),
        exit_code: Some(1),
    })
}

#[test]
fn root_spec_is_prefixed_with_sudo_n() {
    let fake = Arc::new(FakeRunner::new().respond(
        "sudo",
        &["-n", "--", "ufw", "enable"],
        ok_result("enabled"),
    ));
    let runner = SudoCommandRunner::new(fake.clone());

    let spec = CommandSpec::ufw_root(vec!["enable".into()]);
    let result = runner.run(&spec).unwrap();

    assert_eq!(result.stdout, "enabled");
    let log = fake.command_log();
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].program, "sudo");
    assert_eq!(
        log[0].args,
        vec![
            "-n".to_string(),
            "--".to_string(),
            "ufw".to_string(),
            "enable".to_string()
        ]
    );
}

#[test]
fn read_spec_passes_through_untouched() {
    let fake = Arc::new(FakeRunner::new().respond("ufw", &["status"], ok_result("inactive")));
    let runner = SudoCommandRunner::new(fake.clone());

    let spec = CommandSpec::ufw(vec!["status".into()]);
    runner.run(&spec).unwrap();

    let log = fake.command_log();
    assert_eq!(log[0].program, "ufw");
    assert_eq!(log[0].args, vec!["status".to_string()]);
}

#[test]
fn non_zero_with_password_marker_maps_to_sudo_failed() {
    let fake = FakeRunner::new().respond(
        "sudo",
        &["-n", "--", "ufw", "enable"],
        fail_result("sudo: a password is required"),
    );
    let runner = SudoCommandRunner::wrap(fake);

    let spec = CommandSpec::ufw_root(vec!["enable".into()]);
    let err = runner.run(&spec).unwrap_err();

    assert!(matches!(err, Error::SudoFailed(ref m) if m.contains("password is required")));
}

#[test]
fn non_zero_without_password_marker_passes_through() {
    let fake = FakeRunner::new().respond(
        "sudo",
        &["-n", "--", "ufw", "enable"],
        fail_result("ERROR: initcaps\nSyntax error"),
    );
    let runner = SudoCommandRunner::wrap(fake);

    let spec = CommandSpec::ufw_root(vec!["enable".into()]);
    let result = runner.run(&spec).unwrap();

    assert!(result.stderr.contains("Syntax error"));
}

#[test]
fn spawn_failure_passes_through() {
    let fake = FakeRunner::new();
    let runner = SudoCommandRunner::wrap(fake);

    let spec = CommandSpec::ufw_root(vec!["enable".into()]);
    let err = runner.run(&spec).unwrap_err();

    assert!(matches!(err, Error::CommandSpawnFailed(_)));
}

#[test]
fn binary_exists_and_fs_view_delegate_to_inner() {
    let fake = FakeRunner::new()
        .respond_file("/etc/ufw/ufw.conf", "IPT_SYSCTL=/etc/ufw/sysctl.conf\n")
        .respond_dir("/etc/ufw/applications.d", &["nginx"]);
    let runner = SudoCommandRunner::wrap(fake);

    assert!(runner.binary_exists("ufw"));
    assert!(runner.file_exists("/etc/ufw/ufw.conf"));
    assert_eq!(
        runner.read_file("/etc/ufw/ufw.conf").unwrap(),
        "IPT_SYSCTL=/etc/ufw/sysctl.conf\n"
    );
    assert_eq!(
        runner.list_dir("/etc/ufw/applications.d"),
        vec!["nginx".to_string()]
    );
}
