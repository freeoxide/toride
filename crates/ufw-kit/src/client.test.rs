use super::*;
use crate::command::FakeRunner;
use crate::spec::*;

fn make_ufw(stdout: &str) -> Ufw {
    let runner = FakeRunner::new().respond_ok("ufw", &[], stdout);
    Ufw::with_runner(runner)
}

fn make_ufw_with_status(status_output: &str) -> Ufw {
    let runner = FakeRunner::new().respond_ok("ufw", &["status"], status_output);
    Ufw::with_runner(runner)
}

fn make_ufw_with_verbose(verbose_output: &str) -> Ufw {
    let runner = FakeRunner::new()
        .respond_ok("ufw", &["status"], "Status: active\n")
        .respond_ok("ufw", &["status", "verbose"], verbose_output);
    Ufw::with_runner(runner)
}

#[test]
fn version_should_return_version_string() {
    let ufw = make_ufw("ufw 0.36.1\n");
    let ver = ufw.version().unwrap();
    assert_eq!(ver, "ufw 0.36.1");
}

#[test]
fn status_should_parse_active() {
    let ufw = make_ufw_with_status("Status: active\n");
    let status = ufw.status().unwrap();
    assert!(status.active);
}

#[test]
fn status_should_parse_inactive() {
    let ufw = make_ufw_with_status("Status: inactive\n");
    let status = ufw.status().unwrap();
    assert!(!status.active);
}

#[test]
fn status_verbose_should_parse_defaults() {
    let output = "\
Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing)
";
    let ufw = make_ufw_with_verbose(output);
    let status = ufw.status_verbose().unwrap();
    assert!(status.active);
    assert_eq!(status.default_incoming, Some(Policy::Deny));
    assert_eq!(status.logging_level, Some(LoggingLevel::Low));
}

#[test]
fn enable_should_succeed_when_already_active() {
    let runner = FakeRunner::new().respond_ok("ufw", &["status"], "Status: active\n");
    let ufw = Ufw::with_runner(runner);
    let opts = EnableOptions::default();
    assert!(ufw.enable(&opts).is_ok());
}

#[test]
fn enable_should_succeed_with_allow_force() {
    let runner = FakeRunner::new()
        .respond_ok("ufw", &["status"], "Status: inactive\n")
        .respond_ok(
            "ufw",
            &["--force", "enable"],
            "Firewall is active and enabled on system startup\n",
        );
    let ufw = Ufw::with_runner(runner);
    let opts = EnableOptions {
        require_ssh_allow_rule: false,
        allow_force: true,
        ..Default::default()
    };
    assert!(ufw.enable(&opts).is_ok());
}

#[test]
fn enable_should_fail_on_ssh_lockout() {
    let runner = FakeRunner::new().respond_ok("ufw", &["status"], "Status: inactive\n");
    let ufw = Ufw::with_runner(runner);
    let opts = EnableOptions {
        require_ssh_allow_rule: true,
        allow_force: false,
        ..Default::default()
    };
    let result = ufw.enable(&opts);
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), Error::SshLockoutRisk(_)));
}

#[test]
fn enable_should_pass_when_ssh_rule_exists() {
    let runner = FakeRunner::new()
        .respond_ok(
            "ufw",
            &["status"],
            "Status: inactive\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW       Anywhere\n",
        )
        .respond_ok("ufw", &["enable"], "Firewall is active\n");
    let ufw = Ufw::with_runner(runner);
    let opts = EnableOptions {
        require_ssh_allow_rule: true,
        allow_force: false,
        ..Default::default()
    };
    assert!(ufw.enable(&opts).is_ok());
}

#[test]
fn force_enable_should_succeed_when_inactive() {
    let runner = FakeRunner::new()
        .respond_ok(
            "ufw",
            &["status"],
            "Status: inactive\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW       Anywhere\n",
        )
        .respond_ok(
            "ufw",
            &["--force", "enable"],
            "Firewall is active and enabled on system startup\n",
        );
    let ufw = Ufw::with_runner(runner);
    assert!(ufw.force_enable().is_ok());
}

#[test]
fn force_enable_should_succeed_when_already_active() {
    let runner = FakeRunner::new().respond_ok("ufw", &["status"], "Status: active\n");
    let ufw = Ufw::with_runner(runner);
    assert!(ufw.force_enable().is_ok());
}

#[test]
fn force_enable_should_still_trigger_lockout_check() {
    let runner = FakeRunner::new().respond_ok("ufw", &["status"], "Status: inactive\n");
    let ufw = Ufw::with_runner(runner);
    let result = ufw.force_enable();
    assert!(result.is_err());
    assert!(
        matches!(result.unwrap_err(), Error::SshLockoutRisk(_)),
        "force_enable() must still perform the SSH lockout check"
    );
}

#[test]
fn enable_should_fail_when_stdout_lacks_marker_and_stderr_empty() {
    let runner = FakeRunner::new()
        .respond_ok("ufw", &["status"], "Status: inactive\n")
        .respond_ok("ufw", &["enable"], "");
    let ufw = Ufw::with_runner(runner);
    let opts = EnableOptions {
        require_ssh_allow_rule: false,
        ..Default::default()
    };
    let result = ufw.enable(&opts);
    assert!(
        result.is_err(),
        "enable() must fail when stdout lacks the activation marker"
    );
    assert!(
        matches!(result.unwrap_err(), Error::EnableFailed(_)),
        "expected EnableFailed when the marker is absent"
    );
}

#[test]
fn enable_should_fail_on_nonzero_exit_with_stderr() {
    let runner = FakeRunner::new()
        .respond_ok("ufw", &["status"], "Status: inactive\n")
        .respond_err("ufw", &["enable"], "ERROR: problem", 1);
    let ufw = Ufw::with_runner(runner);
    let opts = EnableOptions {
        require_ssh_allow_rule: false,
        ..Default::default()
    };
    let result = ufw.enable(&opts);
    assert!(result.is_err());
    match result.unwrap_err() {
        Error::EnableFailed(msg) => assert!(msg.contains("ERROR: problem")),
        other => panic!("expected EnableFailed, got {other:?}"),
    }
}

#[test]
fn enable_should_fail_on_nonzero_exit_even_with_empty_stderr() {
    let runner = FakeRunner::new()
        .respond_ok("ufw", &["status"], "Status: inactive\n")
        .respond_err("ufw", &["enable"], "", 1);
    let ufw = Ufw::with_runner(runner);
    let opts = EnableOptions {
        require_ssh_allow_rule: false,
        ..Default::default()
    };
    let result = ufw.enable(&opts);
    assert!(
        result.is_err(),
        "enable() must fail on non-zero exit even with empty stderr"
    );
    assert!(matches!(result.unwrap_err(), Error::EnableFailed(_)));
}

#[test]
fn disable_should_fail_without_confirmation() {
    let ufw = make_ufw("");
    let opts = DisableOptions {
        require_explicit_confirmation: false,
    };
    let result = ufw.disable(&opts);
    assert!(result.is_err());
    assert!(matches!(
        result.unwrap_err(),
        Error::Validation(msg) if msg.contains("explicit confirmation")
    ));
}

#[test]
fn disable_should_succeed_with_confirmation() {
    let runner = FakeRunner::new().respond_ok(
        "ufw",
        &["disable"],
        "Firewall stopped and disabled on system startup\n",
    );
    let ufw = Ufw::with_runner(runner);
    let opts = DisableOptions {
        require_explicit_confirmation: true,
    };
    assert!(ufw.disable(&opts).is_ok());
}

#[test]
fn disable_should_fail_with_default_options() {
    let ufw = make_ufw("");
    let opts = DisableOptions::default();
    let result = ufw.disable(&opts);
    assert!(result.is_err());
}

#[test]
fn reset_should_fail_without_force() {
    let ufw = make_ufw("");
    let opts = ResetOptions {
        force: false,
        backup_first: true,
    };
    let result = ufw.reset(&opts);
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), Error::ResetRequiresForce));
}

#[test]
fn reset_should_succeed_with_force() {
    let runner =
        FakeRunner::new().respond_ok("ufw", &["--force", "reset"], "Resetting all rules\n");
    let ufw = Ufw::with_runner(runner);
    let opts = ResetOptions {
        force: true,
        backup_first: false,
    };
    let result = ufw.reset(&opts);
    assert!(
        result.is_ok(),
        "reset with force failed: {:?}",
        result.err()
    );
}

#[test]
fn set_default_policy_should_call_ufw() {
    let runner = FakeRunner::new()
        .respond_ok("ufw", &["status"], "Status: active\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW       Anywhere\n")
        .respond_ok("ufw", &["default", "in", "deny"], "Default incoming policy changed\n");
    let ufw = Ufw::with_runner(runner);
    assert!(ufw.set_default_policy(Direction::In, Policy::Deny).is_ok());
}

#[test]
fn set_default_policy_should_reject_deny_incoming_without_ssh() {
    let runner = FakeRunner::new()
        .respond_ok("ufw", &["status"], "Status: active\n\nTo                         Action      From\n--                         ------      ----\n443/tcp                     ALLOW       Anywhere\n");
    let ufw = Ufw::with_runner(runner);
    let result = ufw.set_default_policy(Direction::In, Policy::Deny);
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), Error::SshLockoutRisk(_)));
}

#[test]
fn set_default_policy_should_reject_reject_incoming_without_ssh() {
    let runner = FakeRunner::new()
        .respond_ok("ufw", &["status"], "Status: active\n\nTo                         Action      From\n--                         ------      ----\n443/tcp                     ALLOW       Anywhere\n");
    let ufw = Ufw::with_runner(runner);
    let result = ufw.set_default_policy(Direction::In, Policy::Reject);
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), Error::SshLockoutRisk(_)));
}

#[test]
fn set_default_policy_should_allow_deny_outgoing_without_ssh_check() {
    let runner = FakeRunner::new().respond_ok(
        "ufw",
        &["default", "out", "deny"],
        "Default outgoing policy changed\n",
    );
    let ufw = Ufw::with_runner(runner);
    assert!(ufw.set_default_policy(Direction::Out, Policy::Deny).is_ok());
}

#[test]
fn set_default_policy_should_allow_allow_incoming_without_ssh_check() {
    let runner = FakeRunner::new().respond_ok(
        "ufw",
        &["default", "in", "allow"],
        "Default incoming policy changed\n",
    );
    let ufw = Ufw::with_runner(runner);
    assert!(ufw.set_default_policy(Direction::In, Policy::Allow).is_ok());
}

#[test]
fn set_logging_should_call_ufw() {
    let runner = FakeRunner::new().respond_ok("ufw", &["logging", "low"], "Logging enabled\n");
    let ufw = Ufw::with_runner(runner);
    assert!(ufw.set_logging(LoggingLevel::Low).is_ok());
}

#[test]
fn add_rule_should_call_ufw() {
    let runner = FakeRunner::new().respond_ok("ufw", &[], "Rule added\n");
    let ufw = Ufw::with_runner(runner);
    let spec = RuleSpec::builder(Action::Allow)
        .to_port(443)
        .proto(Protocol::Tcp)
        .build()
        .unwrap();
    assert!(ufw.add_rule(&spec).is_ok());
}

#[test]
fn delete_rule_should_call_ufw() {
    let runner = FakeRunner::new().respond_ok("ufw", &[], "Rule deleted\n");
    let ufw = Ufw::with_runner(runner);
    let spec = RuleSpec::builder(Action::Allow)
        .to_port(443)
        .proto(Protocol::Tcp)
        .build()
        .unwrap();
    assert!(ufw.delete_rule(&spec).is_ok());
}

#[test]
fn delete_rule_number_should_fail_without_opt_in() {
    let ufw = make_ufw("");
    let opts = DeleteOptions {
        allow_numbered_delete: false,
    };
    let result = ufw.delete_rule_number(1, &opts);
    assert!(result.is_err());
}

#[test]
fn delete_rule_number_should_succeed_with_opt_in() {
    let runner = FakeRunner::new().respond_ok("ufw", &["delete", "1"], "Rule deleted\n");
    let ufw = Ufw::with_runner(runner);
    let opts = DeleteOptions {
        allow_numbered_delete: true,
    };
    assert!(ufw.delete_rule_number(1, &opts).is_ok());
}

#[test]
fn reload_should_call_ufw() {
    let runner = FakeRunner::new().respond_ok("ufw", &["reload"], "Reloaded\n");
    let ufw = Ufw::with_runner(runner);
    assert!(ufw.reload().is_ok());
}

#[test]
fn show_should_return_report_output() {
    let runner = FakeRunner::new().respond_ok(
        "ufw",
        &["show", "listening"],
        "tcp  0.0.0.0:22  0.0.0.0:*  sshd\n",
    );
    let ufw = Ufw::with_runner(runner);
    let output = ufw.show(UfwReport::Listening).unwrap();
    assert!(output.contains("sshd"));
}

#[test]
fn app_list_should_return_output() {
    let runner = FakeRunner::new().respond_ok(
        "ufw",
        &["app", "list"],
        "Available applications:\n  OpenSSH\n",
    );
    let ufw = Ufw::with_runner(runner);
    let list = ufw.app_list().unwrap();
    assert!(list.contains("OpenSSH"));
}

#[test]
fn app_info_should_return_output() {
    let runner = FakeRunner::new().respond_ok(
        "ufw",
        &["app", "info", "OpenSSH"],
        "Profile: OpenSSH\nPorts: 22/tcp\n",
    );
    let ufw = Ufw::with_runner(runner);
    let info = ufw.app_info("OpenSSH").unwrap();
    assert!(info.contains("OpenSSH"));
}

#[test]
fn app_update_all_should_call_ufw() {
    let runner = FakeRunner::new().respond_ok(
        "ufw",
        &["app", "update", "all"],
        "Updated all application profiles\n",
    );
    let ufw = Ufw::with_runner(runner);
    assert!(ufw.app_update_all().is_ok());
}

#[test]
fn find_ufw_should_error_when_not_found() {
    struct NoBinaryRunner;
    impl CommandRunner for NoBinaryRunner {
        fn run(&self, _: &CommandSpec) -> Result<CommandResult> {
            panic!("NoBinaryRunner::run should not be called")
        }
        fn binary_exists(&self, _: &str) -> bool {
            false
        }
    }

    let ufw = Ufw::with_runner(NoBinaryRunner);
    assert!(ufw.find_ufw().is_err());
}

#[test]
fn enable_should_handle_stderr_gracefully() {
    let runner = FakeRunner::new()
        .respond_ok("ufw", &["status"], "Status: inactive\n")
        .respond_err("ufw", &["enable"], "ERROR: Could not enable firewall", 1);
    let ufw = Ufw::with_runner(runner);
    let opts = EnableOptions {
        require_ssh_allow_rule: false,
        allow_force: false,
        ..Default::default()
    };
    let result = ufw.enable(&opts);
    assert!(result.is_err());
}

#[test]
fn add_route_rule_should_call_ufw() {
    let runner = FakeRunner::new().respond_ok("ufw", &[], "Rule added\n");
    let ufw = Ufw::with_runner(runner);
    let spec = RouteRuleSpec::builder(Action::Allow)
        .in_interface("eth0")
        .out_interface("eth1")
        .build()
        .unwrap();
    assert!(ufw.add_route_rule(&spec).is_ok());
}

#[test]
fn delete_route_rule_should_call_ufw() {
    let runner = FakeRunner::new().respond_ok("ufw", &[], "Rule deleted\n");
    let ufw = Ufw::with_runner(runner);
    let spec = RouteRuleSpec::builder(Action::Allow)
        .in_interface("eth0")
        .out_interface("eth1")
        .build()
        .unwrap();
    assert!(ufw.delete_route_rule(&spec).is_ok());
}

#[test]
fn app_default_should_call_ufw() {
    let runner = FakeRunner::new().respond_ok(
        "ufw",
        &["app", "default", "skip"],
        "Default application policy changed\n",
    );
    let ufw = Ufw::with_runner(runner);
    assert!(ufw.app_default(AppDefaultPolicy::Skip).is_ok());
}

#[test]
fn dry_run_should_return_output() {
    let runner = FakeRunner::new().respond_ok("ufw", &[], "Dry run output\n");
    let ufw = Ufw::with_runner(runner);
    let output = ufw.dry_run(&["allow", "443/tcp"]).unwrap();
    assert!(output.contains("Dry run"));
}

#[test]
fn dry_run_should_fail_on_error() {
    let runner = FakeRunner::new().respond_err("ufw", &[], "ERROR: invalid rule", 1);
    let ufw = Ufw::with_runner(runner);
    let result = ufw.dry_run(&["invalid"]);
    assert!(result.is_err());
}

#[test]
fn apply_rule_should_dry_run_then_execute() {
    let runner = FakeRunner::new().respond_ok("ufw", &[], "Rules updated\n");
    let ufw = Ufw::with_runner(runner);
    let spec = RuleSpec::builder(Action::Allow)
        .to_port(443)
        .proto(Protocol::Tcp)
        .build()
        .unwrap();
    let report = ufw.apply_rule(&spec).unwrap();
    assert!(report.success);
    assert!(report.dry_run_output.is_some());
}

#[test]
fn ensure_rule_should_add_when_no_existing() {
    let runner = FakeRunner::new()
        .respond_ok("ufw", &["status", "numbered"], "Status: active\n\nTo                         Action      From\n--                         ------      ----\n")
        .respond_ok("ufw", &[], "Rule added\n");
    let ufw = Ufw::with_runner(runner);
    let spec = RuleSpec::builder(Action::Allow)
        .to_port(443)
        .proto(Protocol::Tcp)
        .comment("managed:https")
        .build()
        .unwrap();
    let report = ufw.ensure_rule(&spec).unwrap();
    assert!(report.success);
    assert!(report.action.contains("add rule"));
}

#[test]
fn ensure_rule_should_skip_when_comment_exists() {
    let runner = FakeRunner::new()
        .respond_ok("ufw", &["status", "numbered"], "Status: active\n\nTo                         Action      From\n--                         ------      ----\n[ 1] 443/tcp ALLOW IN Anywhere comment managed:https\n");
    let ufw = Ufw::with_runner(runner);
    let spec = RuleSpec::builder(Action::Allow)
        .to_port(443)
        .proto(Protocol::Tcp)
        .comment("managed:https")
        .build()
        .unwrap();
    let report = ufw.ensure_rule(&spec).unwrap();
    assert!(report.success);
    assert!(report.action.contains("already exists"));
}

#[test]
fn ensure_rule_should_add_when_no_comment() {
    let runner = FakeRunner::new().respond_ok("ufw", &[], "Rule added\n");
    let ufw = Ufw::with_runner(runner);
    let spec = RuleSpec::builder(Action::Allow)
        .to_port(443)
        .proto(Protocol::Tcp)
        .build()
        .unwrap();
    let report = ufw.ensure_rule(&spec).unwrap();
    assert!(report.success);
}

#[test]
fn ensure_rule_should_replace_when_comment_matches_but_rule_differs() {
    let runner = FakeRunner::new()
        .respond_ok("ufw", &["status", "numbered"],
            "Status: active\n\nTo                         Action      From\n--                         ------      ----\n[ 1] 80/tcp ALLOW IN Anywhere comment managed:web\n")
        .respond_ok("ufw", &["delete", "1"], "Deleting:\n allow 80/tcp\nRule deleted\n")
        .respond_ok("ufw", &[], "Rule added\n");
    let ufw = Ufw::with_runner(runner);
    let spec = RuleSpec::builder(Action::Allow)
        .to_port(443)
        .proto(Protocol::Tcp)
        .comment("managed:web")
        .build()
        .unwrap();
    let report = ufw.ensure_rule(&spec).unwrap();
    assert!(report.success);
    assert!(report.action.contains("replaced rule"));
}

#[test]
fn ensure_rule_should_replace_when_existing_rule_ports_differ_by_prefix() {
    // Regression: raw substring matching treated Single(22) as present when
    // 8022/tcp existed, silently keeping rule drift as "already exists".
    let runner = FakeRunner::new()
        .respond_ok("ufw", &["status", "numbered"],
            "Status: active\n\nTo                         Action      From\n--                         ------      ----\n[ 1] 8022/tcp ALLOW IN Anywhere comment managed:ssh\n")
        .respond_ok("ufw", &["delete", "1"], "Deleting:\n allow 8022/tcp\nRule deleted\n")
        .respond_ok("ufw", &[], "Rule added\n");
    let ufw = Ufw::with_runner(runner);
    let spec = RuleSpec::builder(Action::Allow)
        .direction(Direction::In)
        .to_port(22)
        .proto(Protocol::Tcp)
        .comment("managed:ssh")
        .build()
        .unwrap();
    let report = ufw.ensure_rule(&spec).unwrap();
    assert!(
        report.action.contains("replaced rule"),
        "8022/tcp must not satisfy a port-22 spec, got: {}",
        report.action
    );
}

#[test]
fn ensure_rule_should_replace_when_source_address_differs_by_prefix() {
    // Regression: 10.0.0.10 satisfied a 10.0.0.1 source via substring match.
    let runner = FakeRunner::new()
        .respond_ok("ufw", &["status", "numbered"],
            "Status: active\n\nTo                         Action      From\n--                         ------      ----\n[ 1] 443/tcp ALLOW IN 10.0.0.10 comment managed:web\n")
        .respond_ok("ufw", &["delete", "1"], "Deleting:\n allow 443/tcp\nRule deleted\n")
        .respond_ok("ufw", &[], "Rule added\n");
    let ufw = Ufw::with_runner(runner);
    let spec = RuleSpec::builder(Action::Allow)
        .direction(Direction::In)
        .from(Address::Ip("10.0.0.1".parse().unwrap()))
        .to_port(443)
        .proto(Protocol::Tcp)
        .comment("managed:web")
        .build()
        .unwrap();
    let report = ufw.ensure_rule(&spec).unwrap();
    assert!(
        report.action.contains("replaced rule"),
        "10.0.0.10 must not satisfy a 10.0.0.1 source, got: {}",
        report.action
    );
}

#[test]
fn delete_rules_by_comment_should_delete_matching_rules_bottom_to_top() {
    let runner = FakeRunner::new()
        .respond_ok("ufw", &["status", "numbered"],
            "Status: active\n\nTo                         Action      From\n--                         ------      ----\n\
             [ 1] 22/tcp ALLOW IN Anywhere comment managed:ssh\n\
             [ 2] 80/tcp ALLOW IN Anywhere comment managed:staging\n\
             [ 3] 443/tcp ALLOW IN Anywhere comment managed:staging\n")
        .respond_ok("ufw", &["delete", "3"], "Deleting:\n allow 443/tcp\nRule deleted\n")
        .respond_ok("ufw", &["delete", "2"], "Deleting:\n allow 80/tcp\nRule deleted\n");
    let ufw = Ufw::with_runner(runner);
    let count = ufw.delete_rules_by_comment("managed:staging").unwrap();
    assert_eq!(count, 2);
}

/// An empty comment would substring-match every commented rule; it must be
/// refused before any command runs.
#[test]
fn delete_rules_by_comment_should_reject_empty_comment_without_running_commands() {
    let runner = Counting::new(FakeRunner::new().respond_ok(
        "ufw",
        &["status", "numbered"],
        "Status: active\n\nTo                         Action      From\n--                         ------      ----\n\
             [ 1] 22/tcp ALLOW IN Anywhere comment managed:ssh\n",
    ));
    let ufw = Ufw::with_runner(runner.clone());
    let result = ufw.delete_rules_by_comment("");
    assert!(
        matches!(result.unwrap_err(), Error::Validation(_)),
        "empty comment must be a validation error"
    );
    assert_eq!(
        runner.executions(),
        0,
        "an empty comment must invoke zero commands (no status read, no deletes)"
    );
}

#[test]
fn delete_rules_by_comment_should_return_zero_when_no_matches() {
    let runner = FakeRunner::new()
        .respond_ok("ufw", &["status", "numbered"],
            "Status: active\n\nTo                         Action      From\n--                         ------      ----\n\
             [ 1] 22/tcp ALLOW IN Anywhere comment managed:ssh\n");
    let ufw = Ufw::with_runner(runner);
    let count = ufw.delete_rules_by_comment("managed:nonexistent").unwrap();
    assert_eq!(count, 0);
}

#[test]
fn check_ssh_structured_should_find_incoming_ssh_allow() {
    let runner = FakeRunner::new()
        .respond_ok("ufw", &["status"], "Status: active\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW       Anywhere\n");
    let ufw = Ufw::with_runner(runner);
    let result = ufw.check_ssh_lockout_structured(&[22]);
    assert!(result.has_incoming_ssh_allow);
    assert_eq!(result.matching_rules.len(), 1);
    assert_eq!(result.checked_ports, vec![22]);
}

#[test]
fn check_ssh_structured_should_not_match_outgoing_ssh() {
    let runner = FakeRunner::new()
        .respond_ok("ufw", &["status"], "Status: active\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW OUT   Anywhere\n");
    let ufw = Ufw::with_runner(runner);
    let result = ufw.check_ssh_lockout_structured(&[22]);
    assert!(!result.has_incoming_ssh_allow);
}

#[test]
fn check_ssh_structured_should_match_limit_action() {
    let runner = FakeRunner::new()
        .respond_ok("ufw", &["status"], "Status: active\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     LIMIT       Anywhere\n");
    let ufw = Ufw::with_runner(runner);
    let result = ufw.check_ssh_lockout_structured(&[22]);
    assert!(result.has_incoming_ssh_allow);
}

#[test]
fn check_ssh_structured_should_match_ssh_service_name() {
    let runner = FakeRunner::new()
        .respond_ok("ufw", &["status"], "Status: active\n\nTo                         Action      From\n--                         ------      ----\nssh                        ALLOW       Anywhere\n");
    let ufw = Ufw::with_runner(runner);
    let result = ufw.check_ssh_lockout_structured(&[22]);
    assert!(result.has_incoming_ssh_allow);
}

#[test]
fn check_ssh_structured_should_not_match_deny_action() {
    let runner = FakeRunner::new()
        .respond_ok("ufw", &["status"], "Status: active\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     DENY        Anywhere\n");
    let ufw = Ufw::with_runner(runner);
    let result = ufw.check_ssh_lockout_structured(&[22]);
    assert!(!result.has_incoming_ssh_allow);
}

#[test]
fn check_ssh_structured_should_detect_interface_scope() {
    let runner = FakeRunner::new()
        .respond_ok("ufw", &["status"], "Status: active\n\nTo                         Action      From\n--                         ------      ----\n22/tcp on eth0             ALLOW       Anywhere\n");
    let ufw = Ufw::with_runner(runner);
    let result = ufw.check_ssh_lockout_structured(&[22]);
    assert!(result.has_incoming_ssh_allow);
    assert!(result.interface_scoped);
}

#[test]
fn check_ssh_structured_should_return_empty_on_status_failure() {
    struct FailRunner;
    impl CommandRunner for FailRunner {
        fn run(&self, _: &CommandSpec) -> Result<CommandResult> {
            Err(Error::UfwNotFound("not found".into()))
        }
        fn binary_exists(&self, _: &str) -> bool {
            false
        }
    }
    let ufw = Ufw::with_runner(FailRunner);
    let result = ufw.check_ssh_lockout_structured(&[22]);
    assert!(!result.has_incoming_ssh_allow);
    assert_eq!(result.matching_rules, Vec::new());
    assert_eq!(result.checked_ports, vec![22]);
}

#[test]
fn check_ssh_structured_should_not_green_light_on_ssh_comment() {
    // Regression: a comment mentioning ssh used to satisfy the lockout guard.
    let runner = FakeRunner::new()
        .respond_ok("ufw", &["status"], "Status: active\n\nTo                         Action      From\n--                         ------      ----\n443/tcp                    ALLOW IN    Anywhere comment web not ssh\n");
    let ufw = Ufw::with_runner(runner);
    let result = ufw.check_ssh_lockout_structured(&[22]);
    assert!(
        !result.has_incoming_ssh_allow,
        "a port-443 rule whose comment says 'web not ssh' must not count as SSH"
    );
}

#[test]
fn check_ssh_structured_should_not_green_light_on_prefix_port() {
    // Regression: 8022 counted for port 22 via raw substring match.
    let runner = FakeRunner::new()
        .respond_ok("ufw", &["status"], "Status: active\n\nTo                         Action      From\n--                         ------      ----\n8022/tcp                   ALLOW IN    Anywhere\n");
    let ufw = Ufw::with_runner(runner);
    let result = ufw.check_ssh_lockout_structured(&[22]);
    assert!(!result.has_incoming_ssh_allow);
}

#[test]
fn check_ssh_structured_should_match_configured_alternate_port() {
    let runner = FakeRunner::new()
        .respond_ok("ufw", &["status"], "Status: active\n\nTo                         Action      From\n--                         ------      ----\n2222/tcp                   ALLOW IN    Anywhere\n");
    let ufw = Ufw::with_runner(runner);
    let result = ufw.check_ssh_lockout_structured(&[2222]);
    assert!(result.has_incoming_ssh_allow);
}

#[test]
fn check_ssh_structured_should_not_count_source_port() {
    // A rule allowing TO port 80 FROM source port 22 must not count.
    let runner = FakeRunner::new()
        .respond_ok("ufw", &["status"], "Status: active\n\nTo                         Action      From\n--                         ------      ----\n80/tcp                     ALLOW IN    10.0.0.5 port 22\n");
    let ufw = Ufw::with_runner(runner);
    let result = ufw.check_ssh_lockout_structured(&[22]);
    assert!(!result.has_incoming_ssh_allow);
}

#[test]
fn insert_rule_should_call_ufw_with_insert_position() {
    let runner = FakeRunner::new().respond_ok("ufw", &[], "Rule inserted\n");
    let ufw = Ufw::with_runner(runner);
    let spec = RuleSpec::builder(Action::Allow)
        .to_port(80)
        .proto(Protocol::Tcp)
        .build()
        .unwrap();
    assert!(ufw.insert_rule(1, &spec).is_ok());
}

#[test]
fn insert_rule_should_set_position_to_insert_n() {
    let runner = FakeRunner::new().respond_ok("ufw", &[], "Rule inserted\n");
    let ufw = Ufw::with_runner(runner);
    let spec = RuleSpec::builder(Action::Allow)
        .to_port(443)
        .proto(Protocol::Tcp)
        .build()
        .unwrap();
    assert!(ufw.insert_rule(3, &spec).is_ok());
}

#[test]
fn app_update_should_call_ufw_with_app_update_name() {
    let runner =
        FakeRunner::new().respond_ok("ufw", &["app", "update", "OpenSSH"], "Profile updated\n");
    let ufw = Ufw::with_runner(runner);
    assert!(ufw.app_update("OpenSSH").is_ok());
}

#[test]
fn app_update_should_fail_on_error() {
    let runner = FakeRunner::new().respond_err(
        "ufw",
        &["app", "update", "NonExistent"],
        "ERROR: profile not found",
        1,
    );
    let ufw = Ufw::with_runner(runner);
    assert!(ufw.app_update("NonExistent").is_err());
}

#[test]
fn status_numbered_should_parse_numbered_output() {
    let output = "Status: active\n\nTo                         Action      From\n--                         ------      ----\n[ 1] 22/tcp                     ALLOW IN    Anywhere\n[ 2] 443/tcp                    ALLOW IN    Anywhere\n";
    let runner = FakeRunner::new().respond_ok("ufw", &["status", "numbered"], output);
    let ufw = Ufw::with_runner(runner);
    let status = ufw.status_numbered().unwrap();
    assert!(status.active);
    assert_eq!(status.rules.len(), 2);
    assert_eq!(status.rules[0].number, Some(1));
    assert_eq!(status.rules[1].number, Some(2));
}

#[test]
fn status_numbered_should_parse_empty_numbered_output() {
    let output = "Status: active\n\nTo                         Action      From\n--                         ------      ----\n";
    let runner = FakeRunner::new().respond_ok("ufw", &["status", "numbered"], output);
    let ufw = Ufw::with_runner(runner);
    let status = ufw.status_numbered().unwrap();
    assert!(status.active);
    assert_eq!(status.rules, Vec::new());
}

const ACTIVE_STATUS: &str = "Status: active\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW IN    Anywhere\n";

struct Counting<F> {
    inner: std::sync::Arc<F>,
    count: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl<F> Clone for Counting<F> {
    fn clone(&self) -> Self {
        Self {
            inner: std::sync::Arc::clone(&self.inner),
            count: std::sync::Arc::clone(&self.count),
        }
    }
}

impl<F: CommandRunner> Counting<F> {
    fn new(inner: F) -> Self {
        Self {
            inner: std::sync::Arc::new(inner),
            count: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    fn executions(&self) -> usize {
        self.count.load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl<F: CommandRunner> CommandRunner for Counting<F> {
    fn run(&self, spec: &crate::spec::CommandSpec) -> Result<crate::spec::CommandResult> {
        self.count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.inner.run(spec)
    }

    fn binary_exists(&self, name: &str) -> bool {
        self.inner.binary_exists(name)
    }
}

#[test]
fn version_is_spawned_once_per_client() {
    let runner = Counting::new(FakeRunner::new().respond_ok("ufw", &["--version"], "ufw 0.36.2\n"));
    let ufw = Ufw::with_runner(runner.clone());

    let first = ufw.version().expect("first version read");
    let second = ufw.version().expect("memoized version read");

    assert_eq!(first, "ufw 0.36.2");
    assert_eq!(first, second);
    assert_eq!(
        runner.executions(),
        1,
        "the second read must be served from the client-lifetime memo"
    );
}

#[test]
fn version_failure_is_not_memoized() {
    let runner = Counting::new(FakeRunner::new());
    let ufw = Ufw::with_runner(runner.clone());

    assert!(ufw.version().is_err());
    assert!(ufw.version().is_err());
    assert_eq!(
        runner.executions(),
        2,
        "a failed version read must be retried, not memoized"
    );
}

#[test]
fn status_is_cached_within_the_ttl_window() {
    let runner = Counting::new(FakeRunner::new().respond_ok("ufw", &["status"], ACTIVE_STATUS));
    let ufw = Ufw::with_runner(runner.clone());

    let first = ufw.status().expect("first status read");
    let second = ufw.status().expect("cached status read");

    assert_eq!(first, second);
    assert!(second.active);
    assert_eq!(
        runner.executions(),
        1,
        "back-to-back status reads must share one fetch"
    );
}

#[test]
fn status_cache_expires_after_the_ttl() {
    let runner = Counting::new(FakeRunner::new().respond_ok("ufw", &["status"], ACTIVE_STATUS));
    let ufw = Ufw::with_runner(runner.clone());
    ufw.set_status_ttl_for_test(std::time::Duration::from_millis(1));

    let _ = ufw.status().expect("first status read");
    std::thread::sleep(std::time::Duration::from_millis(3));
    let _ = ufw.status().expect("post-expiry status read");

    assert_eq!(
        runner.executions(),
        2,
        "an expired cache entry must trigger a fresh fetch"
    );
}

#[test]
fn status_failure_is_not_cached() {
    let runner = Counting::new(FakeRunner::new());
    let ufw = Ufw::with_runner(runner.clone());

    assert!(ufw.status().is_err(), "unregistered command must fail");
    assert!(ufw.status().is_err(), "second call must retry, not replay");
    assert_eq!(runner.executions(), 2);
}

#[test]
fn status_verbose_is_cached_independently_of_status() {
    let runner = Counting::new(
        FakeRunner::new()
            .respond_ok("ufw", &["status"], ACTIVE_STATUS)
            .respond_ok(
                "ufw",
                &["status", "verbose"],
                "Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing)\n",
            ),
    );
    let ufw = Ufw::with_runner(runner.clone());

    let _ = ufw.status().expect("status read");
    let first = ufw.status_verbose().expect("verbose read");
    let second = ufw.status_verbose().expect("cached verbose read");

    assert_eq!(first, second);
    assert_eq!(first.default_incoming, Some(Policy::Deny));
    assert_eq!(
        runner.executions(),
        2,
        "one status + one verbose fetch; the second verbose read is cached"
    );
}

#[test]
fn mutating_command_invalidates_the_status_cache() {
    let runner = Counting::new(
        FakeRunner::new()
            .respond_ok("ufw", &["status"], ACTIVE_STATUS)
            .respond_ok("ufw", &["reload"], ""),
    );
    let ufw = Ufw::with_runner(runner.clone());

    let _ = ufw.status().expect("status read");
    assert!(ufw.reload().is_ok(), "reload must succeed");
    let _ = ufw.status().expect("post-mutation status read");

    assert_eq!(
        runner.executions(),
        3,
        "a mutating command must drop the cached status document"
    );
}

#[test]
fn app_update_keeps_the_status_cache() {
    let runner = Counting::new(
        FakeRunner::new()
            .respond_ok("ufw", &["status"], ACTIVE_STATUS)
            .respond_ok("ufw", &["app", "update", "OpenSSH"], ""),
    );
    let ufw = Ufw::with_runner(runner.clone());

    let _ = ufw.status().expect("status read");
    assert!(ufw.app_update("OpenSSH").is_ok(), "app update must succeed");
    let _ = ufw.status().expect("post-update status read");

    assert_eq!(
        runner.executions(),
        2,
        "1 status fetch + 1 app update: the post-update status read must be \
         served from the cache"
    );
}
