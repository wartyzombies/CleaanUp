use assert_cmd::Command;
use predicates::prelude::*;

#[test]
fn help_shows_commands() {
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.arg("--help");
    cmd.assert()
        .success()
        .stdout(predicate::str::contains("scan"))
        .stdout(predicate::str::contains("list"))
        .stdout(predicate::str::contains("export"))
        .stdout(predicate::str::contains("quarantine"))
        .stdout(predicate::str::contains("restore"))
        .stdout(predicate::str::contains("delete"))
        .stdout(predicate::str::contains("roots"));
}

#[test]
fn scan_dry_run_outputs_report_json() {
    let dir = tempfile::tempdir().unwrap();
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.env("HOME", dir.path()).args([
        "scan",
        "--dry-run",
        "--report-dir",
        dir.path().to_str().unwrap(),
    ]);
    cmd.assert()
        .success()
        .stdout(predicate::str::contains("\"schema_version\""))
        .stdout(predicate::str::contains("\"findings\""))
        .stdout(predicate::str::contains("\"dry_run\": true"));
}

#[test]
fn default_scan_outputs_report_json() {
    let dir = tempfile::tempdir().unwrap();
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.env("HOME", dir.path())
        .args(["scan", "--report-dir", dir.path().to_str().unwrap()]);
    cmd.assert()
        .success()
        .stdout(predicate::str::contains("\"schema_version\""))
        .stdout(predicate::str::contains("\"findings\""));
}

#[test]
fn quiet_scan_suppresses_summary() {
    let dir = tempfile::tempdir().unwrap();
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.env("HOME", dir.path()).args([
        "--quiet",
        "scan",
        "--report-dir",
        dir.path().to_str().unwrap(),
    ]);
    let out = cmd.assert().success();
    let stderr = String::from_utf8_lossy(&out.get_output().stderr).to_string();
    assert!(
        !stderr.contains("findings:"),
        "quiet must suppress summary: {stderr}"
    );
}
