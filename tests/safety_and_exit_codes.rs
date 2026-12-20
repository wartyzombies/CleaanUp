use assert_cmd::Command;
use predicates::prelude::*;
use std::fs;

#[test]
fn usage_error_exits_2() {
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.arg("nope");
    cmd.assert()
        .code(2)
        .stderr(predicate::str::contains("error:"));
}

#[test]
fn scan_refuses_denylisted_root() {
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args(["scan", "--root", "/System"]);
    cmd.assert()
        .code(4)
        .stderr(predicate::str::contains("refused").or(predicate::str::contains("protected")));
}

#[test]
fn scan_refuses_quarantine_root_as_target_root() {
    let dir = tempfile::tempdir().expect("tempdir");
    let q = dir.path().join("q");
    fs::create_dir_all(&q).expect("mkdir");
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args([
        "scan",
        "--root",
        q.to_str().unwrap(),
        "--quarantine-dir",
        q.to_str().unwrap(),
    ]);
    cmd.assert()
        .code(4)
        .stderr(predicate::str::contains("quarantine"));
}

#[test]
fn scan_refuses_case_variant_protected_root() {
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args(["scan", "--root", "/SYSTEM"]);
    cmd.assert()
        .code(4)
        .stderr(predicate::str::contains("refused").or(predicate::str::contains("protected")));
}
