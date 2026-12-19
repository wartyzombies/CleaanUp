use assert_cmd::Command;
use predicates::prelude::*;

#[test]
fn quarantine_without_keep_refuses_exit_2() {
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args(["quarantine", "--id", "dup-1"]);
    cmd.assert()
        .code(2)
        .stderr(predicate::str::contains("--keep"));
}

#[test]
fn delete_without_keep_refuses_exit_2() {
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args(["delete", "--id", "dup-1"]);
    cmd.assert()
        .code(2)
        .stderr(predicate::str::contains("--keep"));
}
