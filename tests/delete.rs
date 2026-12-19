use std::fs;

use assert_cmd::Command;
use predicates::prelude::*;

fn scan_one(dir: &std::path::Path) -> (std::path::PathBuf, String) {
    fs::write(dir.join("old.txt"), "data").unwrap();
    let reports = dir.join("reports");
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args([
        "scan",
        "--root",
        dir.to_str().unwrap(),
        "--report-dir",
        reports.to_str().unwrap(),
        "--stale-days",
        "0",
    ])
    .assert()
    .success();
    let report = fs::read_dir(&reports)
        .unwrap()
        .flatten()
        .next()
        .unwrap()
        .path();
    let text = fs::read_to_string(&report).unwrap();
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    let id = json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["kind"] == "stale_file" && f["path"].as_str().unwrap().ends_with("old.txt"))
        .expect("stale id")["id"]
        .as_str()
        .unwrap()
        .to_string();
    (report, id)
}

#[test]
fn delete_refuses_without_both_confirmations() {
    let dir = tempfile::tempdir().unwrap();
    let (report, id) = scan_one(dir.path());
    // no flags, empty stdin (EOF) -> interactive refusal
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args(["delete", "--report", report.to_str().unwrap(), "--id", &id])
        .write_stdin("")
        .assert()
        .code(2);
    assert!(dir.path().join("old.txt").exists());

    // only confirmation 1
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args([
        "delete",
        "--report",
        report.to_str().unwrap(),
        "--id",
        &id,
        "--confirm-delete",
        "DELETE",
    ])
    .assert()
    .code(2)
    .stderr(predicate::str::contains("confirmation 2"));
    assert!(dir.path().join("old.txt").exists());

    // wrong count
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args([
        "delete",
        "--report",
        report.to_str().unwrap(),
        "--id",
        &id,
        "--confirm-delete",
        "DELETE",
        "--confirm-count",
        "7",
    ])
    .assert()
    .code(2);
    assert!(dir.path().join("old.txt").exists());
}

#[test]
fn delete_with_both_flags_and_dry_run() {
    let dir = tempfile::tempdir().unwrap();
    let (report, id) = scan_one(dir.path());

    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args([
        "--dry-run",
        "delete",
        "--report",
        report.to_str().unwrap(),
        "--id",
        &id,
        "--confirm-delete",
        "DELETE",
        "--confirm-count",
        "1",
    ])
    .assert()
    .success();
    assert!(
        dir.path().join("old.txt").exists(),
        "dry-run deletes nothing"
    );

    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args([
        "delete",
        "--report",
        report.to_str().unwrap(),
        "--id",
        &id,
        "--confirm-delete",
        "DELETE",
        "--confirm-count",
        "1",
    ])
    .assert()
    .success();
    assert!(!dir.path().join("old.txt").exists());
}

#[test]
fn delete_interactive_typed_confirmations() {
    let dir = tempfile::tempdir().unwrap();
    let (report, id) = scan_one(dir.path());
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args(["delete", "--report", report.to_str().unwrap(), "--id", &id])
        .write_stdin("DELETE\n1\n")
        .assert()
        .success();
    assert!(!dir.path().join("old.txt").exists());
}

#[test]
fn delete_fingerprint_mismatch_aborts() {
    let dir = tempfile::tempdir().unwrap();
    let (report, id) = scan_one(dir.path());
    fs::write(dir.path().join("old.txt"), "changed-larger-content").unwrap();
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args([
        "delete",
        "--report",
        report.to_str().unwrap(),
        "--id",
        &id,
        "--confirm-delete",
        "DELETE",
        "--confirm-count",
        "1",
    ])
    .assert()
    .code(4)
    .stderr(predicate::str::contains("fingerprint mismatch"));
    assert!(dir.path().join("old.txt").exists());
}
