use std::fs;

use assert_cmd::Command;
use predicates::prelude::*;

#[test]
fn quarantine_duplicate_without_keep_refuses() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.txt"), "same").unwrap();
    fs::write(dir.path().join("b.txt"), "same").unwrap();
    let reports = dir.path().join("reports");
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args([
        "scan",
        "--root",
        dir.path().to_str().unwrap(),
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

    // find a duplicate finding id from the report
    let text = fs::read_to_string(&report).unwrap();
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    let dup_id = json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["kind"] == "duplicate_file")
        .expect("dup finding")["id"]
        .as_str()
        .unwrap()
        .to_string();

    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args([
        "quarantine",
        "--report",
        report.to_str().unwrap(),
        "--id",
        &dup_id,
    ]);
    cmd.assert()
        .code(2)
        .stderr(predicate::str::contains("--keep"));
    // nothing moved
    assert!(dir.path().join("a.txt").exists());
}

#[test]
fn delete_without_keep_refuses_exit_2() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.txt"), "same").unwrap();
    fs::write(dir.path().join("b.txt"), "same").unwrap();
    let reports = dir.path().join("reports");
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args([
        "scan",
        "--root",
        dir.path().to_str().unwrap(),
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
    let dup_id = json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["kind"] == "duplicate_file")
        .expect("dup")["id"]
        .as_str()
        .unwrap()
        .to_string();
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args([
        "delete",
        "--report",
        report.to_str().unwrap(),
        "--id",
        &dup_id,
    ])
    .write_stdin("DELETE\n1\n")
    .assert()
    .code(2)
    .stderr(predicate::str::contains("--keep"));
    assert!(dir.path().join("a.txt").exists());
}
