use std::fs;

use assert_cmd::Command;
use predicates::prelude::*;

fn scan_fixture(dir: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
    fs::create_dir_all(dir.join("foo copy")).unwrap();
    fs::write(dir.join("dup1.txt"), "same").unwrap();
    fs::write(dir.join("dup2.txt"), "same").unwrap();
    let reports = dir.join("reports");
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    let out = cmd
        .args([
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
    let files: Vec<_> = fs::read_dir(&reports)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    assert_eq!(files.len(), 1, "one timestamped report written: {files:?}");
    let _ = out;
    (files[0].clone(), reports)
}

#[test]
fn scan_writes_timestamped_report_and_list_filters() {
    let dir = tempfile::tempdir().unwrap();
    let (report, _reports) = scan_fixture(dir.path());
    let text = fs::read_to_string(&report).unwrap();
    for needle in [
        "\"schema_version\"",
        "\"generated_at\"",
        "\"findings\"",
        "\"copy_folder\"",
        "\"duplicate_file\"",
    ] {
        assert!(text.contains(needle), "report missing {needle}");
    }

    // list --format json --kind copy_folder
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args([
        "list",
        "--report",
        report.to_str().unwrap(),
        "--format",
        "json",
        "--kind",
        "copy_folder",
    ]);
    let out = cmd.assert().success();
    let stdout = String::from_utf8_lossy(&out.get_output().stdout).to_string();
    assert!(stdout.contains("foo copy"), "{stdout}");
    assert!(!stdout.contains("dup1"), "{stdout}");

    // table format includes fields
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args([
        "list",
        "--report",
        report.to_str().unwrap(),
        "--kind",
        "duplicate_file",
    ]);
    cmd.assert()
        .success()
        .stdout(predicate::str::contains("dup1"))
        .stdout(predicate::str::contains("dup-"));
}

#[test]
fn list_latest_from_report_dir() {
    let dir = tempfile::tempdir().unwrap();
    let (_report, reports) = scan_fixture(dir.path());
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args([
        "list",
        "--report-dir",
        reports.to_str().unwrap(),
        "--format",
        "json",
    ]);
    cmd.assert()
        .success()
        .stdout(predicate::str::contains("\"findings\"").or(predicate::str::contains("dup1")));
}

#[test]
fn missing_root_is_partial_exit_3_with_report() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("does-not-exist");
    let reports = dir.path().join("reports");
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args([
        "scan",
        "--root",
        missing.to_str().unwrap(),
        "--report-dir",
        reports.to_str().unwrap(),
    ])
    .assert()
    .code(3);
    let written: Vec<_> = fs::read_dir(&reports).unwrap().flatten().collect();
    assert_eq!(written.len(), 1, "report still written on partial scan");
}
