use std::fs;

use assert_cmd::Command;
use predicates::prelude::*;

fn make_report(dir: &std::path::Path) -> std::path::PathBuf {
    fs::create_dir_all(dir.join("foo copy")).unwrap();
    fs::write(dir.join("note.txt"), "hi").unwrap();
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
    fs::read_dir(&reports)
        .unwrap()
        .flatten()
        .next()
        .expect("report")
        .path()
}

#[test]
fn export_creates_json_csv_txt() {
    let dir = tempfile::tempdir().unwrap();
    let report = make_report(dir.path());
    let to = dir.path().join("out");
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args([
        "export",
        "--report",
        report.to_str().unwrap(),
        "--to",
        to.to_str().unwrap(),
    ]);
    cmd.assert().success();

    for name in ["report.json", "findings.csv", "report.txt"] {
        assert!(to.join(name).exists(), "missing {name}");
    }
    let csv = fs::read_to_string(to.join("findings.csv")).unwrap();
    assert!(csv.starts_with("id,kind,path,size_bytes,created,modified,accessed,reason,tags,group_id,recommended_action"), "{csv}");
    assert!(csv.contains("copy_folder"), "{csv}");
    let json = fs::read_to_string(to.join("report.json")).unwrap();
    assert!(json.contains("\"schema_version\""));
    let txt = fs::read_to_string(to.join("report.txt")).unwrap();
    assert!(txt.contains("foo copy"), "{txt}");
    // source untouched
    assert!(report.exists());
}

#[test]
fn export_latest_and_invalid_target() {
    let dir = tempfile::tempdir().unwrap();
    let report = make_report(dir.path());
    let reports_dir = report.parent().unwrap().to_path_buf();
    let to = dir.path().join("out2");
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args([
        "export",
        "--report-dir",
        reports_dir.to_str().unwrap(),
        "--to",
        to.to_str().unwrap(),
    ]);
    cmd.assert().success();
    assert!(to.join("findings.csv").exists());

    // invalid target: existing file where a dir is required -> usage exit 2
    let file_target = dir.path().join("afile");
    fs::write(&file_target, "x").unwrap();
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args([
        "export",
        "--report",
        report.to_str().unwrap(),
        "--to",
        file_target.to_str().unwrap(),
    ]);
    cmd.assert().code(2);
}

#[test]
fn export_requires_to() {
    let dir = tempfile::tempdir().unwrap();
    let report = make_report(dir.path());
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args(["export", "--report", report.to_str().unwrap()]);
    cmd.assert()
        .code(2)
        .stderr(predicate::str::contains("--to"));
}
