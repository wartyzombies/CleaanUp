use std::fs;

use assert_cmd::Command;

fn scan(dir: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
    fs::write(dir.join("old.txt"), "data").unwrap();
    let reports = dir.join("reports");
    let q = dir.join("q");
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args([
        "scan",
        "--root",
        dir.to_str().unwrap(),
        "--report-dir",
        reports.to_str().unwrap(),
        "--quarantine-dir",
        q.to_str().unwrap(),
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
    (report, q)
}

fn first_stale_id(report: &std::path::Path) -> String {
    let text = fs::read_to_string(report).unwrap();
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["kind"] == "stale_file")
        .expect("stale finding")["id"]
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn quarantine_moves_and_writes_manifest() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    fs::create_dir_all(&root).unwrap();
    let (report, q) = scan(&root);
    let id = first_stale_id(&report);

    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args([
        "quarantine",
        "--report",
        report.to_str().unwrap(),
        "--id",
        &id,
        "--quarantine-dir",
        q.to_str().unwrap(),
    ])
    .assert()
    .success();

    assert!(!root.join("old.txt").exists(), "moved away");
    let run_dirs: Vec<_> = fs::read_dir(&q).unwrap().flatten().collect();
    assert_eq!(run_dirs.len(), 1);
    let manifest_path = run_dirs[0].path().join("manifest.json");
    assert!(manifest_path.exists());
    let manifest: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    assert_eq!(manifest["entries"].as_array().unwrap().len(), 1);
    let quarantined = manifest["entries"][0]["quarantined"].as_str().unwrap();
    assert!(std::path::Path::new(quarantined).exists());
    assert!(quarantined.contains("old.txt"));
}

#[test]
fn quarantine_dry_run_moves_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    fs::create_dir_all(&root).unwrap();
    let (report, q) = scan(&root);
    let id = first_stale_id(&report);

    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args([
        "--dry-run",
        "quarantine",
        "--report",
        report.to_str().unwrap(),
        "--id",
        &id,
        "--quarantine-dir",
        q.to_str().unwrap(),
    ])
    .assert()
    .success();

    assert!(root.join("old.txt").exists(), "dry-run must not move");
    assert!(!q.exists(), "dry-run must not create quarantine dir");
}
