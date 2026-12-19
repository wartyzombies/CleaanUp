use std::fs;

use assert_cmd::Command;

fn setup(dir: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf, String, String) {
    fs::create_dir_all(dir.join("sub")).unwrap();
    fs::write(dir.join("file.txt"), "data").unwrap();
    fs::write(dir.join("sub/inner.txt"), "in").unwrap();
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
    let text = fs::read_to_string(&report).unwrap();
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    let find = |kind: &str, suffix: &str| {
        json["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["kind"] == kind && f["path"].as_str().unwrap().ends_with(suffix))
            .unwrap_or_else(|| panic!("finding {kind} {suffix}"))["id"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let file_id = find("stale_file", "file.txt");
    let dir_id = find("stale_folder", "sub");
    (report, q, file_id, dir_id)
}

fn quarantine(
    dir: &std::path::Path,
    report: &std::path::Path,
    q: &std::path::Path,
    ids: &[String],
) -> std::path::PathBuf {
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    let mut args = vec![
        "quarantine",
        "--report",
        report.to_str().unwrap(),
        "--quarantine-dir",
        q.to_str().unwrap(),
    ];
    for id in ids {
        args.push("--id");
        args.push(id.as_str());
    }
    cmd.args(&args).assert().success();
    let _ = dir;
    fs::read_dir(q)
        .unwrap()
        .flatten()
        .next()
        .expect("run dir")
        .path()
        .join("manifest.json")
}

#[test]
fn round_trip_file_and_dir() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("root");
    fs::create_dir_all(&root).unwrap();
    let (report, q, fid, did) = setup(&root);
    let manifest = quarantine(&root, &report, &q, &[fid, did]);
    assert!(!root.join("file.txt").exists());
    assert!(!root.join("sub").exists());

    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args(["restore", "--manifest", manifest.to_str().unwrap()])
        .assert()
        .success();
    assert_eq!(fs::read_to_string(root.join("file.txt")).unwrap(), "data");
    assert_eq!(
        fs::read_to_string(root.join("sub/inner.txt")).unwrap(),
        "in"
    );
}

#[test]
fn conflict_refused_then_force_overwrites() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("root");
    fs::create_dir_all(&root).unwrap();
    let (report, q, fid, _did) = setup(&root);
    let manifest = quarantine(&root, &report, &q, &[fid]);
    fs::write(root.join("file.txt"), "new-content").unwrap();

    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args(["restore", "--manifest", manifest.to_str().unwrap()])
        .assert()
        .code(4);
    assert_eq!(
        fs::read_to_string(root.join("file.txt")).unwrap(),
        "new-content"
    );

    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args([
        "restore",
        "--manifest",
        manifest.to_str().unwrap(),
        "--force",
    ])
    .assert()
    .success();
    assert_eq!(fs::read_to_string(root.join("file.txt")).unwrap(), "data");
}

#[test]
fn corrupt_and_missing_manifest_entries_fail_safely() {
    let td = tempfile::tempdir().unwrap();
    let bad = td.path().join("bad.json");
    fs::write(&bad, "{not json").unwrap();
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args(["restore", "--manifest", bad.to_str().unwrap()])
        .assert()
        .code(2);

    // manifest pointing at a missing quarantined path -> refused (4)
    let root = td.path().join("root");
    fs::create_dir_all(&root).unwrap();
    let (report, q, fid, _did) = setup(&root);
    let manifest = quarantine(&root, &report, &q, &[fid]);
    let text = fs::read_to_string(&manifest)
        .unwrap()
        .replace("file.txt", "gone.txt");
    fs::write(&manifest, text).unwrap();
    let mut cmd = Command::cargo_bin("cleaanup").expect("bin");
    cmd.args(["restore", "--manifest", manifest.to_str().unwrap()])
        .assert()
        .code(4);
}
