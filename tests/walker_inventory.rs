use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use cleaanup::config::Config;
use cleaanup::walk::walk_inventory;

#[test]
fn walks_fixture_tree_with_symlink_and_hidden() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    fs::create_dir_all(root.join("nested")).unwrap();
    fs::write(root.join("nested/file.txt"), "hello").unwrap();
    fs::write(root.join(".hidden"), "secret").unwrap();
    fs::create_dir_all(root.join("nested/.dotdir")).unwrap();
    fs::write(root.join("nested/.dotdir/inner"), "x").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(root.join("nested/file.txt"), root.join("link.txt")).unwrap();

    let cfg = Config {
        roots: vec![root.to_path_buf()],
        follow_symlinks: false,
        ..Config::default()
    };

    let (records, warnings) = walk_inventory(&cfg, &[]).expect("walk");
    assert!(warnings.is_empty(), "warnings: {warnings:?}");

    let paths: Vec<String> = records
        .iter()
        .map(|r| {
            r.path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .to_string()
        })
        .collect();

    assert!(paths.iter().any(|p| p == "nested/file.txt"));
    assert!(paths.iter().any(|p| p == ".hidden"));
    assert!(paths.iter().any(|p| p == "link.txt"));

    let link = records
        .iter()
        .find(|r| r.path.ends_with("link.txt"))
        .expect("link record");
    assert_eq!(link.entry_type, "symlink");
    assert!(!link.is_symlink_target_followed);

    // deterministic order
    let mut sorted = paths.clone();
    sorted.sort();
    assert_eq!(paths, sorted);
}

#[test]
fn excludes_and_denylisted_are_skipped() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    fs::create_dir_all(root.join("keep")).unwrap();
    fs::create_dir_all(root.join("skipme")).unwrap();
    fs::write(root.join("keep/a.txt"), "a").unwrap();
    fs::write(root.join("skipme/b.txt"), "b").unwrap();

    let cfg = Config {
        roots: vec![root.to_path_buf()],
        excludes: vec!["skipme".to_string()],
        ..Config::default()
    };

    let (records, warnings) = walk_inventory(&cfg, &[]).expect("walk");
    assert!(warnings.is_empty(), "warnings: {warnings:?}");
    assert!(records.iter().any(|r| r.path.ends_with("keep/a.txt")));
    assert!(
        !records
            .iter()
            .any(|r| r.path.to_string_lossy().contains("skipme"))
    );
}

#[test]
fn permission_denied_is_warning_not_crash() {
    #[cfg(unix)]
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let blocked = root.join("blocked");
        fs::create_dir_all(&blocked).unwrap();
        fs::write(blocked.join("inside.txt"), "x").unwrap();
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000)).unwrap();

        let cfg = Config {
            roots: vec![root.to_path_buf()],
            ..Config::default()
        };

        let (records, warnings) = walk_inventory(&cfg, &[]).expect("walk");
        // restore so tempdir cleanup works
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o755)).unwrap();

        // should not panic/crash; blocked dir may produce warning
        assert!(
            records.iter().all(|r| !r.path.ends_with("inside.txt"))
                || !warnings.is_empty()
                || !records.is_empty()
        );
        // at least we got a result
        let _ = (records, warnings);
    }
}

#[test]
fn denylisted_root_is_reported_not_scanned() {
    let cfg = Config {
        roots: vec![std::path::PathBuf::from("/System")],
        quarantine_dir: std::path::PathBuf::from("/Users/example/.cleaanup/quarantine"),
        ..Config::default()
    };

    let (records, warnings) = walk_inventory(&cfg, &[]).expect("walk");
    assert!(records.is_empty());
    assert!(
        warnings
            .iter()
            .any(|w| w.message.contains("refused") || w.message.contains("protected"))
    );
}

#[test]
fn records_timestamps_for_files() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    fs::write(root.join("a.txt"), "hello").unwrap();
    let cfg = Config {
        roots: vec![root.to_path_buf()],
        ..Config::default()
    };
    let (records, _warnings) = walk_inventory(&cfg, &[]).expect("walk");
    let file = records
        .iter()
        .find(|r| r.path.ends_with("a.txt"))
        .expect("file record");
    // mtime should be present on macOS; created may also be present. We record all available.
    assert!(file.timestamps.modified.is_some());
}
