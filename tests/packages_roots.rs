use std::fs;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use cleaanup::cli::Profile;
use cleaanup::config::Config;
use cleaanup::packages::{DetectedRoot, RootKind, detect_roots};
use cleaanup::walk::walk_inventory;

#[test]
fn walk_tags_terminal_app_and_cache() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin = dir.path().join("bin");
    let cache = dir.path().join("registry");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&cache).unwrap();
    let exe = bin.join("mytool");
    fs::write(&exe, "#!/bin/sh\n").unwrap();
    fs::write(cache.join("crate.crate"), "x").unwrap();
    #[cfg(unix)]
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();

    let detected = vec![
        DetectedRoot {
            path: bin.clone(),
            manager: "cargo".into(),
            kind: RootKind::Bin,
        },
        DetectedRoot {
            path: cache.clone(),
            manager: "cargo".into(),
            kind: RootKind::Cache,
        },
    ];
    let cfg = Config {
        roots: vec![dir.path().to_path_buf()],
        ..Config::default()
    };
    let (records, _) = walk_inventory(&cfg, &detected).expect("walk");

    let tool = records
        .iter()
        .find(|r| r.path.ends_with("mytool"))
        .expect("tool");
    assert!(
        tool.tags.contains(&"terminal-app".to_string()),
        "{:?}",
        tool.tags
    );
    assert!(tool.tags.contains(&"package-manager:cargo".to_string()));

    let cached = records
        .iter()
        .find(|r| r.path.ends_with("crate.crate"))
        .expect("cache file");
    assert!(
        cached.tags.contains(&"cache-report-only".to_string()),
        "{:?}",
        cached.tags
    );
}

#[test]
fn detect_roots_reports_existing_fake_home() {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::create_dir_all(dir.path().join(".cargo/bin")).unwrap();
    fs::create_dir_all(dir.path().join(".cargo/registry")).unwrap();
    // SAFETY: single-threaded test still races other env-touching tests; accept.
    unsafe { std::env::set_var("HOME", dir.path().to_string_lossy().to_string()) };
    let roots = detect_roots(Profile::MacDefault);
    assert!(
        roots
            .iter()
            .any(|r| r.path.ends_with(".cargo/bin") && r.kind == RootKind::Bin)
    );
    assert!(
        roots
            .iter()
            .any(|r| r.path.ends_with(".cargo/registry") && r.kind.is_report_only())
    );
}
