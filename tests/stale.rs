use std::fs;
use std::path::PathBuf;

use cleaanup::cli::StaleMode;
use cleaanup::config::Config;
use cleaanup::detect::detect_stale;
use cleaanup::model::{FindingKind, InventoryRecord, Timestamps};
use cleaanup::walk::walk_inventory;

fn rec(path: &str, kind: &str, modified: &str, tags: &[&str]) -> InventoryRecord {
    InventoryRecord {
        path: PathBuf::from(path),
        entry_type: kind.into(),
        size_bytes: Some(1),
        timestamps: Timestamps {
            created: None,
            modified: Some(modified.into()),
            accessed: Some(modified.into()),
        },
        permissions: None,
        readable: true,
        scan_root: PathBuf::from("/x"),
        tags: tags.iter().map(|s| s.to_string()).collect(),
        is_symlink: false,
        is_symlink_target_followed: false,
        inode: None,
        device: None,
    }
}

fn now() -> std::time::SystemTime {
    humantime::parse_rfc3339("2026-01-31T00:00:00Z").unwrap()
}

#[test]
fn boundary_exactly_threshold_is_stale() {
    // 2026-01-01 -> 2026-01-31 is exactly 30 days.
    let inv = vec![
        rec("/x/exact.txt", "file", "2026-01-01T00:00:00Z", &[]),
        rec("/x/new.txt", "file", "2026-01-02T00:00:00Z", &[]),
        rec("/x/olddir", "dir", "2025-01-01T00:00:00Z", &[]),
    ];
    let f = detect_stale(&inv, 30, StaleMode::Mtime, false, now());
    let paths: Vec<String> = f
        .iter()
        .map(|x| x.path.to_string_lossy().to_string())
        .collect();
    assert!(paths.contains(&"/x/exact.txt".to_string()), "{paths:?}");
    assert!(!paths.contains(&"/x/new.txt".to_string()));
    let dir = f.iter().find(|x| x.path.ends_with("olddir")).unwrap();
    assert_eq!(dir.kind, FindingKind::StaleFolder);
}

#[test]
fn cache_excluded_by_default_included_with_flag() {
    let inv = vec![rec(
        "/x/c.txt",
        "file",
        "2025-01-01T00:00:00Z",
        &["cache-report-only"],
    )];
    assert!(detect_stale(&inv, 30, StaleMode::Mtime, false, now()).is_empty());
    assert_eq!(
        detect_stale(&inv, 30, StaleMode::Mtime, true, now()).len(),
        1
    );
}

#[test]
fn mode_selection_atime_vs_mtime() {
    let mut r = rec("/x/a", "file", "2026-01-30T00:00:00Z", &[]);
    r.timestamps.accessed = Some("2025-01-01T00:00:00Z".into());
    let inv = vec![r];
    assert!(detect_stale(&inv, 30, StaleMode::Mtime, false, now()).is_empty());
    assert_eq!(
        detect_stale(&inv, 30, StaleMode::Atime, false, now()).len(),
        1
    );
}

#[test]
fn fixture_with_threshold_zero_future_clock() {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::write(dir.path().join("a.txt"), "hi").unwrap();
    let cfg = Config {
        roots: vec![dir.path().to_path_buf()],
        ..Config::default()
    };
    let (inv, _) = walk_inventory(&cfg, &[]).expect("walk");
    let future = humantime::parse_rfc3339("2035-01-01T00:00:00Z").unwrap();
    let f = detect_stale(&inv, 0, StaleMode::Auto, false, future);
    assert!(f.iter().any(|x| x.path.ends_with("a.txt")));
    assert!(
        f.iter()
            .all(|x| x.kind == FindingKind::StaleFile || x.kind == FindingKind::StaleFolder)
    );
}
