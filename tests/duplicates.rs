use std::fs;

use cleaanup::config::Config;
use cleaanup::detect::detect_duplicates;
use cleaanup::model::FindingKind;
use cleaanup::walk::walk_inventory;

fn scan(root: &std::path::Path) -> Vec<cleaanup::model::Finding> {
    let cfg = Config {
        roots: vec![root.to_path_buf()],
        ..Config::default()
    };
    let (inv, _) = walk_inventory(&cfg, &[]).expect("walk");
    detect_duplicates(&inv, false)
}

#[test]
fn identical_grouped_different_same_size_not() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.bin"), b"same-content").unwrap();
    fs::write(dir.path().join("b.bin"), b"same-content").unwrap();
    fs::write(dir.path().join("c.bin"), b"other!!tent").unwrap(); // 12 bytes, different
    let f = scan(dir.path());
    assert_eq!(f.len(), 2, "{f:?}");
    assert!(f.iter().all(|x| x.kind == FindingKind::DuplicateFile));
    assert_eq!(f[0].group_id, f[1].group_id);
    assert!(f[0].reason.contains("reclaimable:12"), "{}", f[0].reason);
    assert!(f[0].reason.contains("count:2"), "{}", f[0].reason);
}

#[test]
fn empty_files_excluded() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("e1"), b"").unwrap();
    fs::write(dir.path().join("e2"), b"").unwrap();
    assert!(scan(dir.path()).is_empty());
}

#[test]
fn hardlinks_not_reported() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("orig"), b"data").unwrap();
    fs::hard_link(dir.path().join("orig"), dir.path().join("link_hard")).unwrap();
    assert!(scan(dir.path()).is_empty());
}

#[test]
fn symlink_not_followed_and_deterministic() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a"), b"xyz").unwrap();
    fs::write(dir.path().join("b"), b"xyz").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(dir.path().join("a"), dir.path().join("s")).unwrap();
    let f1 = scan(dir.path());
    let f2 = scan(dir.path());
    assert_eq!(f1.len(), 2);
    // deterministic ids/groups/paths (atime may change between walks)
    let key = |f: &Vec<cleaanup::model::Finding>| {
        f.iter()
            .map(|x| {
                (
                    x.id.clone(),
                    x.group_id.clone(),
                    x.path.clone(),
                    x.reason.clone(),
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(key(&f1), key(&f2));
}

#[test]
fn large_streaming_hash() {
    let dir = tempfile::tempdir().unwrap();
    let big = vec![7u8; 300_000];
    fs::write(dir.path().join("big1"), &big).unwrap();
    fs::write(dir.path().join("big2"), &big).unwrap();
    let f = scan(dir.path());
    assert_eq!(f.len(), 2);
}
