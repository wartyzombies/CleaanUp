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

#[test]
fn findings_propagate_inventory_tags() {
    #[cfg(unix)]
    {
        use cleaanup::packages::{DetectedRoot, RootKind};
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        fs::create_dir_all(&bin).unwrap();
        for name in ["one", "two"] {
            let p = bin.join(name);
            fs::write(&p, "same").unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let detected = vec![DetectedRoot {
            path: bin,
            manager: "cargo".into(),
            kind: RootKind::Bin,
        }];
        let cfg = cleaanup::config::Config {
            roots: vec![dir.path().to_path_buf()],
            ..Default::default()
        };
        let (inv, _) = cleaanup::walk::walk_inventory(&cfg, &detected).unwrap();
        let f = cleaanup::detect::detect_duplicates(&inv, false);
        assert_eq!(f.len(), 2);
        assert!(
            f.iter()
                .all(|x| x.tags.contains(&"package-manager:cargo".to_string())),
            "{:?}",
            f[0].tags
        );
        assert!(
            f.iter()
                .all(|x| x.tags.contains(&"terminal-app".to_string())),
            "{:?}",
            f[0].tags
        );
    }
}
