use std::fs;

use cleaanup::config::Config;
use cleaanup::detect::{detect_copy_folders, is_copy_folder_name};
use cleaanup::model::FindingKind;
use cleaanup::walk::walk_inventory;

#[test]
fn matcher_matches_true_copy_suffixes_only() {
    assert_eq!(is_copy_folder_name("foo copy"), Some("foo".to_string()));
    assert_eq!(is_copy_folder_name("Foo Copy 2"), Some("Foo".to_string()));
    assert_eq!(is_copy_folder_name("bar COPY 10"), Some("bar".to_string()));
    assert_eq!(is_copy_folder_name("copycat"), None);
    assert_eq!(is_copy_folder_name("foo copycat"), None);
    assert_eq!(is_copy_folder_name("foo copies"), None);
    assert_eq!(is_copy_folder_name("foo copy2"), None);
    assert_eq!(is_copy_folder_name(" copy"), None);
    assert_eq!(is_copy_folder_name("plain"), None);
}

#[test]
fn fixture_detects_copy_folders_with_sibling_and_timestamps() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    for d in [
        "foo",
        "foo copy",
        "Foo",
        "Foo Copy 2",
        "copycat",
        "nested/inner copy",
    ] {
        fs::create_dir_all(root.join(d)).unwrap();
    }
    fs::write(root.join("foo copy/note.txt"), "x").unwrap();
    // a file named like a copy folder must not match (dirs only)
    fs::write(root.join("file copy"), "x").unwrap();

    let cfg = Config {
        roots: vec![root.to_path_buf()],
        ..Config::default()
    };
    let (inventory, _) = walk_inventory(&cfg, &[]).expect("walk");
    let findings = detect_copy_folders(&inventory);

    let names: Vec<String> = findings
        .iter()
        .map(|f| f.path.file_name().unwrap().to_string_lossy().to_string())
        .collect();
    assert!(names.contains(&"foo copy".to_string()), "{names:?}");
    assert!(names.contains(&"Foo Copy 2".to_string()), "{names:?}");
    assert!(names.contains(&"inner copy".to_string()), "{names:?}");
    assert!(!names.contains(&"copycat".to_string()));
    assert!(!names.contains(&"file copy".to_string()));

    assert!(findings.iter().all(|f| f.kind == FindingKind::CopyFolder));
    assert!(findings.iter().all(|f| f.timestamps.modified.is_some()));
    let foo_copy = findings
        .iter()
        .find(|f| f.path.ends_with("foo copy"))
        .unwrap();
    assert!(foo_copy.reason.contains("foo"), "{}", foo_copy.reason);
    assert_eq!(foo_copy.size_bytes, Some(1)); // computed from contained file
}
