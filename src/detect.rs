use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::model::{Finding, FindingKind, Fingerprint, InventoryRecord, Recommendation};

/// If `name` is a Finder-style copy suffix (`foo copy`, `Foo Copy 2`),
/// return the original stem with its original casing preserved.
pub fn is_copy_folder_name(name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    // ` copy` at end
    if let Some(stem) = lower.strip_suffix(" copy") {
        let stem = name[..stem.len()].trim_end();
        if stem.is_empty() {
            return None;
        }
        return Some(stem.to_string());
    }
    // ` copy <digits>` at end
    let bytes = lower.as_bytes();
    let mut split = bytes.len();
    while split > 0 && bytes[split - 1].is_ascii_digit() {
        split -= 1;
    }
    if split < bytes.len() && split > 1 && lower[..split].ends_with(" copy ") {
        let stem = name[..split - 6].trim_end();
        if !stem.is_empty() {
            return Some(stem.to_string());
        }
    }
    None
}

fn computed_dir_size(path: &Path, inventory: &[InventoryRecord]) -> u64 {
    inventory
        .iter()
        .filter(|r| r.path != path && r.path.starts_with(path))
        .filter_map(|r| r.size_bytes)
        .sum()
}

/// Detect copy-suffix folders from inventory records (report-only).
pub fn detect_copy_folders(inventory: &[InventoryRecord]) -> Vec<Finding> {
    let paths: HashSet<&PathBuf> = inventory.iter().map(|r| &r.path).collect();
    let mut dirs: Vec<&InventoryRecord> = inventory
        .iter()
        .filter(|r| r.entry_type == "dir" || r.entry_type == "bundle")
        .filter(|r| !r.tags.iter().any(|t| t == "cache-report-only"))
        .filter(|r| {
            r.path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(is_copy_folder_name_match)
        })
        .collect();
    dirs.sort_by(|a, b| a.path.cmp(&b.path));

    dirs.iter()
        .enumerate()
        .map(|(i, rec)| {
            let name = rec
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            let stem = is_copy_folder_name(name).unwrap_or_default();
            let sibling = rec.path.parent().map(|p| p.join(&stem));
            let size = computed_dir_size(&rec.path, inventory);
            let reason = match &sibling {
                Some(s) if paths.contains(s) => format!(
                    "folder name ends with ' copy'; possible original sibling: {}",
                    s.display()
                ),
                _ => "folder name ends with ' copy'; no original sibling found".to_string(),
            };
            Finding {
                id: format!("copy-{}", i + 1),
                kind: FindingKind::CopyFolder,
                path: rec.path.clone(),
                size_bytes: Some(size),
                timestamps: rec.timestamps.clone(),
                reason,
                tags: vec!["copy-folder".to_string()],
                group_id: None,
                recommended_action: Recommendation::ReportOnly,
                fingerprint: Some(Fingerprint {
                    size_bytes: size,
                    mtime_epoch_secs: None,
                    inode: None,
                    device: None,
                }),
            }
        })
        .collect()
}

fn is_copy_folder_name_match(name: &str) -> bool {
    is_copy_folder_name(name).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matcher_cases() {
        assert_eq!(is_copy_folder_name("a copy"), Some("a".into()));
        assert_eq!(is_copy_folder_name("A COPY 3"), Some("A".into()));
        assert_eq!(is_copy_folder_name("copycat"), None);
        assert_eq!(is_copy_folder_name("a copy 3x"), None);
    }
}
