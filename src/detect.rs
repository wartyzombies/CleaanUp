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

use std::time::{Duration, SystemTime};

use crate::cli::StaleMode;
use crate::model::Timestamps;

/// Pick the timestamp string used for staleness under `mode`.
/// Auto: mtime, falling back to created, then accessed.
pub fn stale_timestamp(ts: &Timestamps, mode: StaleMode) -> Option<(&'static str, &String)> {
    match mode {
        StaleMode::Mtime => ts.modified.as_ref().map(|s| ("mtime", s)),
        StaleMode::Atime => ts.accessed.as_ref().map(|s| ("atime", s)),
        StaleMode::Created => ts.created.as_ref().map(|s| ("created", s)),
        StaleMode::Auto => ts
            .modified
            .as_ref()
            .map(|s| ("mtime", s))
            .or_else(|| ts.created.as_ref().map(|s| ("created", s)))
            .or_else(|| ts.accessed.as_ref().map(|s| ("atime", s))),
    }
}

/// Detect stale files/folders. Boundary: age >= threshold counts as stale.
/// Folders use their own timestamp. Cache-report-only records are skipped
/// unless `include_package_caches`. `now` is injected for deterministic tests.
pub fn detect_stale(
    inventory: &[InventoryRecord],
    stale_days: u64,
    mode: StaleMode,
    include_package_caches: bool,
    now: SystemTime,
) -> Vec<Finding> {
    let threshold = Duration::from_secs(stale_days.saturating_mul(86_400));
    let mut hits: Vec<&InventoryRecord> = Vec::new();
    for rec in inventory {
        if rec.entry_type != "file" && rec.entry_type != "dir" && rec.entry_type != "bundle" {
            continue;
        }
        if rec.tags.iter().any(|t| t == "cache-report-only") && !include_package_caches {
            continue;
        }
        let Some((_, ts_str)) = stale_timestamp(&rec.timestamps, mode) else {
            continue;
        };
        let Ok(ts) = humantime::parse_rfc3339(ts_str) else {
            continue;
        };
        if let Ok(age) = now.duration_since(ts)
            && age >= threshold
        {
            hits.push(rec);
        }
    }
    hits.sort_by(|a, b| a.path.cmp(&b.path));

    hits.iter()
        .enumerate()
        .map(|(i, rec)| {
            let is_dir = rec.entry_type == "dir" || rec.entry_type == "bundle";
            let empty = String::new();
            let (label, ts_str) =
                stale_timestamp(&rec.timestamps, mode).unwrap_or(("mtime", &empty));
            let age_days = humantime::parse_rfc3339(ts_str)
                .ok()
                .and_then(|ts| now.duration_since(ts).ok())
                .map(|d| d.as_secs() / 86_400)
                .unwrap_or(0);
            let size = if is_dir {
                computed_dir_size(&rec.path, inventory)
            } else {
                rec.size_bytes.unwrap_or(0)
            };
            Finding {
                id: format!("stale-{}", i + 1),
                kind: if is_dir {
                    FindingKind::StaleFolder
                } else {
                    FindingKind::StaleFile
                },
                path: rec.path.clone(),
                size_bytes: Some(size),
                timestamps: rec.timestamps.clone(),
                reason: format!(
                    "unused for {}d ({} {} >= threshold {}d)",
                    age_days, label, ts_str, stale_days
                ),
                tags: vec!["stale".to_string()],
                group_id: None,
                recommended_action: Recommendation::ReportOnly,
                fingerprint: Some(Fingerprint {
                    size_bytes: size,
                    mtime_epoch_secs: rec
                        .timestamps
                        .modified
                        .as_deref()
                        .and_then(|s| humantime::parse_rfc3339(s).ok())
                        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                        .map(|d| d.as_secs() as i64),
                    inode: None,
                    device: None,
                }),
            }
        })
        .collect()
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
