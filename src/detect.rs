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

use std::collections::HashMap;
use std::io::Read as _;

use sha2::{Digest, Sha256};

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Streaming SHA-256 of at most `limit` bytes (None = whole file).
/// Reads in 64 KiB chunks via BufReader; never loads the whole file.
pub fn hash_file_prefix(path: &Path, limit: Option<u64>) -> Option<String> {
    let file = std::fs::File::open(path).ok()?;
    let mut reader = std::io::BufReader::with_capacity(64 * 1024, file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    let mut remaining = limit;
    loop {
        if remaining == Some(0) {
            break;
        }
        let want = match remaining {
            Some(r) => (r.min(buf.len() as u64)) as usize,
            None => buf.len(),
        };
        let n = reader.read(&mut buf[..want]).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        if let Some(r) = remaining {
            remaining = Some(r - n as u64);
        }
    }
    Some(hex_bytes(&hasher.finalize()))
}

#[cfg(unix)]
fn inode_key(path: &Path) -> (u64, u64, Option<u64>, Option<u64>) {
    use std::os::unix::fs::MetadataExt;
    match std::fs::metadata(path) {
        Ok(m) => (m.dev(), m.ino(), Some(m.ino()), Some(m.dev())),
        Err(_) => (0, 0, None, None),
    }
}
#[cfg(not(unix))]
fn inode_key(path: &Path) -> (u64, u64, Option<u64>, Option<u64>) {
    let _ = path;
    (0, 0, None, None)
}

/// Duplicate detection: group by size (>0) -> first-8KiB prefilter ->
/// full streaming SHA-256 -> group by (size, hash). Groups whose paths
/// all share one inode (pure hardlinks) are not reported. Empty files
/// are excluded explicitly. Symlinks are not followed (inventory files
/// only). Never picks a keeper.
pub fn detect_duplicates(
    inventory: &[InventoryRecord],
    include_package_caches: bool,
) -> Vec<Finding> {
    let mut by_size: HashMap<u64, Vec<&InventoryRecord>> = HashMap::new();
    for rec in inventory {
        if rec.entry_type != "file" || rec.is_symlink {
            continue;
        }
        if rec.tags.iter().any(|t| t == "cache-report-only") && !include_package_caches {
            continue;
        }
        let Some(size) = rec.size_bytes.filter(|s| *s > 0) else {
            continue;
        };
        by_size.entry(size).or_default().push(rec);
    }
    // (size, hash) -> records
    let mut groups: HashMap<(u64, String), Vec<&InventoryRecord>> = HashMap::new();
    for (size, recs) in by_size {
        if recs.len() < 2 {
            continue;
        }
        // prefilter on first 8 KiB
        let mut by_prefix: HashMap<String, Vec<&InventoryRecord>> = HashMap::new();
        for rec in recs {
            if let Some(h) = hash_file_prefix(&rec.path, Some(8192)) {
                by_prefix.entry(h).or_default().push(rec);
            }
        }
        for (_, subset) in by_prefix {
            if subset.len() < 2 {
                continue;
            }
            for rec in subset {
                if let Some(h) = hash_file_prefix(&rec.path, None) {
                    groups.entry((size, h)).or_default().push(rec);
                }
            }
        }
    }
    let mut keys: Vec<&(u64, String)> = groups.keys().collect();
    keys.sort();
    let mut findings = Vec::new();
    let mut seq = 0usize;
    for (gi, key) in keys.iter().enumerate() {
        let (size, hash) = (*key).clone();
        let mut recs = groups[key].clone();
        recs.sort_by(|a, b| a.path.cmp(&b.path));
        let keys_inodes: Vec<(u64, u64, Option<u64>, Option<u64>)> =
            recs.iter().map(|r| inode_key(&r.path)).collect();
        let distinct: HashSet<(u64, u64)> = keys_inodes
            .iter()
            .filter(|(d, i, _, _)| *d != 0 || *i != 0)
            .map(|(d, i, _, _)| (*d, *i))
            .collect();
        let distinct_count = distinct.len().max(1);
        if distinct_count <= 1
            && recs.iter().all(|_| true)
            && keys_inodes.iter().all(|(d, i, _, _)| *d != 0 || *i != 0)
        {
            continue; // pure hardlink group (or single inode): info-only, not deletable duplicates
        }
        let reclaimable = size * (distinct_count as u64 - 1);
        let shared_inode_paths: HashSet<(u64, u64)> = {
            let mut counts: HashMap<(u64, u64), usize> = HashMap::new();
            for (d, i, _, _) in &keys_inodes {
                *counts.entry((*d, *i)).or_default() += 1;
            }
            counts
                .into_iter()
                .filter(|(_, c)| *c > 1)
                .map(|(k, _)| k)
                .collect()
        };
        for (rec, (dev0, ino0, ino, dev)) in recs.iter().zip(keys_inodes.iter()) {
            seq += 1;
            let hardlink_note = if shared_inode_paths.contains(&(*dev0, *ino0)) {
                "; shares inode with another path (hardlink)"
            } else {
                ""
            };
            findings.push(Finding {
                id: format!("dup-{seq}"),
                kind: FindingKind::DuplicateFile,
                path: rec.path.clone(),
                size_bytes: Some(size),
                timestamps: rec.timestamps.clone(),
                reason: format!(
                    "duplicate content sha256:{} size:{} count:{} reclaimable:{} bytes{}",
                    hash, size, distinct_count, reclaimable, hardlink_note
                ),
                tags: vec!["duplicate".to_string()],
                group_id: Some(format!("dup-group-{}", gi + 1)),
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
                    inode: *ino,
                    device: *dev,
                }),
            });
        }
    }
    findings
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
