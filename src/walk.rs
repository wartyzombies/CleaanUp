use std::fs;
use std::path::Path;
use std::time::SystemTime;

use anyhow::Result;
use walkdir::WalkDir;

use crate::config::Config;
use crate::model::{InventoryRecord, ScanWarning, Timestamps};
use crate::packages;
use crate::packages::{DetectedRoot, RootKind};
use crate::safety;

pub fn walk_inventory(
    config: &Config,
    detected_roots: &[DetectedRoot],
) -> Result<(Vec<InventoryRecord>, Vec<ScanWarning>)> {
    walk_inventory_with_progress(config, detected_roots, false)
}

pub fn walk_inventory_with_progress(
    config: &Config,
    detected_roots: &[DetectedRoot],
    show_progress: bool,
) -> Result<(Vec<InventoryRecord>, Vec<ScanWarning>)> {
    let mut records = Vec::new();
    let mut warnings = Vec::new();
    let mut seen: usize = 0;

    // Explicit roots win. With none configured, walk detected bin/app roots;
    // caches are walked only with --include-package-caches (report-only by
    // default, and often huge), system bins are protected and skipped.
    let mut all_roots: Vec<(std::path::PathBuf, Option<usize>)> = Vec::new();
    if config.roots.is_empty() {
        for dr in detected_roots {
            match dr.kind {
                RootKind::Bin => all_roots.push((dr.path.clone(), config.max_depth)),
                RootKind::SystemBin if config.profile == crate::cli::Profile::FullDisk => {
                    all_roots.push((dr.path.clone(), config.max_depth));
                }
                RootKind::App => {
                    let d = config.max_depth.map_or(1, |m| m.min(1));
                    all_roots.push((dr.path.clone(), Some(d)));
                }
                RootKind::Cache if config.include_package_caches => {
                    all_roots.push((dr.path.clone(), config.max_depth));
                }
                _ => {}
            }
        }
    } else {
        for r in &config.roots {
            all_roots.push((r.clone(), config.max_depth));
        }
    }

    for (root, max_depth) in &all_roots {
        let root_norm = safety::normalize_path(root);
        if let Some(reason) = safety::deny_reason(&root_norm, &config.quarantine_dir) {
            warnings.push(ScanWarning {
                path: root_norm.clone(),
                message: reason.message().to_string(),
            });
            continue;
        }
        if !root_norm.exists() {
            warnings.push(ScanWarning {
                path: root_norm.clone(),
                message: "scan root does not exist".to_string(),
            });
            continue;
        }

        let mut walker = WalkDir::new(&root_norm).follow_links(config.follow_symlinks);
        if let Some(max_depth) = max_depth {
            walker = walker.max_depth(*max_depth);
        }

        let iter = walker.into_iter();
        // handle hidden by filtering; WalkDir has no hidden toggle except min_depth/filter_entry
        // we'll manually skip hidden when include_hidden is false.
        let quarantine_norm = safety::normalize_path(&config.quarantine_dir);
        let report_norm = safety::normalize_path(&config.report_dir);
        let iter = iter.filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            let ep = safety::normalize_path(e.path());
            // Prune protected/excluded/self-state subtrees without descending.
            if safety::is_protected_system_path(&ep) {
                return false;
            }
            if ep.starts_with(&quarantine_norm) || ep.starts_with(&report_norm) {
                return false;
            }
            if is_excluded(&ep, &config.excludes) {
                return false;
            }
            if config.include_hidden {
                return true;
            }
            let name = e.file_name().to_string_lossy();
            name == "." || !name.starts_with('.')
        });

        for entry_res in iter {
            let entry = match entry_res {
                Ok(e) => e,
                Err(e) => {
                    let path = e
                        .path()
                        .map(|p| p.to_path_buf())
                        .unwrap_or_else(|| root_norm.clone());
                    warnings.push(ScanWarning {
                        path,
                        message: format!("walk error: {e}"),
                    });
                    continue;
                }
            };

            seen += 1;
            if show_progress && seen.is_multiple_of(1000) {
                eprintln!(
                    "progress: scanned {seen} entries ({} warnings)",
                    warnings.len()
                );
            }
            let path = entry.path().to_path_buf();
            let normalized = safety::normalize_path(&path);

            // never follow/report into protected paths
            if safety::is_protected_system_path(&normalized) {
                warnings.push(ScanWarning {
                    path: normalized.clone(),
                    message: "skipped protected system path".to_string(),
                });
                continue;
            }

            // excludes: simple substring match against full path and file name
            if is_excluded(&normalized, &config.excludes) {
                continue;
            }

            // use symlink_metadata by default (walkdir metadata() follows symlink when follow_links true;
            // but we default false). We still prefer symlink_metadata for correctness.
            let meta = match fs::symlink_metadata(&normalized) {
                Ok(m) => m,
                Err(err) => {
                    warnings.push(ScanWarning {
                        path: normalized.clone(),
                        message: format!("metadata error: {err}"),
                    });
                    continue;
                }
            };

            let ft = meta.file_type();
            let is_symlink = ft.is_symlink();
            let is_dir = ft.is_dir();
            let is_file = ft.is_file();

            // bundle detection (macOS .app / .bundle etc.) - treat as dir-bundle type
            let entry_type = if is_symlink {
                "symlink".to_string()
            } else if is_dir {
                if is_bundle_dir(&normalized) {
                    "bundle".to_string()
                } else {
                    "dir".to_string()
                }
            } else if is_file {
                "file".to_string()
            } else {
                "other".to_string()
            };

            let size_bytes = if is_file { Some(meta.len()) } else { None };
            let timestamps = timestamps_from_metadata(&meta);
            let permissions = permissions_string(&meta);
            let readable = is_readable(&normalized, &meta);

            let mut tags = vec!["inventory".to_string()];
            if is_symlink {
                tags.push("symlink".to_string());
            }
            if is_bundle_dir(&normalized) {
                tags.push("bundle".to_string());
            }
            if is_hidden_name(&normalized) {
                tags.push("hidden".to_string());
            }

            // Tag with package-manager source and terminal-app classification.
            if let Some(manager) = packages::root_source(detected_roots, &normalized) {
                tags.push(format!("package-manager:{}", manager));
            }
            if let Some(kind) = packages::root_kind(detected_roots, &normalized)
                && kind.is_report_only()
            {
                tags.push("cache-report-only".to_string());
            }
            if packages::is_terminal_app_candidate(&normalized, &meta) {
                tags.push("terminal-app".to_string());
            }

            #[cfg(unix)]
            let (inode_opt, device_opt) = {
                use std::os::unix::fs::MetadataExt;
                (Some(meta.ino()), Some(meta.dev()))
            };
            #[cfg(not(unix))]
            let (inode_opt, device_opt) = (None, None);

            records.push(InventoryRecord {
                path: normalized,
                entry_type,
                size_bytes,
                timestamps,
                permissions,
                readable,
                scan_root: root_norm.clone(),
                tags,
                is_symlink,
                is_symlink_target_followed: config.follow_symlinks && is_symlink,
                inode: inode_opt,
                device: device_opt,
            });
        }
    }

    // deterministic
    records.sort_by(|a, b| a.path.cmp(&b.path));
    warnings.sort_by(|a, b| a.path.cmp(&b.path).then(a.message.cmp(&b.message)));
    Ok((records, warnings))
}

fn is_excluded(path: &Path, excludes: &[String]) -> bool {
    if excludes.is_empty() {
        return false;
    }
    let path_s = path.to_string_lossy();
    for ex in excludes {
        if ex.is_empty() {
            continue;
        }
        // match component or substring
        if path
            .components()
            .any(|c| c.as_os_str().to_string_lossy() == ex.as_str())
        {
            return true;
        }
        if path_s.contains(ex.as_str()) {
            return true;
        }
    }
    false
}

fn is_bundle_dir(path: &Path) -> bool {
    match path.extension().and_then(|s| s.to_str()) {
        Some(ext) => matches!(
            ext.to_ascii_lowercase().as_str(),
            "app" | "bundle" | "framework" | "plugin" | "kext"
        ),
        None => false,
    }
}

fn is_hidden_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|s| s.to_str())
        .map(|s| s.starts_with('.') && s != "." && s != "..")
        .unwrap_or(false)
}

fn timestamps_from_metadata(meta: &fs::Metadata) -> Timestamps {
    Timestamps {
        created: meta.created().ok().map(fmt_time),
        modified: meta.modified().ok().map(fmt_time),
        accessed: meta.accessed().ok().map(fmt_time),
    }
}

fn fmt_time(t: SystemTime) -> String {
    humantime::format_rfc3339(t).to_string()
}

#[cfg(unix)]
fn permissions_string(meta: &fs::Metadata) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    Some(format!("{:o}", meta.permissions().mode() & 0o7777))
}

#[cfg(not(unix))]
fn permissions_string(_meta: &fs::Metadata) -> Option<String> {
    None
}

fn is_readable(_path: &Path, meta: &fs::Metadata) -> bool {
    // Permission-bit heuristic (owner/group/other read). Avoids opening
    // every file during a scan.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o444 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excludes_match_component_or_substring() {
        assert!(is_excluded(
            Path::new("/a/b/skipme/c"),
            &["skipme".to_string()]
        ));
        assert!(is_excluded(Path::new("/a/b/foo_bar"), &["foo".to_string()]));
        assert!(!is_excluded(Path::new("/a/b/c"), &["x".to_string()]));
    }

    #[test]
    fn detects_bundle_dirs() {
        assert!(is_bundle_dir(Path::new("/Applications/Foo.app")));
        assert!(!is_bundle_dir(Path::new("/Applications/Foo")));
    }
}
