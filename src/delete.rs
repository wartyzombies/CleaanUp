use std::fs;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{Context, Result, bail};

use crate::audit::{AuditEntry, AuditLog};
use crate::model::{Finding, FindingKind};
use crate::report;
use crate::safety;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeleteOutcome {
    pub deleted: Vec<PathBuf>,
    pub failures: Vec<String>,
}

/// Automation confirmations: both `--confirm-delete=DELETE` and
/// `--confirm-count=<exact selected count>` are required. `--yes` alone
/// is never sufficient (there is no such flag).
pub fn validate_confirmations(
    confirm_delete: Option<&str>,
    confirm_count: Option<usize>,
    selected_count: usize,
) -> Result<(), String> {
    match confirm_delete {
        Some("DELETE") => {}
        Some(other) => {
            return Err(format!(
                "confirmation 1 must be exactly DELETE (got '{other}')"
            ));
        }
        None => {
            return Err(
                "missing confirmation 1: pass --confirm-delete=DELETE (and --confirm-count=<N>)"
                    .to_string(),
            );
        }
    }
    match confirm_count {
        Some(n) if n == selected_count => Ok(()),
        Some(n) => Err(format!(
            "confirmation 2 mismatch: --confirm-count={n} but {selected_count} item(s) selected"
        )),
        None => Err(format!(
            "missing confirmation 2: pass --confirm-count={selected_count}"
        )),
    }
}

/// Interactive two-step confirmation: typed DELETE, then typed count.
pub fn prompt_confirmations<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
    summary: &str,
    selected_count: usize,
) -> Result<(), String> {
    writer
        .write_all(summary.as_bytes())
        .map_err(|e| e.to_string())?;
    writer
        .write_all(b"Type DELETE to confirm permanent deletion: ")
        .map_err(|e| e.to_string())?;
    writer.flush().map_err(|e| e.to_string())?;
    let mut line = String::new();
    if reader.read_line(&mut line).map_err(|e| e.to_string())? == 0 || line.trim() != "DELETE" {
        return Err("confirmation 1 not given: type exactly DELETE".to_string());
    }
    writer
        .write_all(format!("Type the number of items ({selected_count}) to confirm: ").as_bytes())
        .map_err(|e| e.to_string())?;
    writer.flush().map_err(|e| e.to_string())?;
    let mut line = String::new();
    if reader.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
        return Err("confirmation 2 not given".to_string());
    }
    match line.trim().parse::<usize>() {
        Ok(n) if n == selected_count => Ok(()),
        _ => Err(format!(
            "confirmation 2 mismatch: expected {selected_count}"
        )),
    }
}

pub fn deletion_summary(findings: &[Finding]) -> String {
    let bytes: u64 = findings.iter().filter_map(|f| f.size_bytes).sum();
    let mut out = format!(
        "PERMANENT DELETE: {} item(s), {} bytes total\n",
        findings.len(),
        bytes
    );
    for f in findings {
        out.push_str(&format!(
            "- {} ({})\n",
            f.path.display(),
            report::kind_name(&f.kind)
        ));
    }
    out
}

/// Total size of regular files under `path` (0 for non-dirs), without
/// following symlinks.
pub fn tree_size(path: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(meta) = fs::symlink_metadata(&cur) else {
            continue;
        };
        if meta.file_type().is_dir() {
            if let Ok(rd) = fs::read_dir(&cur) {
                for e in rd.flatten() {
                    stack.push(e.path());
                }
            }
        } else if meta.file_type().is_file() {
            total += meta.len();
        }
    }
    total
}

/// Revalidate a finding against its recorded fingerprint: size (file
/// length, or subtree size for dirs), mtime, inode/device when recorded.
pub fn revalidate_finding(finding: &Finding) -> Result<()> {
    let meta = fs::symlink_metadata(&finding.path)
        .with_context(|| format!("target no longer exists: {}", finding.path.display()))?;
    if let Some(fp) = &finding.fingerprint {
        let actual_size = if meta.is_dir() && !meta.file_type().is_symlink() {
            tree_size(&finding.path)
        } else {
            meta.len()
        };
        if actual_size != fp.size_bytes {
            bail!(
                "fingerprint mismatch for {}: size {} != recorded {}",
                finding.path.display(),
                actual_size,
                fp.size_bytes
            );
        }
        if let Some(epoch) = fp.mtime_epoch_secs {
            let current = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64);
            if current != Some(epoch) {
                bail!(
                    "fingerprint mismatch for {}: mtime changed",
                    finding.path.display()
                );
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if let Some(ino) = fp.inode
                && meta.ino() != ino
            {
                bail!(
                    "fingerprint mismatch for {}: inode changed",
                    finding.path.display()
                );
            }
            if let Some(dev) = fp.device
                && meta.dev() != dev
            {
                bail!(
                    "fingerprint mismatch for {}: device changed",
                    finding.path.display()
                );
            }
        }
    }
    Ok(())
}

fn is_dir_finding(f: &Finding) -> bool {
    matches!(f.kind, FindingKind::StaleFolder | FindingKind::CopyFolder)
        || fs::symlink_metadata(&f.path).is_ok_and(|m| m.is_dir())
}

/// Normalize an action selection: dedupe by path and drop descendants of
/// selected directories (moving/deleting the ancestor covers them, and
/// attempting both would fail mid-run).
pub fn normalize_selection(findings: &[Finding]) -> Vec<Finding> {
    let mut seen = std::collections::HashSet::new();
    let uniq: Vec<&Finding> = findings
        .iter()
        .filter(|f| seen.insert(f.path.clone()))
        .collect();
    uniq.iter()
        .filter(|f| {
            !uniq
                .iter()
                .any(|g| g.path != f.path && f.path.starts_with(&g.path) && is_dir_finding(g))
        })
        .map(|f| (*f).clone())
        .collect()
}

/// Delete validated selected findings. Per-item failures (missing,
/// fingerprint mismatch, protected) abort that item only and are
/// reported in the outcome; validated items still proceed. Dry-run
/// validates and reports the plan without deleting or auditing.
pub fn delete_findings(
    findings: &[Finding],
    quarantine_dir: &Path,
    dry_run: bool,
    audit_path: Option<&Path>,
) -> DeleteOutcome {
    let normalized = normalize_selection(findings);
    let findings: &[Finding] = &normalized;
    let mut outcome = DeleteOutcome::default();
    let audit = audit_path.map(AuditLog::new);
    for f in findings {
        if let Some(reason) = safety::deny_reason(&f.path, quarantine_dir) {
            outcome
                .failures
                .push(format!("{}: {}", reason.message(), f.path.display()));
            continue;
        }
        if let Err(e) = revalidate_finding(f) {
            outcome.failures.push(format!("{e:#}"));
            continue;
        }
        if dry_run {
            outcome.deleted.push(f.path.clone());
            continue;
        }
        let meta = match fs::symlink_metadata(&f.path) {
            Ok(m) => m,
            Err(e) => {
                outcome.failures.push(format!("{}: {e}", f.path.display()));
                continue;
            }
        };
        let result = if meta.is_dir() && !meta.file_type().is_symlink() {
            fs::remove_dir_all(&f.path)
        } else {
            fs::remove_file(&f.path)
        };
        match result {
            Ok(()) => {
                if let Some(log) = &audit
                    && let Err(e) = log.append(&AuditEntry {
                        timestamp: humantime::format_rfc3339(SystemTime::now()).to_string(),
                        action: "delete".into(),
                        status: "ok".into(),
                        target: Some(f.path.to_string_lossy().to_string()),
                        details: Some(format!(
                            "{} size={:?}",
                            report::kind_name(&f.kind),
                            f.size_bytes
                        )),
                    })
                {
                    outcome
                        .failures
                        .push(format!("audit failed for {}: {e:#}", f.path.display()));
                    continue;
                }
                outcome.deleted.push(f.path.clone());
            }
            Err(e) => outcome
                .failures
                .push(format!("failed to delete {}: {e}", f.path.display())),
        }
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Fingerprint, Recommendation, Timestamps};
    use std::io::Cursor;

    fn finding(path: &Path, size: u64) -> Finding {
        Finding {
            id: "stale-1".into(),
            kind: FindingKind::StaleFile,
            path: path.to_path_buf(),
            size_bytes: Some(size),
            timestamps: Timestamps::default(),
            reason: "stale".into(),
            tags: vec!["stale".into()],
            group_id: None,
            recommended_action: Recommendation::ReportOnly,
            fingerprint: Some(Fingerprint {
                size_bytes: size,
                mtime_epoch_secs: None,
                inode: None,
                device: None,
            }),
        }
    }

    #[test]
    fn confirmations_required() {
        assert!(validate_confirmations(None, None, 1).is_err());
        assert!(validate_confirmations(Some("DELETE"), None, 1).is_err());
        assert!(validate_confirmations(Some("DELETE"), Some(2), 1).is_err());
        assert!(validate_confirmations(Some("delete"), Some(1), 1).is_err());
        assert!(validate_confirmations(Some("DELETE"), Some(1), 1).is_ok());
    }

    #[test]
    fn fingerprint_mismatch_aborts() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.txt");
        fs::write(&file, "hi").unwrap();
        let out = delete_findings(&[finding(&file, 99)], &dir.path().join("q"), false, None);
        assert!(file.exists());
        assert_eq!(out.deleted.len(), 0);
        assert!(
            out.failures
                .iter()
                .any(|f| f.contains("fingerprint mismatch")),
            "{:?}",
            out.failures
        );
    }

    #[test]
    fn protected_refused() {
        let out = delete_findings(
            &[finding(Path::new("/System/evil"), 1)],
            Path::new("/tmp/q"),
            false,
            None,
        );
        assert_eq!(out.deleted.len(), 0);
        assert!(!out.failures.is_empty());
    }

    #[test]
    fn nested_selection_deletes_ancestor_once() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        fs::create_dir_all(&sub).unwrap();
        let inner = sub.join("a.txt");
        fs::write(&inner, "hi").unwrap();
        let mut dir_finding = finding(&sub, 2);
        dir_finding.kind = crate::model::FindingKind::StaleFolder;
        let out = delete_findings(
            &[dir_finding, finding(&inner, 2)],
            &dir.path().join("q"),
            false,
            None,
        );
        assert!(out.failures.is_empty(), "{:?}", out.failures);
        assert_eq!(out.deleted.len(), 1);
        assert!(!sub.exists());
    }

    #[test]
    fn interactive_prompt_parses() {
        let mut sink: Vec<u8> = Vec::new();
        prompt_confirmations(Cursor::new("DELETE\n2\n"), &mut sink, "summary\n", 2).unwrap();
        let mut sink2: Vec<u8> = Vec::new();
        assert!(prompt_confirmations(Cursor::new("no\n"), &mut sink2, "summary\n", 2).is_err());
    }
}
