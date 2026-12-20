use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::audit::{AuditEntry, AuditLog};
use crate::delete;
use crate::model::{Finding, Fingerprint};
use crate::report;
use crate::safety;

fn default_entry_status() -> String {
    "quarantined".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestEntry {
    pub original: PathBuf,
    pub quarantined: PathBuf,
    pub kind: String,
    pub size_bytes: Option<u64>,
    pub fingerprint: Option<Fingerprint>,
    /// planned | quarantined | failed | restored
    #[serde(default = "default_entry_status")]
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    pub run_id: String,
    pub created_at: String,
    pub dry_run: bool,
    pub quarantine_dir: PathBuf,
    pub entries: Vec<ManifestEntry>,
}

#[derive(Debug, Clone)]
pub struct PlannedMove {
    pub original: PathBuf,
    pub quarantined: PathBuf,
}

pub fn run_id_for(now: SystemTime) -> String {
    humantime::format_rfc3339(now).to_string().replace(':', "-")
}

/// Destination preserving the original absolute structure under
/// `<quarantine_dir>/<run_id>/`, with `.dup2`, `.dup3`... on collision.
pub fn planned_destination(
    original: &Path,
    quarantine_dir: &Path,
    run_id: &str,
    taken: &HashSet<PathBuf>,
) -> PathBuf {
    let run_dir = quarantine_dir.join(run_id);
    // Sanitize: keep only Normal components (no root, no `..` escapes).
    let mut dest = run_dir;
    for comp in original.components() {
        if let std::path::Component::Normal(part) = comp {
            dest.push(part);
        }
    }
    let base = dest.clone();
    let file = base
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();
    let stem = Path::new(&file)
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();
    let ext = Path::new(&file)
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    let mut n = 2;
    while taken.contains(&dest) || dest.exists() {
        dest = base.with_file_name(format!("{stem}.dup{n}{ext}"));
        n += 1;
    }
    dest
}

pub fn plan_moves(findings: &[Finding], quarantine_dir: &Path, run_id: &str) -> Vec<PlannedMove> {
    let mut taken = HashSet::new();
    let mut out = Vec::new();
    for f in findings {
        let dest = planned_destination(&f.path, quarantine_dir, run_id, &taken);
        taken.insert(dest.clone());
        out.push(PlannedMove {
            original: f.path.clone(),
            quarantined: dest,
        });
    }
    out
}

/// Quarantine selected findings. Preflight (deny, existence, fingerprint,
/// same-volume) refuses the whole run before any move. `--dry-run` writes
/// nothing (no dirs, manifest, or audit) and returns the planned manifest.
pub fn quarantine_findings(
    findings: &[Finding],
    quarantine_dir: &Path,
    run_id: &str,
    dry_run: bool,
    allow_cross_volume: bool,
    audit_path: Option<&Path>,
) -> Result<Manifest> {
    quarantine_findings_with(
        findings,
        quarantine_dir,
        run_id,
        dry_run,
        allow_cross_volume,
        audit_path,
        |a, b| safety::same_volume(a, b).unwrap_or(false),
    )
}

pub fn quarantine_findings_with<F>(
    findings: &[Finding],
    quarantine_dir: &Path,
    run_id: &str,
    dry_run: bool,
    allow_cross_volume: bool,
    audit_path: Option<&Path>,
    same_volume: F,
) -> Result<Manifest>
where
    F: Fn(&Path, &Path) -> bool,
{
    let findings_owned = delete::normalize_selection(findings);
    let findings: &[Finding] = &findings_owned;
    let plan = plan_moves(findings, quarantine_dir, run_id);
    let run_dir = quarantine_dir.join(run_id);

    // Preflight: refuse everything before moving anything.
    for (f, mv) in findings.iter().zip(&plan) {
        if let Some(reason) = safety::deny_reason(&f.path, quarantine_dir) {
            bail!("{}: {}", reason.message(), f.path.display());
        }
        if safety::is_protected_system_path(&mv.quarantined) {
            bail!(
                "refused: destination is a protected path: {}",
                mv.quarantined.display()
            );
        }
        delete::revalidate_finding(f)?;
        if !allow_cross_volume && !same_volume(&f.path, &run_dir) {
            bail!(
                "refused: cross-volume move not allowed by default: {} -> {}",
                f.path.display(),
                mv.quarantined.display()
            );
        }
    }

    let now = SystemTime::now();
    let status = "planned";
    let manifest = Manifest {
        run_id: run_id.to_string(),
        created_at: humantime::format_rfc3339(now).to_string(),
        dry_run,
        quarantine_dir: quarantine_dir.to_path_buf(),
        entries: findings
            .iter()
            .zip(&plan)
            .map(|(f, mv)| ManifestEntry {
                original: mv.original.clone(),
                quarantined: mv.quarantined.clone(),
                kind: report::kind_name(&f.kind).to_string(),
                size_bytes: f.size_bytes,
                fingerprint: f.fingerprint.clone(),
                status: status.to_string(),
            })
            .collect(),
    };

    if dry_run {
        return Ok(manifest);
    }

    fs::create_dir_all(&run_dir)
        .with_context(|| format!("failed to create quarantine dir {}", run_dir.display()))?;
    let manifest_path = run_dir.join("manifest.json");
    // Manifest BEFORE any move: a crash mid-run still leaves a recoverable record.
    write_manifest(&manifest_path, &manifest)?;
    let audit = audit_path.map(AuditLog::new);
    let mut current = manifest.clone();
    let mut completed: Vec<usize> = Vec::new();
    for (i, (f, mv)) in findings.iter().zip(&plan).enumerate() {
        let cross = !same_volume(&mv.original, &run_dir);
        let result = (|| -> Result<()> {
            if let Some(parent) = mv.quarantined.parent() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("failed to create {}", parent.display()))?;
            }
            move_one(&mv.original, &mv.quarantined, cross)
        })();
        if let Err(e) = result {
            // Roll back completed moves (best effort), record statuses, bail.
            for &ci in &completed {
                let cmv = &plan[ci];
                let back_cross = !same_volume(&cmv.quarantined, &cmv.original);
                if move_back(cmvs(cmv), back_cross).is_ok() {
                    current.entries[ci].status = "restored".to_string();
                }
            }
            current.entries[i].status = "failed".to_string();
            let _ = write_manifest(&manifest_path, &current);
            return Err(e).context(format!(
                "quarantine failed at {} (rolled back {} item(s)); see manifest {}",
                mv.original.display(),
                completed.len(),
                manifest_path.display()
            ));
        }
        completed.push(i);
        current.entries[i].status = "quarantined".to_string();
        if let Some(log) = &audit {
            log.append(&AuditEntry {
                timestamp: humantime::format_rfc3339(SystemTime::now()).to_string(),
                action: "quarantine".into(),
                status: "ok".into(),
                target: Some(mv.original.to_string_lossy().to_string()),
                details: Some(format!(
                    "{} ({})",
                    mv.quarantined.display(),
                    report::kind_name(&f.kind)
                )),
            })?;
        }
    }
    write_manifest(&manifest_path, &current)?;
    Ok(current)
}

fn cmvs(mv: &PlannedMove) -> (PathBuf, PathBuf) {
    (mv.quarantined.clone(), mv.original.clone())
}

fn move_back(pair: (PathBuf, PathBuf), cross: bool) -> Result<()> {
    if let Some(parent) = pair.1.parent() {
        fs::create_dir_all(parent)?;
    }
    move_one(&pair.0, &pair.1, cross)
}

fn write_manifest(path: &Path, manifest: &Manifest) -> Result<()> {
    let json = serde_json::to_string_pretty(manifest)?;
    fs::write(path, json.as_bytes())
        .with_context(|| format!("failed to write manifest {}", path.display()))
}

/// Move one path: rename on same volume; copy+verify+remove cross-volume.
fn move_one(src: &Path, dst: &Path, cross_volume_copy: bool) -> Result<()> {
    if !cross_volume_copy {
        return fs::rename(src, dst)
            .with_context(|| format!("failed to move {} -> {}", src.display(), dst.display()));
    }
    let meta = fs::symlink_metadata(src)?;
    let expected = if meta.is_dir() && !meta.file_type().is_symlink() {
        delete::tree_size(src)
    } else if meta.file_type().is_file() {
        meta.len()
    } else {
        0
    };
    copy_tree(src, dst).with_context(|| {
        format!(
            "cross-volume copy failed {} -> {}",
            src.display(),
            dst.display()
        )
    })?;
    let actual = if meta.is_dir() && !meta.file_type().is_symlink() {
        delete::tree_size(dst)
    } else if meta.file_type().is_file() {
        fs::metadata(dst).map(|m| m.len()).unwrap_or(u64::MAX)
    } else {
        0
    };
    if actual != expected {
        let _ = remove_path(dst);
        bail!(
            "cross-volume copy verification failed for {}",
            src.display()
        );
    }
    remove_path(src)
}

fn remove_path(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.is_dir() && !meta.file_type().is_symlink() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
    .with_context(|| format!("failed to remove {}", path.display()))
}

fn copy_tree(src: &Path, dst: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        let target = fs::read_link(src)?;
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, dst)?;
        #[cfg(not(unix))]
        bail!("symlink copy unsupported on this platform");
        return Ok(());
    }
    if meta.is_dir() {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            copy_tree(&entry.path(), &dst.join(entry.file_name()))?;
        }
        return Ok(());
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(src, dst)?;
    Ok(())
}

/// Select findings by id (comma-sep in each entry also accepted).
pub fn select_findings<'a>(
    report: &'a [Finding],
    ids: &[String],
) -> Result<Vec<&'a Finding>, String> {
    let wanted: Vec<&str> = ids
        .iter()
        .flat_map(|s| s.split(',').map(str::trim).filter(|x| !x.is_empty()))
        .collect();
    if wanted.is_empty() {
        return Err(
            "no findings selected: pass --id <finding-id> (see `cleaanup list`)".to_string(),
        );
    }
    let mut out = Vec::new();
    let mut seen_ids = HashSet::new();
    for id in &wanted {
        if !seen_ids.insert(*id) {
            continue;
        }
        match report.iter().find(|f| f.id == *id) {
            Some(f) => out.push(f),
            None => return Err(format!("unknown finding id '{id}' (see `cleaanup list`)")),
        }
    }
    Ok(out)
}

pub fn load_manifest(path: &Path) -> Result<Manifest> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("failed to read manifest {}", path.display()))?;
    serde_json::from_str(&text)
        .with_context(|| format!("failed to parse manifest {} (corrupt?)", path.display()))
}

/// Resolve a manifest spec: file path, run directory, or run id under
/// `quarantine_dir`.
pub fn resolve_manifest_path(spec: Option<&Path>, quarantine_dir: &Path) -> Result<PathBuf> {
    let Some(spec) = spec else {
        bail!("no manifest given: pass --manifest <path|run-id>");
    };
    if spec.is_file() {
        return Ok(spec.to_path_buf());
    }
    if spec.is_dir() {
        return Ok(spec.join("manifest.json"));
    }
    Ok(quarantine_dir.join(spec).join("manifest.json"))
}

fn entry_selected(entry: &ManifestEntry, selected: &[String]) -> bool {
    if entry.status == "restored" {
        return false;
    }
    selected.is_empty()
        || selected.iter().any(|id| {
            entry.original.to_string_lossy() == *id || entry.quarantined.to_string_lossy() == *id
        })
}

/// Restore entries from a manifest. Preflight refuses the whole run on
/// corrupt/missing entries, protected destinations, fingerprint size
/// mismatch, cross-volume, or destination conflicts (unless `force`,
/// which removes the conflicting destination first). `--force` never
/// applies to protected destinations. Audit entries are appended.
pub fn restore_manifest(
    manifest: &Manifest,
    force: bool,
    dry_run: bool,
    audit_path: Option<&Path>,
    selected: &[String],
    manifest_path: Option<&Path>,
) -> Result<Vec<ManifestEntry>> {
    if manifest.entries.is_empty() {
        bail!("manifest has no entries (corrupt or empty)");
    }
    let selected_entries: Vec<&ManifestEntry> = manifest
        .entries
        .iter()
        .filter(|e| entry_selected(e, selected))
        .collect();
    // Drop descendants of other selected entries: restoring the ancestor
    // brings them back; their separate quarantined paths no longer exist.
    let entries: Vec<&ManifestEntry> = selected_entries
        .iter()
        .filter(|e| {
            !selected_entries.iter().any(|other| {
                other.quarantined != e.quarantined && e.quarantined.starts_with(&other.quarantined)
            })
        })
        .copied()
        .collect();
    if entries.is_empty() {
        bail!("no manifest entries match the selected ids");
    }
    for e in &entries {
        let meta = fs::symlink_metadata(&e.quarantined)
            .with_context(|| format!("quarantined path missing: {}", e.quarantined.display()))?;
        if let Some(reason) = safety::deny_reason(&e.original, &manifest.quarantine_dir) {
            bail!("{}: {}", reason.message(), e.original.display());
        }
        if let Some(fp) = &e.fingerprint {
            let actual = if meta.is_dir() && !meta.file_type().is_symlink() {
                delete::tree_size(&e.quarantined)
            } else if meta.file_type().is_file() {
                meta.len()
            } else {
                fp.size_bytes
            };
            if actual != fp.size_bytes {
                bail!(
                    "fingerprint mismatch for {}: size changed",
                    e.quarantined.display()
                );
            }
        }
        if !safety::same_volume(&e.quarantined, &e.original).unwrap_or(false) {
            bail!(
                "refused: cross-volume restore not supported in v1: {}",
                e.quarantined.display()
            );
        }
        if (e.original.exists() || e.original.symlink_metadata().is_ok()) && !force {
            bail!(
                "refused: destination already exists (use --force to overwrite): {}",
                e.original.display()
            );
        }
    }
    if dry_run {
        return Ok(entries.into_iter().cloned().collect());
    }
    let audit = audit_path.map(AuditLog::new);
    let mut done = Vec::new();
    for e in entries {
        if let Some(parent) = e.original.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        if e.original.symlink_metadata().is_ok() {
            // force path (preflight guaranteed force=true here)
            let m = fs::symlink_metadata(&e.original)?;
            if m.is_dir() && !m.file_type().is_symlink() {
                fs::remove_dir_all(&e.original)?;
            } else {
                fs::remove_file(&e.original)?;
            }
        }
        fs::rename(&e.quarantined, &e.original).with_context(|| {
            format!(
                "failed to restore {} -> {}",
                e.quarantined.display(),
                e.original.display()
            )
        })?;
        if let Some(log) = &audit {
            log.append(&AuditEntry {
                timestamp: humantime::format_rfc3339(SystemTime::now()).to_string(),
                action: "restore".into(),
                status: "ok".into(),
                target: Some(e.quarantined.to_string_lossy().to_string()),
                details: Some(format!("-> {}", e.original.display())),
            })?;
        }
        done.push((*e).clone());
    }
    if let Some(path) = manifest_path {
        let mut updated = manifest.clone();
        for entry in &mut updated.entries {
            if done.iter().any(|d| d.original == entry.original) {
                entry.status = "restored".to_string();
            }
        }
        write_manifest(path, &updated)?;
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FindingKind, Recommendation, Timestamps};

    fn finding(path: &Path) -> Finding {
        Finding {
            id: "stale-1".into(),
            kind: FindingKind::StaleFile,
            path: path.to_path_buf(),
            size_bytes: Some(2),
            timestamps: Timestamps::default(),
            reason: "stale".into(),
            tags: vec!["stale".into()],
            group_id: None,
            recommended_action: Recommendation::ReportOnly,
            fingerprint: Some(Fingerprint {
                size_bytes: 2,
                mtime_epoch_secs: None,
                inode: None,
                device: None,
            }),
        }
    }

    #[test]
    fn cross_volume_refused_and_nothing_moved() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.txt");
        fs::write(&file, "hi").unwrap();
        let q = dir.path().join("q");
        let err =
            quarantine_findings_with(&[finding(&file)], &q, "run1", false, false, None, |_, _| {
                false
            })
            .unwrap_err();
        assert!(err.to_string().contains("cross-volume"), "{err}");
        assert!(file.exists());
        assert!(!q.exists());
    }

    #[test]
    fn real_move_writes_manifest_and_audit() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.txt");
        fs::write(&file, "hi").unwrap();
        let q = dir.path().join("q");
        let audit = dir.path().join("audit.jsonl");
        let m =
            quarantine_findings(&[finding(&file)], &q, "run1", false, false, Some(&audit)).unwrap();
        assert!(!file.exists());
        assert!(q.join("run1/manifest.json").exists());
        assert_eq!(m.entries.len(), 1);
        let log = fs::read_to_string(&audit).unwrap();
        assert!(log.contains("\"quarantine\""), "{log}");
    }

    fn finding_dir(path: &Path) -> Finding {
        Finding {
            kind: crate::model::FindingKind::StaleFolder,
            ..finding(path)
        }
    }

    #[test]
    fn nested_selection_moves_ancestor_once_with_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        fs::create_dir_all(&sub).unwrap();
        let inner = sub.join("a.txt");
        fs::write(&inner, "hi").unwrap();
        let q = dir.path().join("q");
        // folder + file inside it in one selection (natural scan overlap)
        let m = quarantine_findings(
            &[finding_dir(&sub), finding(&inner)],
            &q,
            "run1",
            false,
            false,
            None,
        )
        .unwrap();
        assert_eq!(m.entries.len(), 1, "descendant normalized away: {m:?}");
        assert!(!sub.exists());
        assert!(q.join("run1/manifest.json").exists(), "manifest must exist");
        let moved = q
            .join("run1")
            .join(sub.strip_prefix("/").unwrap())
            .join("a.txt");
        assert_eq!(fs::read_to_string(moved).unwrap(), "hi");
        assert_eq!(m.entries[0].status, "quarantined");
    }

    #[test]
    fn cross_volume_copy_moves_and_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.txt");
        fs::write(&file, "hi").unwrap();
        let q = dir.path().join("q");
        let m =
            quarantine_findings_with(&[finding(&file)], &q, "run1", false, true, None, |_, _| {
                false
            })
            .unwrap();
        assert!(!file.exists());
        assert_eq!(m.entries[0].status, "quarantined");
        assert_eq!(fs::read_to_string(&m.entries[0].quarantined).unwrap(), "hi");
    }

    #[test]
    fn select_findings_dedupes_ids() {
        let a = finding(Path::new("/x/a"));
        let report = vec![a];
        let ids = vec!["stale-1".to_string(), "stale-1".to_string()];
        assert_eq!(select_findings(&report, &ids).unwrap().len(), 1);
    }

    #[test]
    fn collision_gets_dup_suffix() {
        let dir = tempfile::tempdir().unwrap();
        let dest_dir = dir.path().join("q/run1/tmp");
        fs::create_dir_all(&dest_dir).unwrap();
        fs::write(dest_dir.join("a.txt"), "taken").unwrap();
        let dest = planned_destination(
            Path::new("/tmp/a.txt"),
            &dir.path().join("q"),
            "run1",
            &HashSet::new(),
        );
        assert!(
            dest.to_string_lossy().contains(".dup2"),
            "{}",
            dest.display()
        );
    }
}
