use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::model::{Finding, FindingKind, SCHEMA_VERSION, ScanReport};

pub fn kind_name(kind: &FindingKind) -> &'static str {
    match kind {
        FindingKind::DuplicateFile => "duplicate_file",
        FindingKind::CopyFolder => "copy_folder",
        FindingKind::StaleFile => "stale_file",
        FindingKind::StaleFolder => "stale_folder",
        FindingKind::TerminalApp => "terminal_app",
    }
}

/// `<generated_at sanitized>.json` under `report_dir` (or explicit path).
pub fn report_path(report: &ScanReport, report_dir: &Path, explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    let name = report.generated_at.replace(':', "-");
    report_dir.join(format!("{name}.json"))
}

pub fn write_report_file(
    report: &ScanReport,
    report_dir: &Path,
    explicit: Option<&Path>,
) -> Result<PathBuf> {
    let dest = report_path(report, report_dir, explicit);
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create report dir {}", parent.display()))?;
    }
    let json = serde_json::to_string_pretty(report)?;
    fs::write(&dest, json.as_bytes())
        .with_context(|| format!("failed to write report {}", dest.display()))?;
    Ok(dest)
}

pub fn load_report(path: &Path) -> Result<ScanReport> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("failed to read report {}", path.display()))?;
    let report: ScanReport = serde_json::from_str(&text)
        .with_context(|| format!("failed to parse report {}", path.display()))?;
    if report.schema_version != SCHEMA_VERSION {
        anyhow::bail!(
            "unsupported report schema_version {} in {} (expected {})",
            report.schema_version,
            path.display(),
            SCHEMA_VERSION
        );
    }
    Ok(report)
}

/// Newest `*.json` in `dir` by modified time (name tiebreak), if any.
pub fn latest_report(dir: &Path) -> Option<PathBuf> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    entries.sort_by(|a, b| {
        let ma = fs::metadata(a).and_then(|m| m.modified()).ok();
        let mb = fs::metadata(b).and_then(|m| m.modified()).ok();
        mb.cmp(&ma).then_with(|| b.cmp(a))
    });
    entries.into_iter().next()
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListFilters {
    pub kind: Option<String>,
    pub tag: Option<String>,
    pub root: Option<PathBuf>,
    pub contains: Option<String>,
    pub min_size: Option<u64>,
    pub older_than_days: Option<u64>,
}

pub fn filter_findings<'a>(
    findings: &'a [Finding],
    generated_at: &str,
    filters: &ListFilters,
) -> Vec<&'a Finding> {
    let generated = humantime::parse_rfc3339(generated_at).ok();
    findings
        .iter()
        .filter(|f| {
            if let Some(k) = &filters.kind
                && !kind_name(&f.kind).eq_ignore_ascii_case(k)
            {
                return false;
            }
            if let Some(t) = &filters.tag
                && !f.tags.iter().any(|x| x.eq_ignore_ascii_case(t))
            {
                return false;
            }
            if let Some(r) = &filters.root
                && !f.path.starts_with(r)
            {
                return false;
            }
            if let Some(c) = &filters.contains {
                let needle = c.to_lowercase();
                if !f.path.to_string_lossy().to_lowercase().contains(&needle)
                    && !f.reason.to_lowercase().contains(&needle)
                {
                    return false;
                }
            }
            if let Some(min) = filters.min_size
                && f.size_bytes.is_none_or(|s| s < min)
            {
                return false;
            }
            if let Some(days) = filters.older_than_days {
                let Some(generated_at_time) = generated else {
                    return false;
                };
                let Some(modified) = f
                    .timestamps
                    .modified
                    .as_deref()
                    .and_then(|s| humantime::parse_rfc3339(s).ok())
                else {
                    return false;
                };
                let age_ok = generated_at_time
                    .duration_since(modified)
                    .is_ok_and(|d| d.as_secs() >= days.saturating_mul(86_400));
                if !age_ok {
                    return false;
                }
            }
            true
        })
        .collect()
}

pub fn format_table(findings: &[&Finding]) -> String {
    let mut out = String::from("ID\tKIND\tPATH\tSIZE\tMODIFIED\tREASON\tTAGS\n");
    for f in findings {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            f.id,
            kind_name(&f.kind),
            f.path.display(),
            f.size_bytes.map_or_else(|| "?".into(), |s| s.to_string()),
            f.timestamps.modified.as_deref().unwrap_or("-"),
            f.reason,
            f.tags.join(",")
        ));
    }
    out
}

fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

pub fn format_csv(findings: &[&Finding]) -> String {
    let mut out = String::from(
        "id,kind,path,size_bytes,created,modified,accessed,reason,tags,group_id,recommended_action\n",
    );
    for f in findings {
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{}\n",
            csv_escape(&f.id),
            kind_name(&f.kind),
            csv_escape(&f.path.to_string_lossy()),
            f.size_bytes.map_or_else(String::new, |s| s.to_string()),
            csv_escape(f.timestamps.created.as_deref().unwrap_or("")),
            csv_escape(f.timestamps.modified.as_deref().unwrap_or("")),
            csv_escape(f.timestamps.accessed.as_deref().unwrap_or("")),
            csv_escape(&f.reason),
            csv_escape(&f.tags.join(",")),
            csv_escape(f.group_id.as_deref().unwrap_or("")),
            recommendation_name(&f.recommended_action),
        ));
    }
    out
}

/// Resolve report path: explicit, else latest in `report_dir`.
pub fn resolve_report_path(explicit: Option<&Path>, report_dir: &Path) -> Result<PathBuf> {
    if let Some(p) = explicit {
        return Ok(p.to_path_buf());
    }
    latest_report(report_dir)
        .with_context(|| {
            format!(
                "no report found in {}; run `cleaanup scan` first",
                report_dir.display()
            )
        })
        .map_err(|e| {
            let _ = &e;
            anyhow::anyhow!(e)
        })
        .and_then(|p| {
            if p.as_os_str().is_empty() {
                bail!("empty report path");
            }
            Ok(p)
        })
}

pub fn recommendation_name(r: &crate::model::Recommendation) -> &'static str {
    match r {
        crate::model::Recommendation::ReportOnly => "report_only",
        crate::model::Recommendation::QuarantineCandidate => "quarantine_candidate",
        crate::model::Recommendation::ManualReview => "manual_review",
    }
}

/// Full CSV export with required columns (same shape as `list --format csv`).
pub fn format_report_csv(report: &ScanReport) -> String {
    let refs: Vec<&Finding> = report.findings.iter().collect();
    format_csv(&refs)
}

/// Human-readable TXT export: summary header plus the findings table.
pub fn format_report_txt(report: &ScanReport) -> String {
    let mut out = format!(
        "CleaanUp report {}\nGenerated: {}\nFindings: {} (duplicates {}, copy-folders {}, stale-files {}, stale-folders {})\n\n",
        report.tool_version,
        report.generated_at,
        report.summary.total_findings,
        report.summary.duplicates,
        report.summary.copy_folders,
        report.summary.stale_files,
        report.summary.stale_folders,
    );
    let refs: Vec<&Finding> = report.findings.iter().collect();
    out.push_str(&format_table(&refs));
    out
}

/// Export JSON + CSV + TXT into `to_dir` (created if needed).
/// The source report file is never mutated. Returns written paths.
pub fn export_report(
    report: &ScanReport,
    source: Option<&Path>,
    to_dir: &Path,
) -> Result<Vec<PathBuf>> {
    fs::create_dir_all(to_dir)
        .with_context(|| format!("failed to create export dir {}", to_dir.display()))?;
    let json_path = to_dir.join("report.json");
    match source {
        Some(src) if src.exists() => {
            fs::copy(src, &json_path)
                .with_context(|| format!("failed to copy report to {}", json_path.display()))?;
        }
        _ => {
            let json = serde_json::to_string_pretty(report)?;
            fs::write(&json_path, json.as_bytes())
                .with_context(|| format!("failed to write {}", json_path.display()))?;
        }
    }
    let csv_path = to_dir.join("findings.csv");
    fs::write(&csv_path, format_report_csv(report).as_bytes())
        .with_context(|| format!("failed to write {}", csv_path.display()))?;
    let txt_path = to_dir.join("report.txt");
    fs::write(&txt_path, format_report_txt(report).as_bytes())
        .with_context(|| format!("failed to write {}", txt_path.display()))?;
    Ok(vec![json_path, csv_path, txt_path])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_report_rejects_unknown_schema() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("future.json");
        fs::write(&path, r#"{"schema_version":999,"tool_version":"x","generated_at":"2026-01-01T00:00:00Z","host":{"os":"macos","arch":"aarch64","hostname":null},"config":{"profile":"mac-default","roots":[],"stale_days":1,"stale_mode":"mtime","stale_folder_mode":"self","quarantine_dir":"/tmp/q","include_package_caches":false,"follow_symlinks":false,"report_dir":"/tmp/r","dry_run":false},"roots":[],"summary":{"total_findings":0,"duplicates":0,"copy_folders":0,"stale_files":0,"stale_folders":0,"terminal_apps":0,"errors":0},"findings":[],"inventory":[],"warnings":[]}"#).unwrap();
        let err = load_report(&path).unwrap_err();
        assert!(err.to_string().contains("schema_version 999"), "{err}");
    }

    #[test]
    fn latest_picks_newest() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("a.json"), "{}").unwrap();
        fs::write(dir.path().join("b.json"), "{}").unwrap();
        fs::write(dir.path().join("c.txt"), "{}").unwrap();
        let latest = latest_report(dir.path()).unwrap();
        assert!(latest.extension().is_some_and(|x| x == "json"));
    }
}
