use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::cli::{Profile, StaleFolderMode, StaleMode};

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanReport {
    pub schema_version: u32,
    pub tool_version: String,
    pub generated_at: String,
    pub host: HostInfo,
    pub config: ScanConfigSnapshot,
    pub roots: Vec<ScannedRoot>,
    pub summary: Summary,
    pub findings: Vec<Finding>,
    pub inventory: Vec<InventoryRecord>,
    pub warnings: Vec<ScanWarning>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct HostInfo {
    pub os: String,
    pub arch: String,
    pub hostname: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanConfigSnapshot {
    pub profile: Profile,
    pub roots: Vec<PathBuf>,
    pub stale_days: u64,
    pub stale_mode: StaleMode,
    pub stale_folder_mode: StaleFolderMode,
    pub quarantine_dir: PathBuf,
    pub include_package_caches: bool,
    pub follow_symlinks: bool,
    pub report_dir: PathBuf,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScannedRoot {
    pub path: PathBuf,
    pub kind: String,
    pub exists: bool,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Summary {
    pub total_findings: usize,
    pub duplicates: usize,
    pub copy_folders: usize,
    pub stale_files: usize,
    pub stale_folders: usize,
    pub terminal_apps: usize,
    pub errors: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Finding {
    pub id: String,
    pub kind: FindingKind,
    pub path: PathBuf,
    pub size_bytes: Option<u64>,
    pub timestamps: Timestamps,
    pub reason: String,
    pub tags: Vec<String>,
    pub group_id: Option<String>,
    pub recommended_action: Recommendation,
    pub fingerprint: Option<Fingerprint>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    DuplicateFile,
    CopyFolder,
    StaleFile,
    StaleFolder,
    TerminalApp,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Timestamps {
    pub created: Option<String>,
    pub modified: Option<String>,
    pub accessed: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Recommendation {
    ReportOnly,
    QuarantineCandidate,
    ManualReview,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Fingerprint {
    pub size_bytes: u64,
    pub mtime_epoch_secs: Option<i64>,
    pub inode: Option<u64>,
    pub device: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InventoryRecord {
    pub path: PathBuf,
    pub entry_type: String, // file|dir|symlink|bundle|other
    pub size_bytes: Option<u64>,
    pub timestamps: Timestamps,
    pub permissions: Option<String>,
    pub readable: bool,
    pub scan_root: PathBuf,
    pub tags: Vec<String>,
    pub is_symlink: bool,
    pub is_symlink_target_followed: bool,
    #[serde(default)]
    pub inode: Option<u64>,
    #[serde(default)]
    pub device: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanWarning {
    pub path: PathBuf,
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{Profile, StaleFolderMode, StaleMode};

    #[test]
    fn report_json_round_trip() {
        let report = ScanReport {
            schema_version: SCHEMA_VERSION,
            tool_version: "0.1.0".to_string(),
            generated_at: "2026-12-14T00:00:00Z".to_string(),
            host: HostInfo {
                os: "macos".to_string(),
                arch: "aarch64".to_string(),
                hostname: Some("host".to_string()),
            },
            config: ScanConfigSnapshot {
                profile: Profile::MacDefault,
                roots: vec![PathBuf::from("/Users/example")],
                stale_days: 180,
                stale_mode: StaleMode::Mtime,
                stale_folder_mode: StaleFolderMode::SelfMode,
                quarantine_dir: PathBuf::from("/Users/example/.cleaanup/quarantine"),
                include_package_caches: false,
                follow_symlinks: false,
                report_dir: PathBuf::from("/Users/example/.cleaanup/reports"),
                dry_run: true,
            },
            roots: vec![ScannedRoot {
                path: PathBuf::from("/Users/example"),
                kind: "configured".to_string(),
                exists: true,
                tags: vec!["configured".to_string()],
            }],
            summary: Summary::default(),
            findings: vec![Finding {
                id: "f1".to_string(),
                kind: FindingKind::StaleFile,
                path: PathBuf::from("/Users/example/old.txt"),
                size_bytes: Some(12),
                timestamps: Timestamps {
                    created: None,
                    modified: Some("2025-01-01T00:00:00Z".to_string()),
                    accessed: None,
                },
                reason: "older than threshold".to_string(),
                tags: vec!["stale".to_string()],
                group_id: None,
                recommended_action: Recommendation::ReportOnly,
                fingerprint: Some(Fingerprint {
                    size_bytes: 12,
                    mtime_epoch_secs: Some(1735689600),
                    inode: Some(1),
                    device: Some(2),
                }),
            }],
            inventory: vec![],
            warnings: vec![],
        };

        let json = serde_json::to_string(&report).expect("serialize");
        let decoded: ScanReport = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded, report);
    }
}
