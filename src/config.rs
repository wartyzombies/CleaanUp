use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::cli::{Profile, ScanArgs, StaleFolderMode, StaleMode};
use crate::model::ScanConfigSnapshot;
use crate::safety;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Config {
    pub profile: Profile,
    pub roots: Vec<PathBuf>,
    pub stale_days: u64,
    pub stale_mode: StaleMode,
    pub stale_folder_mode: StaleFolderMode,
    pub quarantine_dir: PathBuf,
    pub include_package_caches: bool,
    pub follow_symlinks: bool,
    /// Glob-like path/name excludes (substring match on path components/paths for v1).
    pub excludes: Vec<String>,
    /// Max directory depth (walkdir min_depth=0 semantics; None = unlimited).
    pub max_depth: Option<usize>,
    /// Include hidden files/dirs (dotfiles). Default true for scan completeness.
    pub include_hidden: bool,
    /// Directory for timestamped scan reports (default ~/.cleaanup/reports).
    pub report_dir: PathBuf,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            profile: Profile::MacDefault,
            roots: Vec::new(),
            stale_days: 180,
            stale_mode: StaleMode::Mtime,
            stale_folder_mode: StaleFolderMode::SelfMode,
            quarantine_dir: default_quarantine_dir(),
            include_package_caches: false,
            follow_symlinks: false,
            excludes: Vec::new(),
            max_depth: None,
            include_hidden: true,
            report_dir: default_report_dir(),
        }
    }
}

impl Config {
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        let content = fs::read_to_string(path)
            .with_context(|| format!("failed to read config file: {}", path.display()))?;
        let mut cfg: Self = toml::from_str(&content)
            .with_context(|| format!("failed to parse TOML config: {}", path.display()))?;
        cfg.quarantine_dir = safety::normalize_path(&cfg.quarantine_dir);
        cfg.report_dir = safety::normalize_path(&cfg.report_dir);
        cfg.roots = cfg
            .roots
            .iter()
            .map(|r| safety::normalize_path(r))
            .collect();
        Ok(cfg)
    }

    pub fn merged_with_scan_args(mut self, args: &ScanArgs) -> Result<Self> {
        if let Some(profile) = args.profile {
            self.profile = profile;
        }
        if !args.roots.is_empty() {
            self.roots = args
                .roots
                .iter()
                .map(|r| safety::normalize_path(r))
                .collect();
        }
        if let Some(days) = args.stale_days {
            self.stale_days = days;
        }
        if let Some(stale) = &args.stale {
            let dur = humantime::parse_duration(stale)
                .with_context(|| format!("invalid --stale duration: {stale}"))?;
            let days = dur.as_secs().div_ceil(86_400);
            self.stale_days = days;
        }
        if let Some(mode) = args.stale_mode {
            self.stale_mode = mode;
        }
        if let Some(mode) = args.stale_folder_mode {
            self.stale_folder_mode = mode;
        }
        if let Some(dir) = &args.quarantine_dir {
            self.quarantine_dir = safety::normalize_path(dir);
        }
        if let Some(v) = args.include_package_caches {
            self.include_package_caches = v;
        }
        if args.no_include_package_caches {
            self.include_package_caches = false;
        }
        if let Some(v) = args.follow_symlinks {
            self.follow_symlinks = v;
        }
        if args.no_follow_symlinks {
            self.follow_symlinks = false;
        }
        if !args.excludes.is_empty() {
            self.excludes = args.excludes.clone();
        }
        if let Some(v) = args.max_depth {
            self.max_depth = Some(v);
        }
        if let Some(v) = args.include_hidden {
            self.include_hidden = v;
        }
        if args.no_include_hidden {
            self.include_hidden = false;
        }
        if let Some(dir) = &args.report_dir {
            self.report_dir = safety::normalize_path(dir);
        }
        Ok(self)
    }

    pub fn snapshot(&self, dry_run: bool) -> ScanConfigSnapshot {
        ScanConfigSnapshot {
            profile: self.profile,
            roots: self.roots.clone(),
            stale_days: self.stale_days,
            stale_mode: self.stale_mode,
            stale_folder_mode: self.stale_folder_mode,
            quarantine_dir: self.quarantine_dir.clone(),
            include_package_caches: self.include_package_caches,
            follow_symlinks: self.follow_symlinks,
            report_dir: self.report_dir.clone(),
            dry_run,
        }
    }
}

fn default_report_dir() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".cleaanup").join("reports");
    }
    PathBuf::from(".cleaanup/reports")
}

fn default_quarantine_dir() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".cleaanup").join("quarantine");
    }
    PathBuf::from(".cleaanup/quarantine")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{Profile, ScanArgs, StaleMode};

    #[test]
    fn defaults_match_locked_decisions() {
        let cfg = Config::default();
        assert_eq!(cfg.profile, Profile::MacDefault);
        assert_eq!(cfg.stale_days, 180);
        assert_eq!(cfg.stale_mode, StaleMode::Mtime);
        assert!(!cfg.include_package_caches);
        assert!(!cfg.follow_symlinks);
        assert!(cfg.quarantine_dir.ends_with(".cleaanup/quarantine"));
    }

    #[test]
    fn cli_overrides_config_values() {
        let cfg = Config {
            stale_days: 30,
            stale_mode: StaleMode::Atime,
            ..Config::default()
        };
        let args = ScanArgs {
            stale_days: Some(10),
            stale_mode: Some(StaleMode::Mtime),
            include_package_caches: Some(true),
            ..ScanArgs::default()
        };
        let merged = cfg.merged_with_scan_args(&args).expect("merge");
        assert_eq!(merged.stale_days, 10);
        assert_eq!(merged.stale_mode, StaleMode::Mtime);
        assert!(merged.include_package_caches);
    }

    #[test]
    fn negation_flags_force_false_over_config_true() {
        let cfg = Config {
            include_package_caches: true,
            follow_symlinks: true,
            include_hidden: true,
            ..Config::default()
        };
        let args = ScanArgs {
            no_include_package_caches: true,
            no_follow_symlinks: true,
            no_include_hidden: true,
            ..ScanArgs::default()
        };
        let merged = cfg.merged_with_scan_args(&args).expect("merge");
        assert!(!merged.include_package_caches);
        assert!(!merged.follow_symlinks);
        assert!(!merged.include_hidden);
    }

    #[test]
    fn stale_zero_days_allowed() {
        let args = ScanArgs {
            stale: Some("0d".to_string()),
            ..ScanArgs::default()
        };
        let merged = Config::default()
            .merged_with_scan_args(&args)
            .expect("merge");
        assert_eq!(merged.stale_days, 0);
    }

    #[test]
    fn stale_duration_overrides_stale_days() {
        let cfg = Config::default();
        let args = ScanArgs {
            stale_days: Some(30),
            stale: Some("48h".to_string()),
            ..ScanArgs::default()
        };
        let merged = cfg.merged_with_scan_args(&args).expect("merge");
        assert_eq!(merged.stale_days, 2);
    }
}

#[test]
fn loads_config_from_toml_and_merges_cli() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
profile = "home"
stale_days = 45
stale_mode = "mtime"
stale_folder_mode = "self"
quarantine_dir = "/tmp/q"
include_package_caches = false
follow_symlinks = false
"#,
    )
    .expect("write config");

    let cfg = Config::load(Some(&path)).expect("load");
    assert_eq!(cfg.profile, Profile::Home);
    assert_eq!(cfg.stale_days, 45);
    assert_eq!(cfg.stale_mode, StaleMode::Mtime);

    let args = ScanArgs {
        stale_days: Some(10),
        ..ScanArgs::default()
    };
    let merged = cfg.merged_with_scan_args(&args).expect("merge");
    assert_eq!(merged.profile, Profile::Home); // from config
    assert_eq!(merged.stale_days, 10); // CLI overrides config
    assert_eq!(merged.quarantine_dir, PathBuf::from("/tmp/q"));
}
