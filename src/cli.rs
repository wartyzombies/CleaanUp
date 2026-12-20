use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Debug, Clone, Parser)]
#[command(
    name = "cleaanup",
    version,
    about = "macOS terminal cleanup scanner (report-only by default)"
)]
pub struct Cli {
    /// Path to config file (TOML). CLI flags override config values.
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,

    /// Simulate actions only (no moves/deletes). Scan is always report-only.
    #[arg(long, global = true, default_value_t = false)]
    pub dry_run: bool,

    /// Increase logging verbosity.
    #[arg(long, global = true, default_value_t = false)]
    pub verbose: bool,

    /// Reduce non-essential output.
    #[arg(long, global = true, default_value_t = false)]
    pub quiet: bool,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Clone, Subcommand)]
pub enum Command {
    /// Scan and produce a report (report-only, no mutation).
    Scan(ScanArgs),
    /// List/filter a report.
    List(ListArgs),
    /// Export a report to a folder (JSON/CSV/TXT).
    Export(ExportArgs),
    /// Move selected findings to quarantine (reversible; no permanent delete).
    Quarantine(ActionArgs),
    /// Restore quarantined items from a manifest.
    Restore(RestoreArgs),
    /// Permanently delete selected findings (requires TWO confirmations).
    Delete(DeleteArgs),
    /// Show detected scan roots / package-manager roots.
    Roots(RootsArgs),
}

#[derive(Debug, Clone, Args, Default)]
pub struct ScanArgs {
    /// Scan profile/scope.
    #[arg(long, value_enum)]
    pub profile: Option<Profile>,

    /// Root paths to scan (overrides/adds; can be repeated).
    #[arg(long = "root")]
    pub roots: Vec<PathBuf>,

    /// Stale threshold in days (e.g. 180). Can also use --stale.
    #[arg(long)]
    pub stale_days: Option<u64>,

    /// Stale threshold as duration (e.g. 90d, 12h). Overrides --stale-days when provided.
    #[arg(long)]
    pub stale: Option<String>,

    /// Which timestamp to use for staleness.
    #[arg(long, value_enum)]
    pub stale_mode: Option<StaleMode>,

    /// How to evaluate folder staleness (v1: self).
    #[arg(long, value_enum)]
    pub stale_folder_mode: Option<StaleFolderMode>,

    /// Quarantine directory (default: ~/.cleaanup/quarantine).
    #[arg(long)]
    pub quarantine_dir: Option<PathBuf>,

    /// Include package-manager caches/registries as actionable candidates.
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub include_package_caches: Option<bool>,
    #[arg(long, default_value_t = false)]
    pub no_include_package_caches: bool,

    /// Follow symlinks (default: false).
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub follow_symlinks: Option<bool>,
    #[arg(long, default_value_t = false)]
    pub no_follow_symlinks: bool,

    /// Exclude paths containing this substring/component (repeatable).
    #[arg(long = "exclude")]
    pub excludes: Vec<String>,

    /// Max directory depth to descend (0 = only root entries).
    #[arg(long)]
    pub max_depth: Option<usize>,

    /// Include hidden dotfiles/directories (default: true).
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub include_hidden: Option<bool>,
    #[arg(long, default_value_t = false)]
    pub no_include_hidden: bool,

    /// Output path for report JSON.
    #[arg(long)]
    pub report_out: Option<PathBuf>,

    /// Directory for timestamped reports (default ~/.cleaanup/reports).
    #[arg(long)]
    pub report_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Args, Default)]
pub struct ListArgs {
    /// Report to read (defaults to latest in --report-dir).
    #[arg(long)]
    pub report: Option<PathBuf>,
    /// Output format.
    #[arg(long, value_enum, default_value = "table")]
    pub format: OutputFormat,
    /// Filter by finding kind (duplicate_file|copy_folder|stale_file|stale_folder|terminal_app).
    #[arg(long)]
    pub kind: Option<String>,
    /// Filter by tag.
    #[arg(long)]
    pub tag: Option<String>,
    /// Filter to paths under this root.
    #[arg(long)]
    pub root: Option<PathBuf>,
    /// Filter to paths/reasons containing this text (case-insensitive).
    #[arg(long)]
    pub contains: Option<String>,
    /// Filter to findings at least this many bytes.
    #[arg(long)]
    pub min_size: Option<u64>,
    /// Filter to findings modified at least this many days before the report.
    #[arg(long)]
    pub older_than_days: Option<u64>,
    /// Directory holding timestamped reports.
    #[arg(long)]
    pub report_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Args, Default)]
pub struct ExportArgs {
    /// Report to export (defaults to latest).
    #[arg(long)]
    pub report: Option<PathBuf>,
    /// Destination folder.
    #[arg(long)]
    pub to: Option<PathBuf>,
    /// Directory holding timestamped reports (for latest lookup).
    #[arg(long)]
    pub report_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Args, Default)]
pub struct ActionArgs {
    /// Report to act on.
    #[arg(long)]
    pub report: Option<PathBuf>,
    /// Finding IDs to select (comma-separated or repeated).
    #[arg(long = "id")]
    pub ids: Vec<String>,
    /// Quarantine directory override.
    #[arg(long)]
    pub quarantine_dir: Option<PathBuf>,
    /// Duplicate keeper(s): 1-based index, finding id, or path (repeatable).
    /// Required when acting on duplicate sets; never auto-picked.
    #[arg(long = "keep")]
    pub keeps: Vec<String>,
    /// Allow cross-volume quarantine moves (copy+delete). Default: refuse.
    #[arg(long, default_value_t = false)]
    pub allow_cross_volume: bool,
}

#[derive(Debug, Clone, Args, Default)]
pub struct RestoreArgs {
    /// Manifest path or run id.
    #[arg(long)]
    pub manifest: Option<PathBuf>,
    /// Force overwrite on conflict (unsafe; default false).
    #[arg(long, default_value_t = false)]
    pub force: bool,
    /// Quarantine directory (for run-id lookup).
    #[arg(long)]
    pub quarantine_dir: Option<PathBuf>,
    /// Restrict restore to entries whose original/quarantined path matches (repeatable).
    #[arg(long = "id")]
    pub ids: Vec<String>,
}

#[derive(Debug, Clone, Args, Default)]
pub struct DeleteArgs {
    /// Report to act on.
    #[arg(long)]
    pub report: Option<PathBuf>,
    /// Finding IDs to select.
    #[arg(long = "id")]
    pub ids: Vec<String>,
    /// Confirmation token #1 (must be DELETE).
    #[arg(long)]
    pub confirm_delete: Option<String>,
    /// Confirmation token #2 (exact candidate count after keepers removed).
    #[arg(long)]
    pub confirm_count: Option<usize>,
    /// Duplicate keeper(s): 1-based index, finding id, or path (repeatable).
    #[arg(long = "keep")]
    pub keeps: Vec<String>,
}

#[derive(Debug, Clone, Args, Default)]
pub struct RootsArgs {
    /// Scan profile/scope.
    #[arg(long, value_enum)]
    pub profile: Option<Profile>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    /// Home + apps + package-manager roots (default).
    MacDefault,
    /// Home only.
    Home,
    /// Full disk (opt-in): walk all detected existing roots, except protected subtrees.
    /// Protected subtrees are still skipped and `/` itself stays refused.
    FullDisk,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StaleMode {
    Mtime,
    Atime,
    Created,
    Auto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StaleFolderMode {
    /// Use the folder's own timestamp (v1 default).
    #[serde(rename = "self")]
    #[value(name = "self")]
    SelfMode,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, ValueEnum, serde::Serialize, serde::Deserialize, Default,
)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    #[default]
    Table,
    Json,
    Csv,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn parses_scan_defaults() {
        let cli = Cli::try_parse_from(["cleaanup", "scan"]).expect("parse");
        match cli.command {
            Some(Command::Scan(args)) => {
                assert_eq!(args.profile, None);
                assert_eq!(args.stale_days, None);
                assert_eq!(args.stale_mode, None);
            }
            _ => panic!("expected scan"),
        }
    }

    #[test]
    fn parses_scan_with_options() {
        let cli = Cli::try_parse_from([
            "cleaanup",
            "scan",
            "--profile",
            "mac-default",
            "--stale-days",
            "30",
            "--stale-mode",
            "mtime",
            "--dry-run",
        ])
        .expect("parse");
        assert!(cli.dry_run);
        match cli.command {
            Some(Command::Scan(args)) => {
                assert_eq!(args.profile, Some(Profile::MacDefault));
                assert_eq!(args.stale_days, Some(30));
                assert_eq!(args.stale_mode, Some(StaleMode::Mtime));
            }
            _ => panic!("expected scan"),
        }
    }

    #[test]
    fn parses_bare_boolean_flags_and_negations() {
        let cli = Cli::try_parse_from([
            "cleaanup",
            "scan",
            "--include-package-caches",
            "--follow-symlinks",
        ])
        .expect("parse");
        match cli.command {
            Some(Command::Scan(a)) => {
                assert_eq!(a.include_package_caches, Some(true));
                assert_eq!(a.follow_symlinks, Some(true));
            }
            _ => panic!("expected scan"),
        }
        let cli = Cli::try_parse_from([
            "cleaanup",
            "scan",
            "--no-include-package-caches",
            "--no-include-hidden",
        ])
        .expect("parse");
        match cli.command {
            Some(Command::Scan(a)) => {
                assert!(a.no_include_package_caches);
                assert!(a.no_include_hidden);
            }
            _ => panic!("expected scan"),
        }
    }

    #[test]
    fn rejects_unknown_command() {
        let err = Cli::try_parse_from(["cleaanup", "nope"]).expect_err("should fail");
        assert_eq!(err.kind(), clap::error::ErrorKind::InvalidSubcommand);
    }
}
