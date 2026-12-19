use std::process::ExitCode;

use clap::Parser;
use cleaanup::cli::OutputFormat;
use cleaanup::cli::{Cli, Command, ScanArgs};
use cleaanup::config::Config;
use cleaanup::detect;
use cleaanup::errors::{AppError, ExitKind};
use cleaanup::model::{HostInfo, SCHEMA_VERSION, ScanReport, ScannedRoot, Summary};
use cleaanup::packages;
use cleaanup::report;
use cleaanup::safety;
use cleaanup::walk;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let kind = classify_error(&err);
            log_error(kind, &err);
            kind.exit_code()
        }
    }
}

fn classify_error(err: &anyhow::Error) -> ExitKind {
    if let Some(app) = err.downcast_ref::<AppError>() {
        return app.kind;
    }
    // Config/arg parsing done by us (not clap) is treated as usage.
    let msg = err.to_string().to_lowercase();
    if msg.contains("invalid --stale")
        || msg.contains("failed to parse toml config")
        || msg.contains("failed to read config file")
    {
        return ExitKind::Usage;
    }
    ExitKind::Usage
}

fn log_error(kind: ExitKind, err: &anyhow::Error) {
    let level = match kind {
        ExitKind::Success => "info",
        ExitKind::Usage | ExitKind::Refused => "error",
        ExitKind::Partial => "warn",
    };
    eprintln!("level={level} exit_code={} msg={err:#}", kind.code());
}

fn run(cli: Cli) -> anyhow::Result<()> {
    let command = cli
        .command
        .clone()
        .unwrap_or(Command::Scan(ScanArgs::default()));

    match command {
        Command::Scan(args) => run_scan(&cli, &args),
        Command::Roots(args) => {
            let cfg = Config::load(cli.config.as_deref())?;
            let scan_args = ScanArgs {
                profile: args.profile,
                ..ScanArgs::default()
            };
            let merged = cfg.merged_with_scan_args(&scan_args)?;
            validate_config(&merged)?;
            let detected = packages::detect_roots(merged.profile);
            print_roots(&merged, &detected);
            Ok(())
        }
        Command::List(args) => {
            let cfg = Config::load(cli.config.as_deref())?;
            let dir = args.report_dir.clone().unwrap_or(cfg.report_dir.clone());
            let path = report::resolve_report_path(args.report.as_deref(), &dir)
                .map_err(|e| AppError::usage(e.to_string()))?;
            let loaded = report::load_report(&path).map_err(|e| AppError::usage(e.to_string()))?;
            let filters = report::ListFilters {
                kind: args.kind.clone(),
                tag: args.tag.clone(),
                root: args.root.clone(),
                contains: args.contains.clone(),
                min_size: args.min_size,
                older_than_days: args.older_than_days,
            };
            let filtered =
                report::filter_findings(&loaded.findings, &loaded.generated_at, &filters);
            match args.format {
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&filtered)?),
                OutputFormat::Csv => print!("{}", report::format_csv(&filtered)),
                OutputFormat::Table => print!("{}", report::format_table(&filtered)),
            }
            Ok(())
        }
        Command::Export(args) => {
            let Some(to) = &args.to else {
                return Err(AppError::usage("export requires --to <DIR>").into());
            };
            let cfg = Config::load(cli.config.as_deref())?;
            let dir = args.report_dir.clone().unwrap_or(cfg.report_dir.clone());
            let path = report::resolve_report_path(args.report.as_deref(), &dir)
                .map_err(|e| AppError::usage(e.to_string()))?;
            let loaded = report::load_report(&path).map_err(|e| AppError::usage(e.to_string()))?;
            let written = report::export_report(&loaded, Some(&path), to)
                .map_err(|e| AppError::usage(format!("{e:#}")))?;
            for w in written {
                println!("{}", w.display());
            }
            Ok(())
        }
        Command::Quarantine(args) => {
            if args.keeps.is_empty() {
                return Err(AppError::usage(
                    "refusing to act on duplicate sets without an explicit keeper: \
                     pass --keep <path|index|id> per set (never auto-picked); \
                     `quarantine` is not implemented yet (planned in M5-1)",
                )
                .into());
            }
            Err(AppError::usage("`quarantine` is not implemented yet (planned in M5-1)").into())
        }
        Command::Restore(_) => {
            Err(AppError::usage("`restore` is not implemented yet (planned in M5-2)").into())
        }
        Command::Delete(args) => {
            if args.keeps.is_empty() {
                return Err(AppError::usage(
                    "refusing to act on duplicate sets without an explicit keeper: \
                     pass --keep <path|index|id> per set (never auto-picked); \
                     `delete` is not implemented yet (planned in M6-1)",
                )
                .into());
            }
            Err(AppError::usage("`delete` is not implemented yet (planned in M6-1)").into())
        }
    }
}

fn validate_config(config: &Config) -> anyhow::Result<()> {
    // Validate quarantine dir is not an unsafe target itself.
    let q = safety::normalize_path(&config.quarantine_dir);
    if q.as_os_str().is_empty() || q.as_os_str() == "/" {
        return Err(
            AppError::refused(format!("refused: invalid quarantine_dir: {}", q.display())).into(),
        );
    }
    // Quarantine dir may live under home; but never be a protected system path.
    if safety::is_protected_system_path(&q) {
        return Err(AppError::refused(format!(
            "refused: quarantine_dir is a protected system path: {}",
            q.display()
        ))
        .into());
    }

    for root in &config.roots {
        safety::validate_target_path(root, &config.quarantine_dir)
            .map_err(|e| AppError::refused(e.to_string()))?;
    }
    Ok(())
}

fn run_scan(cli: &Cli, args: &ScanArgs) -> anyhow::Result<()> {
    let cfg = Config::load(cli.config.as_deref())?;
    let merged = cfg.merged_with_scan_args(args)?;
    validate_config(&merged)?;

    let detected = packages::detect_roots(merged.profile);
    let report = build_initial_report(&merged, &detected, cli.dry_run)?;

    // Report-only: no filesystem mutation. Print canonical JSON to stdout.
    let json = serde_json::to_string_pretty(&report)?;
    println!("{json}");

    let written =
        report::write_report_file(&report, &merged.report_dir, args.report_out.as_deref())?;
    eprintln!("report written to {}", written.display());
    eprintln!(
        "findings: {} (duplicates {}, copy-folders {}, stale-files {}, stale-folders {}, warnings {})",
        report.summary.total_findings,
        report.summary.duplicates,
        report.summary.copy_folders,
        report.summary.stale_files,
        report.summary.stale_folders,
        report.warnings.len()
    );
    let _ = json;

    Ok(())
}

fn build_initial_report(
    config: &Config,
    detected: &[packages::DetectedRoot],
    dry_run: bool,
) -> anyhow::Result<ScanReport> {
    let roots = resolve_roots(config, detected);
    let (inventory, warnings) = walk::walk_inventory(config, detected)?;
    let mut findings = detect::detect_copy_folders(&inventory);
    let stale = detect::detect_stale(
        &inventory,
        config.stale_days,
        config.stale_mode,
        config.include_package_caches,
        std::time::SystemTime::now(),
    );
    let stale_files = stale
        .iter()
        .filter(|f| f.kind == cleaanup::model::FindingKind::StaleFile)
        .count();
    let stale_folders = stale.len() - stale_files;
    let copy_count = findings.len();
    let dups = detect::detect_duplicates(&inventory, config.include_package_caches);
    let dup_count = dups.len();
    findings.extend(stale);
    findings.extend(dups);
    let summary = Summary {
        errors: warnings.len(),
        copy_folders: copy_count,
        duplicates: dup_count,
        stale_files,
        stale_folders,
        total_findings: findings.len(),
        ..Summary::default()
    };

    Ok(ScanReport {
        schema_version: SCHEMA_VERSION,
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        generated_at: humantime::format_rfc3339(std::time::SystemTime::now()).to_string(),
        host: host_info(),
        config: config.snapshot(dry_run),
        roots,
        summary,
        findings,
        inventory,
        warnings,
    })
}

fn resolve_roots(config: &Config, detected: &[packages::DetectedRoot]) -> Vec<ScannedRoot> {
    // M0-1 scaffold: record configured roots; M1-2 adds detected package-manager roots.
    let mut roots: Vec<ScannedRoot> = config
        .roots
        .iter()
        .map(|p| {
            let normalized = safety::normalize_path(p);
            ScannedRoot {
                path: normalized.clone(),
                kind: "configured".to_string(),
                exists: normalized.exists(),
                tags: vec!["configured".to_string()],
            }
        })
        .collect();

    for dr in detected {
        let normalized = safety::normalize_path(&dr.path);
        let mut tags = vec!["detected".to_string()];
        if let Some(tag) = dr.classification_tag() {
            tags.push(tag.to_string());
        }
        tags.push(format!("manager:{}", dr.manager));
        roots.push(ScannedRoot {
            path: normalized.clone(),
            kind: format!("{:?}", dr.kind),
            exists: normalized.exists(),
            tags,
        });
    }

    if roots.is_empty() {
        roots.push(ScannedRoot {
            path: std::path::PathBuf::from("~"),
            kind: "profile-default".to_string(),
            exists: false,
            tags: vec![format!("profile:{:?}", config.profile)],
        });
    }

    roots
}

fn print_roots(config: &Config, detected: &[packages::DetectedRoot]) {
    let roots = resolve_roots(config, detected);
    for root in roots {
        let exists = if root.exists { "exists" } else { "missing" };
        println!(
            "{}\t{}\t{}\t{}",
            root.kind,
            exists,
            root.path.display(),
            root.tags.join(",")
        );
    }
}

fn host_info() -> HostInfo {
    HostInfo {
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        hostname: std::env::var("HOSTNAME").ok(),
    }
}
