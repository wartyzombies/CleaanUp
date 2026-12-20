use std::process::ExitCode;

use clap::Parser;
use cleaanup::audit::AuditLog;
use cleaanup::cli::OutputFormat;
use cleaanup::cli::{ActionArgs, Cli, Command, ScanArgs};
use cleaanup::config::Config;
use cleaanup::delete;
use cleaanup::detect;
use cleaanup::errors::{AppError, ExitKind};
use cleaanup::model::{FindingKind, HostInfo, SCHEMA_VERSION, ScanReport, ScannedRoot, Summary};
use cleaanup::packages;
use cleaanup::quarantine;
use cleaanup::report;
use cleaanup::safety;
use cleaanup::select;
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
            if let Some(k) = &args.kind {
                const VALID: [&str; 5] = [
                    "duplicate_file",
                    "copy_folder",
                    "stale_file",
                    "stale_folder",
                    "terminal_app",
                ];
                if !VALID.iter().any(|v| v.eq_ignore_ascii_case(k)) {
                    return Err(AppError::usage(format!(
                        "unknown --kind '{k}': expected one of {}",
                        VALID.join(", ")
                    ))
                    .into());
                }
            }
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
        Command::Quarantine(args) => run_quarantine(&cli, &args),
        Command::Restore(args) => {
            let cfg = Config::load(cli.config.as_deref())?;
            let qdir = args
                .quarantine_dir
                .clone()
                .unwrap_or_else(|| cfg.quarantine_dir.clone());
            let manifest_path = quarantine::resolve_manifest_path(args.manifest.as_deref(), &qdir)
                .map_err(|e| AppError::usage(e.to_string()))?;
            let manifest = quarantine::load_manifest(&manifest_path)
                .map_err(|e| AppError::usage(e.to_string()))?;
            let audit_path = AuditLog::default_path();
            let restored = quarantine::restore_manifest(
                &manifest,
                args.force,
                cli.dry_run,
                Some(&audit_path),
                &args.ids,
                Some(&manifest_path),
            )
            .map_err(|e| AppError::refused(format!("{e}")))?;
            if cli.dry_run {
                println!("dry-run: would restore {} item(s):", restored.len());
            } else {
                println!("restored {} item(s):", restored.len());
            }
            for e in &restored {
                println!("{} -> {}", e.quarantined.display(), e.original.display());
            }
            Ok(())
        }
        Command::Delete(args) => run_delete(&cli, &args),
    }
}

enum KeeperOutcome {
    Keepers(Vec<String>),
    Quit,
}

/// Resolve duplicate keepers for selected findings: explicit --keep specs
/// (scoped per group), or an interactive numbered prompt on a TTY.
/// Never auto-picks. Returns Quit when the user chooses Q.
fn resolve_dup_keepers(
    loaded: &ScanReport,
    selected: &[cleaanup::model::Finding],
    keeps: &[String],
    action: &str,
) -> anyhow::Result<KeeperOutcome> {
    use std::io::IsTerminal as _;
    let mut group_ids: Vec<Option<String>> = Vec::new();
    for f in selected {
        if f.kind == FindingKind::DuplicateFile && !group_ids.contains(&f.group_id) {
            group_ids.push(f.group_id.clone());
        }
    }
    if group_ids.is_empty() {
        return Ok(KeeperOutcome::Keepers(Vec::new()));
    }
    let groups: Vec<Vec<cleaanup::model::Finding>> = group_ids
        .iter()
        .map(|gid| {
            loaded
                .findings
                .iter()
                .filter(|f| f.kind == FindingKind::DuplicateFile && &f.group_id == gid)
                .cloned()
                .collect()
        })
        .collect();
    if !keeps.is_empty() {
        return select::resolve_keepers_for_groups(&groups, keeps)
            .map(|per| KeeperOutcome::Keepers(per.into_iter().flatten().collect()))
            .map_err(|e| AppError::usage(e).into());
    }
    if std::io::stdin().is_terminal() {
        let stdin = std::io::stdin();
        let mut locked = stdin.lock();
        let mut ids = Vec::new();
        for group in &groups {
            match select::prompt_keep_choice(&mut locked, &mut std::io::stdout(), group) {
                Ok(select::KeepChoice::Keep(idxs)) => {
                    for i in idxs {
                        ids.push(group[i].id.clone());
                    }
                }
                Ok(select::KeepChoice::KeepAll) => {
                    ids.extend(group.iter().map(|f| f.id.clone()));
                }
                Ok(select::KeepChoice::Quit) => return Ok(KeeperOutcome::Quit),
                Err(e) => return Err(AppError::usage(format!("{e}")).into()),
            }
        }
        return Ok(KeeperOutcome::Keepers(ids));
    }
    Err(AppError::usage(format!(
        "refusing to {action} duplicate set without an explicit keeper: \
         pass --keep <path|index|id> per set (never auto-picked)"
    ))
    .into())
}

fn run_delete(cli: &Cli, args: &cleaanup::cli::DeleteArgs) -> anyhow::Result<()> {
    let cfg = Config::load(cli.config.as_deref())?;
    let path = report::resolve_report_path(args.report.as_deref(), &cfg.report_dir)
        .map_err(|e| AppError::usage(e.to_string()))?;
    let loaded = report::load_report(&path).map_err(|e| AppError::usage(e.to_string()))?;
    let selected_refs =
        quarantine::select_findings(&loaded.findings, &args.ids).map_err(AppError::usage)?;
    let selected: Vec<_> = selected_refs.iter().map(|f| (*f).clone()).collect();

    let keeper_ids = match resolve_dup_keepers(&loaded, &selected, &args.keeps, "delete")? {
        KeeperOutcome::Keepers(ids) => ids,
        KeeperOutcome::Quit => {
            println!("quit: nothing done");
            return Ok(());
        }
    };
    let candidates: Vec<_> = selected
        .into_iter()
        .filter(|f| !keeper_ids.contains(&f.id))
        .collect();
    if candidates.is_empty() {
        println!("nothing to delete (keepers only / keep-all)");
        return Ok(());
    }
    if !loaded.config.include_package_caches
        && candidates
            .iter()
            .any(|f| f.tags.iter().any(|t| t == "cache-report-only"))
    {
        return Err(AppError::refused(
            "refused: selected findings include cache-report-only items; \
             re-scan with --include-package-caches to act on caches",
        )
        .into());
    }

    let summary = delete::deletion_summary(&candidates);
    // Two confirmations: automation flags (both required if either given),
    // otherwise interactive typed DELETE + typed count.
    if args.confirm_delete.is_some() || args.confirm_count.is_some() {
        print!("{summary}");
        delete::validate_confirmations(
            args.confirm_delete.as_deref(),
            args.confirm_count,
            candidates.len(),
        )
        .map_err(AppError::usage)?;
    } else {
        let stdin = std::io::stdin();
        let mut locked = stdin.lock();
        delete::prompt_confirmations(
            &mut locked,
            &mut std::io::stdout(),
            &summary,
            candidates.len(),
        )
        .map_err(AppError::usage)?;
    }

    let qdir = cfg.quarantine_dir.clone();
    let audit_path = AuditLog::default_path();
    let outcome = delete::delete_findings(&candidates, &qdir, cli.dry_run, Some(&audit_path));
    if cli.dry_run {
        println!(
            "dry-run: would permanently delete {} item(s):",
            outcome.deleted.len()
        );
    } else {
        println!("deleted {} item(s)", outcome.deleted.len());
    }
    for p in &outcome.deleted {
        println!("{}", p.display());
    }
    if !outcome.failures.is_empty() {
        for f in &outcome.failures {
            eprintln!("refused/failed: {f}");
        }
        return Err(AppError::refused(format!(
            "{} item(s) refused or failed revalidation; see above",
            outcome.failures.len()
        ))
        .into());
    }
    Ok(())
}

fn run_quarantine(cli: &Cli, args: &ActionArgs) -> anyhow::Result<()> {
    let cfg = Config::load(cli.config.as_deref())?;
    let path = report::resolve_report_path(args.report.as_deref(), &cfg.report_dir)
        .map_err(|e| AppError::usage(e.to_string()))?;
    let loaded = report::load_report(&path).map_err(|e| AppError::usage(e.to_string()))?;
    let selected_refs =
        quarantine::select_findings(&loaded.findings, &args.ids).map_err(AppError::usage)?;
    let selected: Vec<_> = selected_refs.iter().map(|f| (*f).clone()).collect();

    let keeper_ids = match resolve_dup_keepers(&loaded, &selected, &args.keeps, "quarantine")? {
        KeeperOutcome::Keepers(ids) => ids,
        KeeperOutcome::Quit => {
            println!("quit: nothing done");
            return Ok(());
        }
    };
    let candidates: Vec<_> = selected
        .into_iter()
        .filter(|f| !keeper_ids.contains(&f.id))
        .collect();
    if candidates.is_empty() {
        println!("nothing to quarantine (keepers only / keep-all)");
        return Ok(());
    }
    if !loaded.config.include_package_caches
        && candidates
            .iter()
            .any(|f| f.tags.iter().any(|t| t == "cache-report-only"))
    {
        return Err(AppError::refused(
            "refused: selected findings include cache-report-only items;              re-scan with --include-package-caches to act on caches",
        ).into());
    }

    let qdir = args
        .quarantine_dir
        .clone()
        .unwrap_or_else(|| cfg.quarantine_dir.clone());
    let run_id = quarantine::run_id_for(std::time::SystemTime::now());
    let audit_path = AuditLog::default_path();
    let manifest = quarantine::quarantine_findings(
        &candidates,
        &qdir,
        &run_id,
        cli.dry_run,
        args.allow_cross_volume,
        Some(&audit_path),
    )
    .map_err(|e| AppError::refused(format!("{e}")))?;

    if cli.dry_run {
        println!(
            "dry-run: no files moved; planned {} move(s):",
            manifest.entries.len()
        );
    } else {
        println!(
            "quarantined {} item(s) in {}",
            manifest.entries.len(),
            qdir.join(&run_id).display()
        );
    }
    for e in &manifest.entries {
        println!("{} -> {}", e.original.display(), e.quarantined.display());
    }
    if !cli.dry_run {
        println!(
            "manifest: {}",
            qdir.join(&run_id).join("manifest.json").display()
        );
    }
    Ok(())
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
    let report = build_initial_report(&merged, &detected, cli.dry_run, cli.verbose)?;

    // Report-only: no filesystem mutation. Print canonical JSON to stdout.
    let json = serde_json::to_string_pretty(&report)?;
    println!("{json}");

    let written =
        report::write_report_file(&report, &merged.report_dir, args.report_out.as_deref())?;
    if !cli.quiet {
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
    }
    let _ = json;

    if !report.warnings.is_empty() {
        return Err(AppError::partial(format!(
            "partial scan: {} warning(s); report written to {}",
            report.warnings.len(),
            written.display()
        ))
        .into());
    }
    Ok(())
}

fn build_initial_report(
    config: &Config,
    detected: &[packages::DetectedRoot],
    dry_run: bool,
    verbose: bool,
) -> anyhow::Result<ScanReport> {
    let roots = resolve_roots(config, detected);
    let (inventory, warnings) = walk::walk_inventory_with_progress(config, detected, verbose)?;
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
