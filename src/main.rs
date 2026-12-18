mod cli;
mod config;
mod model;

use std::process::ExitCode;

use clap::Parser;

use crate::cli::{Cli, Command, ScanArgs};
use crate::config::Config;
use crate::model::{HostInfo, SCHEMA_VERSION, ScanReport, ScannedRoot, Summary};

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(2)
        }
    }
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
            print_roots(&merged);
            Ok(())
        }
        Command::List(_) => {
            anyhow::bail!("`list` is not implemented yet (planned in M4-1)")
        }
        Command::Export(_) => {
            anyhow::bail!("`export` is not implemented yet (planned in M4-2)")
        }
        Command::Quarantine(_) => {
            anyhow::bail!("`quarantine` is not implemented yet (planned in M5-1)")
        }
        Command::Restore(_) => {
            anyhow::bail!("`restore` is not implemented yet (planned in M5-2)")
        }
        Command::Delete(_) => {
            anyhow::bail!("`delete` is not implemented yet (planned in M6-1)")
        }
    }
}

fn run_scan(cli: &Cli, args: &ScanArgs) -> anyhow::Result<()> {
    let cfg = Config::load(cli.config.as_deref())?;
    let merged = cfg.merged_with_scan_args(args)?;
    let report = build_initial_report(&merged, cli.dry_run);

    // Report-only: no filesystem mutation. Print canonical JSON to stdout.
    let json = serde_json::to_string_pretty(&report)?;
    println!("{json}");

    if let Some(path) = &args.report_out {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, json.as_bytes())?;
        eprintln!("report written to {}", path.display());
    }

    Ok(())
}

fn build_initial_report(config: &Config, dry_run: bool) -> ScanReport {
    let roots = resolve_roots(config);
    ScanReport {
        schema_version: SCHEMA_VERSION,
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        generated_at: humantime::format_rfc3339(std::time::SystemTime::now()).to_string(),
        host: host_info(),
        config: config.snapshot(dry_run),
        roots,
        summary: Summary::default(),
        findings: Vec::new(),
    }
}

fn resolve_roots(config: &Config) -> Vec<ScannedRoot> {
    // M0-1 scaffold: record configured roots; M1-2 will detect package-manager roots.
    let mut roots: Vec<ScannedRoot> = config
        .roots
        .iter()
        .map(|p| ScannedRoot {
            path: p.clone(),
            kind: "configured".to_string(),
            exists: p.exists(),
            tags: vec!["configured".to_string()],
        })
        .collect();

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

fn print_roots(config: &Config) {
    let roots = resolve_roots(config);
    for root in roots {
        let exists = if root.exists { "exists" } else { "missing" };
        println!("{}\t{}\t{}", root.kind, exists, root.path.display());
    }
}

fn host_info() -> HostInfo {
    HostInfo {
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        hostname: std::env::var("HOSTNAME").ok(),
    }
}
