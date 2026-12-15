# CleaanUp

macOS terminal cleanup scanner (Rust). **Planning/scaffold stage (M0-1).**

## Safety model (intended)
- Default is report-only (no filesystem mutation).
- Dry-run/quarantine is reversible (moves to `~/.cleaanup/quarantine/<run-id>/` with manifest). Nothing permanent in dry-run.
- Permanent delete requires TWO confirmations and fingerprint revalidation.

## Current status
This repository currently contains the M0-1 CLI/config/report scaffold. Core scanning and actions are implemented in subsequent milestones.

## Usage (scaffold)
```sh
cargo run -- --help
cargo run -- scan --dry-run
```

## Config
Default config precedence: built-in defaults < config file < CLI flags.

See `/Users/jon/.opencode/plan/CleanUp-Test.md` for the full plan and confirmed decisions.
