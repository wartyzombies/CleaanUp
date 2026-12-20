# Changelog

All notable changes to CleaanUp are documented here. This project follows
the milestones in the plan (M0–M7).

## [0.2.0] — 2026-12-20 — M0–M7 complete + review fixes

### Safety contract (M0)
- CLI scaffold with config precedence (defaults < TOML < CLI flags) and a
  versioned JSON report model.
- Protected-path denylist, path normalization, exit codes
  (0/2/3/4), structured stderr logging, append-only audit log API.
- Workspace gates: `cargo fmt --check`, `clippy -D warnings`, tests, docs.

### Scanning (M1)
- Filesystem walker (`walkdir`) with metadata capture, no symlink following
  by default, excludes/--max-depth/hidden handling, warning records.
- Package-manager root detection (Homebrew, MacPorts, Nix, Cargo, pip/pipx,
  npm, pnpm, yarn, bun, deno, go, gem, asdf/mise, conda, sdkman, composer,
  system bins, Applications) with Bin/Cache/App classification.
- `roots` command; inventory tagged `package-manager:<name>`,
  `terminal-app`, `cache-report-only`.

### Detectors (M2–M3)
- Copy-folder detector (` copy` / ` copy N`, no substring false positives).
- Stale detector: configurable threshold (`--stale-days`/`--stale`), mtime
  default, atime/created/auto modes, folder-self timestamps, fixed-clock
  tests, cache exclusion by default.
- Duplicate detector: size → 8KiB prefilter → streaming SHA-256, hardlink
  safety, deterministic groups, reclaimable bytes.
- Duplicate keep-choice: numbered options, `K`/`Q`, non-interactive
  `--keep <path|index|id>`; never auto-picks a keeper.

### Reporting (M4)
- Timestamped JSON reports in `~/.cleaanup/reports/` + human summary.
- `list` with kind/tag/root/contains/min-size/older-than-days filters and
  table/json/csv output.
- `export` to a folder: `report.json`, `findings.csv`, `report.txt`.

### Actions (M5–M6)
- `quarantine`: move to `~/.cleaanup/quarantine/<run-id>/` with
  `manifest.json` + audit entries; `--dry-run` simulates; cross-volume
  refused by default; collision suffixes.
- `restore`: from manifest/run-id with integrity and conflict checks;
  `--force` overwrites explicitly; audit entries.
- `delete`: permanent removal behind two confirmations
  (`--confirm-delete=DELETE` + `--confirm-count=<exact>`, or interactive
  typed confirmations), fingerprint revalidation, denylist guards, audit.

### Hardening (M7)
- Partial scans (report with warnings) exit `3`.
- `--verbose` progress output for long scans.
- README, macOS smoke checklist (`docs/SMOKE.md`), and this changelog.
