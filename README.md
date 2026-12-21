# CleaanUp

A macOS terminal cleanup scanner written in Rust. CleaanUp finds duplicate
files, Finder-style ` copy` folders, stale files/folders, and terminal apps,
then lets you review a report before doing anything irreversible.

**Default is report-only.** Scanning never mutates the filesystem. Moving
things requires an explicit `quarantine` command (reversible), and permanent
deletion requires **two confirmations** plus fingerprint revalidation.

## Safety model

- `scan` is report-only: it walks, hashes, and writes a JSON report. Nothing
  is moved or deleted.
- Protected paths are refused by default: `/System`, `/bin`, `/sbin`, `/usr`
  (except selected `/usr/local/{bin,sbin,Cellar,Caskroom,Homebrew,opt}`),
  `/private/var/db`, `/dev`, the empty path, `/` itself, and the quarantine
  root.
- `quarantine` moves selected findings to `~/.cleaanup/quarantine/<run-id>/`
  (preserving structure) with a `manifest.json` and audit-log entries.
  `--dry-run` prints the plan and changes nothing. Cross-volume moves are
  refused by default (`--allow-cross-volume` opts in).
- `restore` puts quarantined items back from the manifest. Destination
  conflicts refuse by default; `--force` overwrites explicitly.
- `delete` is permanent and requires **both** confirmations:
  `--confirm-delete=DELETE` **and** `--confirm-count=<exact count>`
  (or interactive typed `DELETE` + typed count). There is no `--yes` bypass.
  Fingerprints (size/mtime/inode/device when recorded) are revalidated first;
  mismatches abort that item.
- Duplicate keepers are **never auto-picked**. Acting on a duplicate set
  requires `--keep <path|index|id>`; otherwise the command refuses.
- Package-manager caches/registries are `cache-report-only` by default and
  are excluded from actionable stale/quarantine/delete sets unless a scan was
  run with `--include-package-caches`.
- Exit codes: `0` success, `2` usage/config error, `3` partial scan (report
  produced, warnings recorded), `4` destructive action refused/failed safely.

## Install / build

Requires a stable Rust toolchain (see `rust-toolchain.toml`).

```sh
cargo build --release
# binary: target/release/cleaanup
cp target/release/cleaanup ~/.local/bin/
```

Quality gates (run before submitting changes):

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo check
cargo test --all-targets
cargo test --doc
cargo doc --no-deps
```

## Install / upgrade

Release assets are public.

### Install a release binary

```sh
# Download from GitHub Releases (no auth required for public assets):
curl -fsSLO https://github.com/wartyzombies/CleaanUp/releases/download/v0.2.0/cleaanup-v0.2.0-macos-aarch64
curl -fsSLO https://github.com/wartyzombies/CleaanUp/releases/download/v0.2.0/cleaanup-v0.2.0-macos-aarch64.sha256

# Or with GitHub CLI:
# gh release download v0.2.0 --repo wartyzombies/CleaanUp --pattern 'cleaanup-v0.2.0-macos-aarch64*'

chmod +x cleaanup-v0.2.0-macos-aarch64
mv cleaanup-v0.2.0-macos-aarch64 ~/.local/bin/cleaanup
~/.local/bin/cleaanup --version
```

Verify the downloaded checksum:

```sh
shasum -a 256 -c cleaanup-v0.2.0-macos-aarch64.sha256
```

### Upgrade

```sh
# Repeat with the latest tag:
GH_TOKEN=$(gh auth token) gh release download v0.2.1 --repo wartyzombies/CleaanUp \
  --pattern 'cleaanup-v0.2.1-macos-aarch64*'

mv ~/.local/bin/cleaanup ~/.local/bin/cleaanup.backup
chmod +x cleaanup-v0.2.1-macos-aarch64
mv cleaanup-v0.2.1-macos-aarch64 ~/.local/bin/cleaanup
~/.local/bin/cleaanup --version
```

To build locally instead:

```sh
git pull --ff-only origin master
cargo build --release
cp target/release/cleaanup ~/.local/bin/cleaanup
~/.local/bin/cleaanup --version
```

## Usage

```sh
# Scan (report-only). Writes ~/.cleaanup/reports/<timestamp>.json,
# prints the JSON report to stdout and a human summary to stderr.
cleaanup scan
cleaanup scan --root ~/Downloads --stale-days 90 --dry-run
cleaanup scan --stale 180d            # duration form also works
cleaanup scan --verbose               # progress on long scans

# Detected roots (package managers, bins, caches, apps)
cleaanup roots

# List/filter the latest report
cleaanup list
cleaanup list --kind duplicate_file
cleaanup list --format json --tag stale
cleaanup list --report ~/.cleaanup/reports/<file>.json --older-than-days 180

# Export latest report to a folder (report.json, findings.csv, report.txt)
cleaanup export --to ~/Desktop/cleaanup-export

# Quarantine selected findings (reversible; --dry-run simulates)
cleaanup quarantine --dry-run --id stale-3
cleaanup quarantine --id stale-3 --id copy-1
cleaanup quarantine --id dup-2 --keep 1      # keep option 1, quarantine the rest

# Restore from a quarantine run
cleaanup restore --manifest <run-id>          # or path to manifest.json / run dir
cleaanup restore --manifest <run-id> --force  # overwrite conflicts explicitly

# Permanently delete (two confirmations required)
cleaanup delete --id stale-3 --confirm-delete=DELETE --confirm-count=1
```

Duplicate sets are presented with numbered options (`1)`, `2)`, …) plus
`K) keep all / skip` and `Q) quit` in interactive flows; non-interactive runs
must pass `--keep`.

## What gets scanned

Default scope (`--profile mac-default`): home-based package roots plus
`/Applications` and `~/Applications`, specifically:

- Homebrew (`/opt/homebrew`, `/usr/local` bins/Cellar/Caskroom), MacPorts,
  Nix, Cargo/rustup, pip/pipx, npm, pnpm, yarn, bun, deno, go, gem,
  asdf/mise, conda/mamba, sdkman, composer, system/user bins, and apps.
- Bins are reportable; caches/registries/stores are `cache-report-only`.
- A *terminal app* is any regular executable file in a bin directory.
- `--profile home` scans home roots only; `--profile mac-default` scans home/apps/package roots; `--profile full-disk` opts in to walking all detected existing roots, including system-bin roots, while protected subtrees (`/System`, `/bin`, `/usr`, `/dev`, `/private/var/db`) remain refused; `/` itself is never accepted.

Detectors:

- **Duplicates:** group by size (>0) → first-8KiB prefilter → streaming
  SHA-256 (64 KiB chunks) → group by hash. Pure hardlink groups (single
  inode) are not reported as deletable duplicates. Symlinks are not followed
  by default.
- **Copy folders:** directories ending in ` copy` / ` copy N`
  (case-insensitive; `copycat` does not match), with the likely original
  sibling named when present.
- **Stale files/folders:** older than `--stale-days` (default 180) by
  `--stale-mode` (default `mtime`; also `atime`, `created`, `auto` =
  mtime→created→atime). Folder staleness uses the folder's own timestamp.
  Exactly-at-threshold counts as stale. All timestamps are recorded.

## Config

Precedence: built-in defaults < TOML config file (`--config <path>`) < CLI
flags. Example:

```toml
profile = "mac-default"
stale_days = 180
stale_mode = "mtime"
stale_folder_mode = "self"
quarantine_dir = "~/.cleaanup/quarantine"
include_package_caches = false
follow_symlinks = false
excludes = ["some/path/substring"]
include_hidden = true
report_dir = "~/.cleaanup/reports"
```

State lives under `~/.cleaanup/`: `reports/` (timestamped JSON reports),
`quarantine/<run-id>/` (moved items + `manifest.json`), and
`audit.log.jsonl` (append-only log of quarantine/restore/delete actions).

## macOS permissions

Scanning protected locations (e.g. other apps' containers, Mail, Messages,
Full Disk Access-protected folders) may fail with permission errors; those
entries are recorded as warnings and the scan continues (exit code `3`).
For a complete inventory, grant your terminal (e.g. Terminal.app / iTerm2)
**Full Disk Access** in System Settings → Privacy & Security, then re-run.
CleaanUp never prompts for elevation and never uses `sudo`.

## Performance notes

- Hashing is streaming; files are never loaded whole into memory.
- Duplicate detection is size-first, so only same-size files are hashed
  (after an 8 KiB prefilter pass).
- Default scans walk bin/app roots; cache roots are skipped unless
  `--include-package-caches` is set (they may be very large).
- `--verbose` prints progress every 1,000 entries on long scans.

See `docs/SMOKE.md` for the manual macOS smoke checklist and
`CHANGELOG.md` for release notes.
