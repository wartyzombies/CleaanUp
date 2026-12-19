# macOS smoke checklist (manual, real machine)

Run these on a real Mac after building (`cargo build --release`). Work in a
scratch folder first; only use real targets at the end, and prefer
`quarantine` over `delete` until the end.

## 0. Build + help

- [ ] `cargo build --release` succeeds; `cleaanup --help` lists
      scan/list/export/quarantine/restore/delete/roots.
- [ ] Quality gates pass: `cargo fmt --all -- --check`,
      `cargo clippy --all-targets --all-features -- -D warnings`,
      `cargo test --all-targets`, `cargo test --doc`, `cargo doc --no-deps`.

## 1. No-mutation scan

- [ ] In a scratch dir: create `a.txt`, `b.txt` (identical), `c.txt`
      (same size, different), `foo/` and `foo copy/`, an old file
      (touch -t old date), and a symlink to `a.txt`.
- [ ] `cleaanup scan --root $SCRATCH --stale-days 0 --report-dir $SCRATCH/reports`
      exits 0, prints JSON, writes exactly one timestamped report, and
      **nothing in $SCRATCH changed** (files still present).
- [ ] `cleaanup roots` shows detected roots with kinds/tags
      (Bin vs Cache `cache-report-only`).

## 2. Detectors

- [ ] Report contains `duplicate_file` findings grouped for a/b only
      (not c, not the symlink); `copy_folder` for `foo copy`;
      `stale_file`/`stale_folder` with timestamps.
- [ ] `cleaanup list --kind copy_folder` and `--format json` filter correctly.

## 3. Export

- [ ] `cleaanup export --report <report> --to $SCRATCH/out` creates
      `report.json`, `findings.csv` (header row present), `report.txt`;
      source report unchanged.

## 4. Quarantine + restore (reversible)

- [ ] `cleaanup quarantine --dry-run --id <stale-id>` prints a plan and
      moves nothing (quarantine dir not created).
- [ ] `cleaanup quarantine --id <stale-id>` moves the file under
      `~/.cleaanup/quarantine/<run-id>/…`, writes `manifest.json`, and
      appends to `~/.cleaanup/audit.log.jsonl`.
- [ ] Duplicate set: `quarantine --id <dup-id>` without `--keep` refuses
      (exit 2). With `--keep 1` it quarantines only the non-keeper.
- [ ] `cleaanup restore --manifest <run-id>` returns items to their
      original paths with original contents.
- [ ] Conflict: recreate a file at the original path, restore refuses
      (exit 4); `--force` overwrites explicitly.

## 5. Delete confirmations (destructive — scratch files only)

- [ ] `delete --id <id>` with empty stdin refuses (exit 2), file intact.
- [ ] Only `--confirm-delete=DELETE` refuses (missing count, exit 2).
- [ ] `--confirm-delete=DELETE --confirm-count=wrong` refuses (exit 2).
- [ ] `--dry-run` with both confirmations deletes nothing.
- [ ] Both correct confirmations delete the scratch file; audit log gains
      a `delete` entry.
- [ ] Interactive: `delete --id <id>` then type `DELETE` and the count.
- [ ] Fingerprint mismatch: modify a scanned scratch file, delete aborts
      that item (exit 4), file intact.

## 6. Partial scan + permissions

- [ ] `cleaanup scan --root /nonexistent` exits 3 and still writes a report
      with a warning.
- [ ] (Optional) Grant terminal Full Disk Access, re-run default scan,
      confirm warnings decrease. Remove access afterwards if desired.

## 7. Real targets (optional, careful)

- [ ] `cleaanup scan` (default scope), review `list` output.
- [ ] Quarantine (not delete) a small, understood real candidate;
      restore it; verify.
- [ ] Only then consider `delete` with both confirmations on items you
      fully understand.
