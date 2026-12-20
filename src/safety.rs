use std::path::{Component, Path, PathBuf};

use anyhow::{Result, bail};

/// Expand a leading `~` to the current user's HOME directory.
pub fn expand_tilde(path: &Path) -> PathBuf {
    let Some(s) = path.to_str() else {
        return path.to_path_buf();
    };
    if s == "~"
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home);
    }
    if let Some(rest) = s.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    path.to_path_buf()
}

/// Normalize a path lexically (no filesystem access): expands `~`, makes absolute
/// when possible, and resolves `.`/`..` components.
pub fn normalize_path(path: &Path) -> PathBuf {
    let expanded = expand_tilde(path);
    let absolute = if expanded.is_absolute() {
        expanded
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(expanded)
    };

    let mut out = PathBuf::new();
    for comp in absolute.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(Path::new("/")),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(s) => out.push(s),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    EmptyPath,
    RootPath,
    QuarantineRoot,
    ProtectedSystemPath,
}

impl DenyReason {
    pub fn message(self) -> &'static str {
        match self {
            Self::EmptyPath => "refused: empty path is not allowed",
            Self::RootPath => "refused: root path '/' is not allowed as a target",
            Self::QuarantineRoot => "refused: quarantine root cannot be selected as a target",
            Self::ProtectedSystemPath => "refused: protected system path is not allowed by default",
        }
    }
}

/// Returns a deny reason when `path` must not be used as a scan/action target.
pub fn deny_reason(path: &Path, quarantine_dir: &Path) -> Option<DenyReason> {
    if path.as_os_str().is_empty() {
        return Some(DenyReason::EmptyPath);
    }
    let normalized = normalize_path(path);
    if normalized.as_os_str() == "/" {
        return Some(DenyReason::RootPath);
    }

    let q = normalize_path(quarantine_dir);
    if normalized == q || normalized.starts_with(&q) {
        return Some(DenyReason::QuarantineRoot);
    }

    if is_protected_system_path(&normalized) {
        return Some(DenyReason::ProtectedSystemPath);
    }

    None
}

/// Validate a user-provided target path. Returns the normalized path.
pub fn validate_target_path(path: &Path, quarantine_dir: &Path) -> Result<PathBuf> {
    let normalized = normalize_path(path);
    if let Some(reason) = deny_reason(&normalized, quarantine_dir) {
        bail!("{}: {}", reason.message(), normalized.display());
    }
    Ok(normalized)
}

/// Protected system paths denied by default.
/// `/usr` is denied except carefully selected `/usr/local` subpaths.
/// Resolve symlinks in the nearest existing ancestor (lexical fallback
/// for the non-existing tail). Guards against `~/link -> /System` style
/// ancestry bypasses that purely lexical checks miss.
pub fn canonicalize_ancestor(path: &Path) -> PathBuf {
    let normalized = normalize_path(path);
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = normalized.clone();
    loop {
        if cur.symlink_metadata().is_ok() {
            match std::fs::canonicalize(&cur) {
                Ok(mut base) => {
                    for part in rest.iter().rev() {
                        base.push(part);
                    }
                    return base;
                }
                Err(_) => return normalized,
            }
        }
        match cur.file_name() {
            Some(name) => {
                rest.push(name.to_os_string());
                cur.pop();
            }
            None => return normalized,
        }
    }
}

pub fn is_protected_system_path(path: &Path) -> bool {
    let p = canonicalize_ancestor(path);
    let lower = p.to_string_lossy().to_ascii_lowercase();
    let s: &str = &lower;

    // Explicitly allowed /usr/local subpaths (package-manager bins only; conservative).
    const ALLOWED_USR_LOCAL: &[&str] = &[
        "/usr/local/bin",
        "/usr/local/sbin",
        "/usr/local/Cellar",
        "/usr/local/Caskroom",
        "/usr/local/Homebrew",
        "/usr/local/opt",
    ];
    for allowed in ALLOWED_USR_LOCAL {
        let a = allowed.to_ascii_lowercase();
        if *s == a || s.starts_with(&format!("{a}/")) {
            return false;
        }
    }

    const DENIED_PREFIXES: &[&str] = &[
        "/System",
        "/bin",
        "/sbin",
        "/usr",
        "/private/var/db",
        "/dev",
    ];
    for denied in DENIED_PREFIXES {
        let d = denied.to_ascii_lowercase();
        if *s == d || s.starts_with(&format!("{d}/")) {
            return true;
        }
    }
    false
}

/// Check whether two paths are on the same filesystem volume.
/// Returns Ok(true/false) when both paths (or their nearest existing ancestors) can be stat'ed.
pub fn same_volume(a: &Path, b: &Path) -> std::io::Result<bool> {
    let da = dev_for_existing_ancestor(a)?;
    let db = dev_for_existing_ancestor(b)?;
    Ok(da == db)
}

fn dev_for_existing_ancestor(path: &Path) -> std::io::Result<u64> {
    use std::os::unix::fs::MetadataExt;
    let mut cur = normalize_path(path);
    loop {
        if cur.exists() {
            let meta = std::fs::metadata(&cur)?;
            return Ok(meta.dev());
        }
        if !cur.pop() {
            let meta = std::fs::metadata("/")?;
            return Ok(meta.dev());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denylist_blocks_system_paths() {
        let q = Path::new("/Users/example/.cleaanup/quarantine");
        assert!(deny_reason(Path::new("/System"), q).is_some());
        assert!(deny_reason(Path::new("/bin"), q).is_some());
        assert!(deny_reason(Path::new("/sbin"), q).is_some());
        assert!(deny_reason(Path::new("/usr/bin"), q).is_some());
        assert!(deny_reason(Path::new("/private/var/db"), q).is_some());
        assert!(deny_reason(Path::new("/dev"), q).is_some());
    }

    #[test]
    fn denylist_allows_selected_usr_local_subpaths() {
        let q = Path::new("/Users/example/.cleaanup/quarantine");
        assert!(deny_reason(Path::new("/usr/local/bin"), q).is_none());
        assert!(deny_reason(Path::new("/usr/local/Homebrew"), q).is_none());
        // but /usr/local itself is denied by /usr prefix
        assert!(deny_reason(Path::new("/usr/local"), q).is_some());
    }

    #[test]
    fn denies_empty_root_and_quarantine_root() {
        let q = Path::new("/tmp/q");
        assert_eq!(deny_reason(Path::new(""), q), Some(DenyReason::EmptyPath));
        assert_eq!(deny_reason(Path::new("/"), q), Some(DenyReason::RootPath));
        assert_eq!(
            deny_reason(Path::new("/tmp/q"), q),
            Some(DenyReason::QuarantineRoot)
        );
    }

    #[test]
    fn denylist_blocks_case_variants() {
        let q = Path::new("/Users/example/.cleaanup/quarantine");
        assert!(deny_reason(Path::new("/SYSTEM"), q).is_some());
        assert!(deny_reason(Path::new("/SyStEm/Library"), q).is_some());
        assert!(deny_reason(Path::new("/USR/BIN"), q).is_some());
        assert!(deny_reason(Path::new("/usr/local/bin"), q).is_none());
    }

    #[test]
    fn denylist_blocks_symlinked_ancestor() {
        #[cfg(unix)]
        {
            let dir = tempfile::tempdir().expect("tempdir");
            let link = dir.path().join("link");
            std::os::unix::fs::symlink("/System", &link).expect("symlink");
            let q = dir.path().join("q");
            assert!(
                deny_reason(&link, &q).is_some(),
                "symlink to /System must be denied"
            );
        }
    }

    #[test]
    fn denies_quarantine_subtree() {
        let q = Path::new("/tmp/q");
        assert_eq!(
            deny_reason(Path::new("/tmp/q/run1/file"), q),
            Some(DenyReason::QuarantineRoot)
        );
    }

    #[test]
    fn normalize_and_tilde_expand() {
        let home = std::env::var("HOME").expect("HOME");
        let p = normalize_path(Path::new("~/foo/../bar"));
        assert_eq!(p, PathBuf::from(home).join("bar"));
    }

    #[test]
    fn same_volume_for_tmp_paths() {
        let dir = tempfile::tempdir().expect("tempdir");
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        std::fs::write(&a, "x").unwrap();
        std::fs::write(&b, "y").unwrap();
        assert!(same_volume(&a, &b).expect("same volume"));
    }
}
