use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use crate::cli::Profile;

/// A detected scan root with its package-manager/source and classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedRoot {
    pub path: PathBuf,
    pub manager: String,
    pub kind: RootKind,
}

/// Classification of a detected root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootKind {
    /// Executables/bundles here are actionable candidates (bins, apps).
    Bin,
    /// Caches, registries, stores: report-only by default.
    Cache,
    /// Application bundles (scanned as apps/bundles).
    App,
    /// System bin directories (reportable, but still denylist-guarded when scanned).
    SystemBin,
}

impl RootKind {
    pub fn is_report_only(self) -> bool {
        matches!(self, Self::Cache)
    }
}

impl DetectedRoot {
    pub fn classification_tag(&self) -> Option<&'static str> {
        if self.kind.is_report_only() {
            Some("cache-report-only")
        } else {
            None
        }
    }
}

/// Detect package-manager / system / app roots for the given profile.
///
/// Only roots that exist on disk are returned. Home-relative entries use the
/// current `HOME` env var so tests can point `HOME` at a temp dir.
pub fn detect_roots(profile: Profile) -> Vec<DetectedRoot> {
    let home = env::var("HOME").ok().map(PathBuf::from);
    let user = env::var("USER").unwrap_or_default();
    detect_roots_with_home(profile, home, user)
}

/// Like `detect_roots` with an explicit home/user (used by tests to avoid
/// mutating process-global env vars).
pub fn detect_roots_with_home(
    profile: Profile,
    home: Option<PathBuf>,
    user: String,
) -> Vec<DetectedRoot> {
    let mut roots: Vec<DetectedRoot> = Vec::new();

    let push = |roots: &mut Vec<DetectedRoot>, path: PathBuf, manager: &str, kind: RootKind| {
        if path.as_os_str().is_empty() {
            return;
        }
        if path.exists() || path.symlink_metadata().is_ok() {
            roots.push(DetectedRoot {
                path,
                manager: manager.to_string(),
                kind,
            });
        }
    };

    // ---- Homebrew ----
    for (manager, paths) in [(
        "homebrew",
        vec![
            "/opt/homebrew/bin",
            "/opt/homebrew/Cellar",
            "/opt/homebrew/Caskroom",
            "/usr/local/bin",
            "/usr/local/Cellar",
            "/usr/local/Caskroom",
        ],
    )] {
        for p in paths {
            push(
                &mut roots,
                PathBuf::from(p),
                manager,
                if p.ends_with("bin") {
                    RootKind::Bin
                } else {
                    RootKind::Cache
                },
            );
        }
    }
    if let Some(h) = &home {
        push(
            &mut roots,
            h.join(".config/yarn/global"),
            "yarn",
            RootKind::Cache,
        );
    }

    // ---- MacPorts ----
    for (p, kind) in [
        ("/opt/local/bin", RootKind::Bin),
        ("/opt/local/lib", RootKind::Cache),
    ] {
        push(&mut roots, PathBuf::from(p), "macports", kind);
    }

    // ---- Nix ----
    for (p, kind) in [
        ("/nix/store", RootKind::Cache),
        ("/nix/var", RootKind::Cache),
        ("/etc/profiles/per-user", RootKind::Cache), // per-user dir itself; bin child handled below
    ] {
        push(&mut roots, PathBuf::from(p), "nix", kind);
    }
    if let Some(h) = &home {
        push(&mut roots, h.join(".nix-profile/bin"), "nix", RootKind::Bin);
    }
    if !user.is_empty() {
        push(
            &mut roots,
            PathBuf::from("/etc/profiles/per-user/")
                .join(&user)
                .join("bin"),
            "nix",
            RootKind::Bin,
        );
    }

    // ---- Cargo / rustup ----
    if let Some(h) = &home {
        push(&mut roots, h.join(".cargo/bin"), "cargo", RootKind::Bin);
        push(
            &mut roots,
            h.join(".cargo/registry"),
            "cargo",
            RootKind::Cache,
        );
        push(&mut roots, h.join(".cargo/git"), "cargo", RootKind::Cache);
        push(&mut roots, h.join(".rustup"), "rustup", RootKind::Cache);
    }

    // ---- pip / pipx ----
    if let Some(h) = &home {
        push(&mut roots, h.join(".local/bin"), "pip", RootKind::Bin);
        push(&mut roots, h.join(".local/pipx"), "pipx", RootKind::Cache);
        // ~/Library/Python/*/bin (glob over Library/Python)
        let lib = h.join("Library").join("Python");
        if let Ok(entries) = fs::read_dir(&lib) {
            for e in entries.flatten() {
                let p = e.path().join("bin");
                push(&mut roots, p, "pip", RootKind::Bin);
            }
        }
    }

    // ---- npm ----
    push(
        &mut roots,
        PathBuf::from("/usr/local/lib/node_modules"),
        "npm",
        RootKind::Cache,
    );

    // ---- pnpm ----
    if let Some(h) = &home {
        push(&mut roots, h.join("Library/pnpm"), "pnpm", RootKind::Cache);
        push(
            &mut roots,
            h.join(".local/share/pnpm"),
            "pnpm",
            RootKind::Cache,
        );
    }

    // ---- yarn ----
    if let Some(h) = &home {
        push(&mut roots, h.join(".yarn/bin"), "yarn", RootKind::Bin);
    }

    // ---- bun ----
    if let Some(h) = &home {
        push(&mut roots, h.join(".bun/bin"), "bun", RootKind::Bin);
        push(&mut roots, h.join(".bun/install"), "bun", RootKind::Cache);
    }

    // ---- deno ----
    if let Some(h) = &home {
        push(&mut roots, h.join(".deno/bin"), "deno", RootKind::Bin);
    }

    // ---- go ----
    if let Some(h) = &home {
        push(&mut roots, h.join("go/bin"), "go", RootKind::Bin);
        push(&mut roots, h.join("go/pkg/mod"), "go", RootKind::Cache);
    }

    // ---- gem ----
    if let Some(h) = &home {
        let lib = h.join(".gem").join("ruby");
        if let Ok(entries) = fs::read_dir(&lib) {
            for e in entries.flatten() {
                let p = e.path().join("bin");
                push(&mut roots, p, "gem", RootKind::Bin);
            }
        }
    }

    // ---- asdf / mise ----
    if let Some(h) = &home {
        push(&mut roots, h.join(".asdf/shims"), "asdf", RootKind::Bin);
        push(
            &mut roots,
            h.join(".asdf/installs"),
            "asdf",
            RootKind::Cache,
        );
        push(
            &mut roots,
            h.join(".local/share/mise"),
            "mise",
            RootKind::Cache,
        );
    }

    // ---- conda / mamba ----
    if let Some(h) = &home {
        for env_name in ["miniconda3", "anaconda3", "miniforge3", "mambaforge"] {
            push(&mut roots, h.join(env_name), "conda", RootKind::Cache);
        }
    }

    // ---- sdkman ----
    if let Some(h) = &home {
        push(
            &mut roots,
            h.join(".sdkman/candidates"),
            "sdkman",
            RootKind::Cache,
        );
    }

    // ---- composer ----
    if let Some(h) = &home {
        push(
            &mut roots,
            h.join(".composer/vendor/bin"),
            "composer",
            RootKind::Bin,
        );
    }

    // ---- system / user bins ----
    for (p, kind) in [
        ("/usr/bin", RootKind::SystemBin),
        ("/bin", RootKind::SystemBin),
        ("/usr/sbin", RootKind::SystemBin),
        ("/sbin", RootKind::SystemBin),
    ] {
        push(&mut roots, PathBuf::from(p), "system", kind);
    }
    if let Some(h) = &home {
        push(&mut roots, h.join(".local/bin"), "system", RootKind::Bin);
        push(&mut roots, h.join("bin"), "system", RootKind::Bin);
    }

    // ---- /usr/local/bin also a system bin (allowed by denylist) ----
    push(
        &mut roots,
        PathBuf::from("/usr/local/bin"),
        "system",
        RootKind::SystemBin,
    );

    // ---- Apps ----
    if let Some(h) = &home {
        push(&mut roots, h.join("Applications"), "apps", RootKind::App);
    }
    push(
        &mut roots,
        PathBuf::from("/Applications"),
        "apps",
        RootKind::App,
    );

    // Deduplicate by path, keep first classification.
    let mut seen = std::collections::HashSet::new();
    roots.retain(|r| seen.insert(r.path.clone()));

    // Profile semantics:
    // - Home: only roots under $HOME.
    // - MacDefault: detected roots (home + apps + package managers).
    // - FullDisk: every detected root, including system-bin roots where
    //   they exist. `/` itself is never added and remains refused.
    match profile {
        Profile::Home => {
            if let Some(h) = &home {
                roots.retain(|r| r.path.starts_with(h));
            }
        }
        Profile::MacDefault => {
            // SystemBin roots are available in detector output but are never
            // walked by the default walker; they remain in roots reporting.
        }
        Profile::FullDisk => {
            // All detected roots are retained for roots reporting and explicit
            // full-disk walking below; protected subtrees are still pruned.
        }
    }

    // Sort by manager then path for stable output.
    roots.sort_by(|a, b| a.manager.cmp(&b.manager).then(a.path.cmp(&b.path)));
    roots
}

fn best_root<'a>(roots: &'a [DetectedRoot], path: &'a Path) -> Option<&'a DetectedRoot> {
    let mut best: Option<(&DetectedRoot, usize)> = None;
    for r in roots {
        if is_under(path, &r.path) {
            let depth = r.path.components().count();
            match best {
                None => best = Some((r, depth)),
                Some((_, d)) if depth > d => best = Some((r, depth)),
                _ => {}
            }
        }
    }
    best.map(|(r, _)| r)
}

/// Return the longest package-manager/source match for `path`, if any.
pub fn root_source<'a>(roots: &'a [DetectedRoot], path: &'a Path) -> Option<&'a str> {
    best_root(roots, path).map(|r| r.manager.as_str())
}

/// Return the RootKind for `path` based on detected roots.
pub fn root_kind(roots: &[DetectedRoot], path: &Path) -> Option<RootKind> {
    best_root(roots, path).map(|r| r.kind)
}

fn is_under(path: &Path, root: &Path) -> bool {
    if path == root {
        return true;
    }
    let mut pc = path.components();
    let mut rc = root.components();
    loop {
        match (pc.next(), rc.next()) {
            (None, None) => return true,
            (None, Some(_)) => return false, // path is an ancestor of root, not under it
            (Some(a), Some(b)) if a == b => {}
            (Some(_), None) => return true, // root exhausted, path longer -> under root
            _ => return false,
        }
    }
}

/// Terminal-app candidate: a regular executable file under a bin-like
/// directory component (`bin`/`sbin`/`shims`).
pub fn is_terminal_app_candidate(path: &Path, meta: &fs::Metadata) -> bool {
    if !meta.file_type().is_file() {
        return false;
    }
    let in_bin = path.components().any(|c| {
        matches!(
            c.as_os_str().to_string_lossy().as_ref(),
            "bin" | "sbin" | "shims"
        )
    });
    if !in_bin {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn make_home_layout(dir: &Path) {
        fs::create_dir_all(dir.join(".cargo/bin")).unwrap();
        fs::create_dir_all(dir.join(".cargo/registry")).unwrap();
        fs::create_dir_all(dir.join(".local/bin")).unwrap();
        fs::create_dir_all(dir.join(".config/yarn/global")).unwrap();
        fs::create_dir_all(dir.join("bin")).unwrap();
        fs::create_dir_all(dir.join("Applications")).unwrap();
        fs::create_dir_all(dir.join(".nix-profile/bin")).unwrap();
        fs::create_dir_all(dir.join(".bun/bin")).unwrap();
        fs::create_dir_all(dir.join(".bun/install")).unwrap();
        fs::create_dir_all(dir.join(".deno/bin")).unwrap();
        fs::create_dir_all(dir.join("go/bin")).unwrap();
        fs::create_dir_all(dir.join("go/pkg/mod")).unwrap();
        fs::create_dir_all(dir.join(".gem/ruby/3.0.0")).unwrap();
        fs::create_dir_all(dir.join(".asdf/shims")).unwrap();
        fs::create_dir_all(dir.join(".asdf/installs")).unwrap();
        fs::create_dir_all(dir.join(".local/share/mise")).unwrap();
        fs::create_dir_all(dir.join(".sdkman/candidates")).unwrap();
        fs::create_dir_all(dir.join(".composer/vendor/bin")).unwrap();
        fs::create_dir_all(dir.join(".local/pipx")).unwrap();
        fs::create_dir_all(dir.join("Library/Python/3.11")).unwrap();
        fs::create_dir_all(dir.join("Library/Python/3.11/bin")).unwrap();
        fs::create_dir_all(dir.join("Library/pnpm")).unwrap();
        fs::create_dir_all(dir.join(".local/share/pnpm")).unwrap();
    }

    #[test]
    fn detect_roots_only_returns_existing() {
        let tmp = tempfile::tempdir().expect("tempdir");
        make_home_layout(tmp.path());

        let roots = detect_roots_with_home(
            Profile::MacDefault,
            Some(tmp.path().to_path_buf()),
            String::new(),
        );
        let paths: Vec<String> = roots
            .iter()
            .map(|r| r.path.to_string_lossy().to_string())
            .collect();
        assert!(paths.iter().any(|p| p.ends_with(".cargo/bin")));
        assert!(paths.iter().any(|p| p.ends_with(".cargo/registry")));
        // /nix/store does not exist in test env -> not reported
        assert!(!paths.iter().any(|p| p == "/nix/store"));
    }

    #[test]
    fn caches_are_report_only() {
        let tmp = tempfile::tempdir().expect("tempdir");
        make_home_layout(tmp.path());

        let roots = detect_roots_with_home(
            Profile::MacDefault,
            Some(tmp.path().to_path_buf()),
            String::new(),
        );
        let reg = roots
            .iter()
            .find(|r| r.path.ends_with(".cargo/registry"))
            .expect("cargo registry detected");
        assert_eq!(reg.kind, RootKind::Cache);
        assert!(reg.kind.is_report_only());

        let bin = roots
            .iter()
            .find(|r| r.path.ends_with(".cargo/bin"))
            .expect("cargo bin detected");
        assert_eq!(bin.kind, RootKind::Bin);
        assert!(!bin.kind.is_report_only());
    }

    #[test]
    fn terminal_app_candidate_executable_only() {
        let tmp = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(tmp.path().join("bin")).unwrap();
        let exe = tmp.path().join("bin/tool");
        fs::write(&exe, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
            let meta = fs::metadata(&exe).unwrap();
            assert!(is_terminal_app_candidate(&exe, &meta));

            fs::set_permissions(&exe, fs::Permissions::from_mode(0o644)).unwrap();
            let meta = fs::metadata(&exe).unwrap();
            assert!(!is_terminal_app_candidate(&exe, &meta));
        }
        #[cfg(not(unix))]
        {
            let meta = fs::metadata(&exe).unwrap();
            assert!(is_terminal_app_candidate(&exe, &meta));
        }
    }

    #[test]
    fn ancestor_of_root_is_not_under_it() {
        let tmp = tempfile::tempdir().expect("tempdir");
        make_home_layout(tmp.path());
        let roots = detect_roots_with_home(
            Profile::MacDefault,
            Some(tmp.path().to_path_buf()),
            String::new(),
        );
        // $HOME itself is an ancestor of ~/.cargo/registry, not under any root.
        assert_eq!(root_source(&roots, tmp.path()), None);
        let cargo_dir = tmp.path().join(".cargo");
        assert_eq!(root_source(&roots, &cargo_dir), None);
        assert_eq!(root_kind(&roots, &cargo_dir), None);
        // descendants still match
        assert_eq!(
            root_kind(&roots, &tmp.path().join(".cargo/registry/x")),
            Some(RootKind::Cache)
        );
    }

    #[test]
    fn home_profile_keeps_only_home_roots() {
        let tmp = tempfile::tempdir().expect("tempdir");
        make_home_layout(tmp.path());
        let home = Some(tmp.path().to_path_buf());
        let home_roots = detect_roots_with_home(Profile::Home, home.clone(), String::new());
        assert!(home_roots.iter().all(|r| r.path.starts_with(tmp.path())));
        assert!(home_roots.iter().any(|r| r.path.ends_with(".cargo/bin")));
        let mac_roots = detect_roots_with_home(Profile::MacDefault, home, String::new());
        assert!(mac_roots.len() >= home_roots.len());
    }

    #[test]
    fn root_source_longest_match_wins() {
        let tmp = tempfile::tempdir().expect("tempdir");
        make_home_layout(tmp.path());
        let roots = detect_roots_with_home(
            Profile::MacDefault,
            Some(tmp.path().to_path_buf()),
            String::new(),
        );

        let under = tmp.path().join(".cargo/bin/cleaanup");
        assert_eq!(root_source(&roots, &under), Some("cargo"));

        let sys = PathBuf::from("/bin/ls");
        assert_eq!(root_source(&roots, &sys), Some("system"));
    }
}
