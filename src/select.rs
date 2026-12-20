use std::io::{self, BufRead, Write};

use crate::model::Finding;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeepChoice {
    /// 0-based indices into the group to keep.
    Keep(Vec<usize>),
    KeepAll,
    Quit,
}

/// Numbered options for one duplicate set, plus K/Q lines.
pub fn format_options(group: &[Finding]) -> String {
    let mut out = String::new();
    for (i, f) in group.iter().enumerate() {
        let modified = f.timestamps.modified.as_deref().unwrap_or("unknown");
        let size = f
            .size_bytes
            .map_or_else(|| "?".to_string(), |s| s.to_string());
        out.push_str(&format!(
            "{}) {} (modified: {}, size: {}, tags: {})\n",
            i + 1,
            f.path.display(),
            modified,
            size,
            f.tags.join(",")
        ));
    }
    out.push_str("K) keep all / skip\nQ) quit\n");
    out
}

/// Parse `1`, `1,3`, `k`, or `q` (case-insensitive). Never guesses.
pub fn parse_keep_selection(input: &str, count: usize) -> Result<KeepChoice, String> {
    let t = input.trim();
    if t.is_empty() {
        return Err("empty selection: enter a number, K, or Q".to_string());
    }
    match t.to_ascii_lowercase().as_str() {
        "k" => return Ok(KeepChoice::KeepAll),
        "q" => return Ok(KeepChoice::Quit),
        _ => {}
    }
    let mut idx = Vec::new();
    for part in t.split(',') {
        let part = part.trim();
        let n: usize = part
            .parse()
            .map_err(|_| format!("invalid selection '{part}': expected a number, K, or Q"))?;
        if n == 0 || n > count {
            return Err(format!("selection {n} out of range (1..={count})"));
        }
        if !idx.contains(&(n - 1)) {
            idx.push(n - 1);
        }
    }
    idx.sort_unstable();
    Ok(KeepChoice::Keep(idx))
}

/// Resolve an explicit non-interactive keep spec (1-based index, finding
/// id, or exact path) to the keeper finding. Errors when nothing matches;
/// there is deliberately no default keeper.
pub fn resolve_keep<'a>(group: &'a [Finding], spec: &str) -> Result<&'a Finding, String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err("empty --keep value".to_string());
    }
    if let Ok(n) = spec.parse::<usize>()
        && (1..=group.len()).contains(&n)
    {
        return Ok(&group[n - 1]);
    }
    if let Some(f) = group.iter().find(|f| f.id == spec) {
        return Ok(f);
    }
    if let Some(f) = group
        .iter()
        .find(|f| f.path.as_path() == std::path::Path::new(spec))
    {
        return Ok(f);
    }
    Err(format!(
        "keep target '{spec}' not found in duplicate set (use a 1-based index, finding id, or path)"
    ))
}

/// Require an explicit keep spec; `None` always errors (never guesses).
pub fn resolve_keep_required<'a>(
    group: &'a [Finding],
    spec: Option<&str>,
) -> Result<&'a Finding, String> {
    match spec {
        Some(s) => resolve_keep(group, s),
        None => Err(
            "no keep choice given: refusing to guess which duplicate to keep; \
             pass --keep <path|index|id> or choose interactively"
                .to_string(),
        ),
    }
}

/// Resolve one keeper per duplicate group from `--keep` specs. Each spec
/// is consumed by the first group it resolves in; a spec matching no
/// group is an error naming the spec, and a group with no remaining
/// spec is an error (never guesses).
pub fn resolve_keepers_for_groups(
    groups: &[Vec<Finding>],
    specs: &[String],
) -> Result<Vec<Vec<String>>, String> {
    for spec in specs {
        if !groups.iter().any(|g| resolve_keep(g, spec).is_ok()) {
            return Err(format!(
                "keep target '{spec}' not found in any selected duplicate set (use a 1-based index, finding id, or path)"
            ));
        }
    }
    let mut consumed = vec![false; specs.len()];
    let mut out = Vec::new();
    for group in groups {
        let mut found: Option<String> = None;
        for (i, spec) in specs.iter().enumerate() {
            if consumed[i] {
                continue;
            }
            if let Ok(f) = resolve_keep(group, spec) {
                found = Some(f.id.clone());
                consumed[i] = true;
                break;
            }
        }
        match found {
            Some(id) => out.push(vec![id]),
            None => {
                let first = group.first();
                return Err(format!(
                    "no --keep given for duplicate set {}{}: pass --keep <path|index|id> per set (never auto-picked)",
                    first.map_or_else(String::new, |f| f.id.clone()),
                    first.map_or_else(String::new, |f| format!(" ({})", f.path.display()))
                ));
            }
        }
    }
    Ok(out)
}

/// Findings that remain action candidates after removing keepers.
pub fn candidates_after_keep<'a>(group: &'a [Finding], keepers: &[&Finding]) -> Vec<&'a Finding> {
    group
        .iter()
        .filter(|f| !keepers.iter().any(|k| k.id == f.id))
        .collect()
}

/// Interactive prompt: print options, read lines until a valid selection
/// (max 3 attempts) or EOF (Quit).
pub fn prompt_keep_choice<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
    group: &[Finding],
) -> io::Result<KeepChoice> {
    writer.write_all(format_options(group).as_bytes())?;
    writer.write_all(b"Choose number(s) to keep, K to keep all, or Q to quit: ")?;
    writer.flush()?;
    for _ in 0..3 {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Ok(KeepChoice::Quit);
        }
        match parse_keep_selection(&line, group.len()) {
            Ok(c) => return Ok(c),
            Err(e) => {
                writer.write_all(format!("{e}\nChoose again: ").as_bytes())?;
                writer.flush()?;
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "too many invalid selections",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FindingKind, Recommendation, Timestamps};
    use std::path::PathBuf;

    fn finding(id: &str, path: &str) -> Finding {
        Finding {
            id: id.into(),
            kind: FindingKind::DuplicateFile,
            path: PathBuf::from(path),
            size_bytes: Some(3),
            timestamps: Timestamps {
                created: None,
                modified: Some("2026-01-01T00:00:00Z".into()),
                accessed: None,
            },
            reason: "dup".into(),
            tags: vec!["duplicate".into()],
            group_id: Some("dup-group-1".into()),
            recommended_action: Recommendation::ReportOnly,
            fingerprint: None,
        }
    }

    fn group() -> Vec<Finding> {
        vec![finding("dup-1", "/x/a"), finding("dup-2", "/x/b")]
    }

    #[test]
    fn parse_cases() {
        assert_eq!(parse_keep_selection("1", 2), Ok(KeepChoice::Keep(vec![0])));
        assert_eq!(
            parse_keep_selection("1,2", 2),
            Ok(KeepChoice::Keep(vec![0, 1]))
        );
        assert_eq!(parse_keep_selection("k", 2), Ok(KeepChoice::KeepAll));
        assert_eq!(parse_keep_selection("Q", 2), Ok(KeepChoice::Quit));
        assert!(parse_keep_selection("0", 2).is_err());
        assert!(parse_keep_selection("3", 2).is_err());
        assert!(parse_keep_selection("", 2).is_err());
        assert!(parse_keep_selection("x", 2).is_err());
    }

    #[test]
    fn resolve_by_index_id_path_and_none_refuses() {
        let g = group();
        assert_eq!(resolve_keep(&g, "2").unwrap().id, "dup-2");
        assert_eq!(
            resolve_keep(&g, "dup-1").unwrap().path,
            PathBuf::from("/x/a")
        );
        assert_eq!(resolve_keep(&g, "/x/b").unwrap().id, "dup-2");
        assert!(resolve_keep(&g, "nope").is_err());
        assert!(resolve_keep_required(&g, None).is_err());
    }

    #[test]
    fn keepers_scoped_per_group_and_consumed() {
        let mut g1 = group();
        let mut g2 = vec![finding("dup-3", "/x/c"), finding("dup-4", "/x/d")];
        g2.iter_mut()
            .for_each(|f| f.group_id = Some("dup-group-2".into()));
        let out =
            resolve_keepers_for_groups(&[g1.clone(), g2.clone()], &["1".into(), "dup-4".into()])
                .unwrap();
        assert_eq!(
            out,
            vec![vec!["dup-1".to_string()], vec!["dup-4".to_string()]]
        );
        // one spec cannot cover two groups
        assert!(resolve_keepers_for_groups(&[g1.clone(), g2.clone()], &["1".into()]).is_err());
        // unknown spec is named
        let err = resolve_keepers_for_groups(&[g1.clone()], &["zzz".into()]).unwrap_err();
        assert!(err.contains("zzz"), "{err}");
        let _ = &mut g1;
    }

    #[test]
    fn candidates_exclude_keepers() {
        let g = group();
        let keep = resolve_keep(&g, "1").unwrap();
        let cand = candidates_after_keep(&g, &[keep]);
        assert_eq!(cand.len(), 1);
        assert_eq!(cand[0].id, "dup-2");
    }

    #[test]
    fn interactive_simulated_input() {
        let g = group();
        let mut out: Vec<u8> = Vec::new();
        let choice = prompt_keep_choice(io::Cursor::new("x\n2\n"), &mut out, &g).unwrap();
        assert_eq!(choice, KeepChoice::Keep(vec![1]));
        assert!(String::from_utf8_lossy(&out).contains("K) keep all"));
    }

    #[test]
    fn options_numbered_with_kq() {
        let s = format_options(&group());
        assert!(s.contains("1) /x/a"));
        assert!(s.contains("2) /x/b"));
        assert!(s.contains("Q) quit"));
    }
}
