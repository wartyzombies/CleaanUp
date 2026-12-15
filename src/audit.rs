use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEntry {
    pub timestamp: String,
    pub action: String,
    pub status: String,
    pub target: Option<String>,
    pub details: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AuditLog {
    path: PathBuf,
}

impl AuditLog {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    #[allow(dead_code)] // Public API for M5/M6 mutating actions.
    pub fn default_path() -> PathBuf {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join(".cleaanup")
                .join("audit.log.jsonl");
        }
        PathBuf::from(".cleaanup/audit.log.jsonl")
    }

    #[allow(dead_code)] // Public API for M5/M6 mutating actions.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append a single JSON line entry. Creates parent dirs as needed.
    pub fn append(&self, entry: &AuditEntry) -> Result<()> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create audit log dir {}", parent.display()))?;
        }
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .with_context(|| format!("failed to open audit log {}", self.path.display()))?;
        let line = serde_json::to_string(entry).context("failed to serialize audit entry")?;
        f.write_all(line.as_bytes())
            .and_then(|_| f.write_all(b"\n"))
            .with_context(|| format!("failed to append audit log {}", self.path.display()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_is_append_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.log.jsonl");
        let log = AuditLog::new(&path);

        log.append(&AuditEntry {
            timestamp: "2026-01-01T00:00:00Z".to_string(),
            action: "scan".to_string(),
            status: "ok".to_string(),
            target: Some("/tmp/a".to_string()),
            details: None,
        })
        .expect("append 1");
        log.append(&AuditEntry {
            timestamp: "2026-01-01T00:00:01Z".to_string(),
            action: "quarantine".to_string(),
            status: "refused".to_string(),
            target: Some("/System".to_string()),
            details: Some("protected".to_string()),
        })
        .expect("append 2");

        let content = std::fs::read_to_string(&path).expect("read");
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 2);
        let first: AuditEntry = serde_json::from_str(lines[0]).expect("json 1");
        let second: AuditEntry = serde_json::from_str(lines[1]).expect("json 2");
        assert_eq!(first.action, "scan");
        assert_eq!(second.status, "refused");
    }
}
