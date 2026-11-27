use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::evidence::EvidenceVault;
use crate::utils::crypto::sha256_file;
use crate::utils::timestamps::now_rfc3339;

/// A single file system change event recorded during the session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileChangeEvent {
    pub timestamp: String,
    pub event: String,       // "created" | "modified" | "deleted"
    pub path: String,        // path relative to overlay upper dir root
    pub sha256: Option<String>, // None for deleted files
    pub size_bytes: Option<u64>,
}

/// Scans the overlayfs `upper/` directory before and after the session
/// to produce a `file_changes.jsonl` evidence artifact.
///
/// **How it works:**
/// bwrap's `--bind <case_dir>/overlay/upper /root` makes the sandbox's writable
/// root correspond directly to `overlay/upper` on the host. Any file the sandbox
/// creates, modifies, or deletes appears in this directory tree.
///
/// We snapshot the directory state at session start, then diff it at session end.
pub struct FilesystemDiff {
    overlay_upper: PathBuf,
    snapshot_before: HashMap<String, FileSnapshot>,
}

#[derive(Debug, Clone)]
struct FileSnapshot {
    size: u64,
    // Cheap hash: combine mtime-ns + size to avoid full SHA for unchanged files
    mtime_ns: u128,
}

impl FilesystemDiff {
    /// Call BEFORE the sandbox session starts.
    pub fn snapshot_before(case_dir: &Path) -> Result<Self> {
        let overlay_upper = case_dir.join("overlay/upper");
        fs::create_dir_all(&overlay_upper)?;
        let snapshot = walk_dir(&overlay_upper)?;
        tracing::debug!(
            "FilesystemDiff: snapshotted {} files in overlay/upper before session",
            snapshot.len()
        );
        Ok(Self {
            overlay_upper,
            snapshot_before: snapshot,
        })
    }

    /// Call AFTER the sandbox session ends.
    /// Writes `file_changes.jsonl` into the evidence directory and records
    /// each change event into the hash chain.
    pub fn diff_and_record(
        &self,
        evidence_dir: &Path,
        vault: Arc<EvidenceVault>,
    ) -> Result<PathBuf> {
        let snapshot_after = walk_dir(&self.overlay_upper)?;

        let before_keys: HashSet<&String> = self.snapshot_before.keys().collect();
        let after_keys: HashSet<&String> = snapshot_after.keys().collect();

        let mut events: Vec<FileChangeEvent> = Vec::new();
        let ts = now_rfc3339();

        // Created files
        for path in after_keys.difference(&before_keys) {
            let full = self.overlay_upper.join(path.trim_start_matches('/'));
            let (sha256, size) = hash_file_opt(&full);
            events.push(FileChangeEvent {
                timestamp: ts.clone(),
                event: "created".to_string(),
                path: path.to_string(),
                sha256,
                size_bytes: size,
            });
        }

        // Deleted files
        for path in before_keys.difference(&after_keys) {
            events.push(FileChangeEvent {
                timestamp: ts.clone(),
                event: "deleted".to_string(),
                path: path.to_string(),
                sha256: None,
                size_bytes: None,
            });
        }

        // Modified files (same path, different mtime or size)
        for path in before_keys.intersection(&after_keys) {
            let before = &self.snapshot_before[*path];
            let after = &snapshot_after[*path];
            if before.mtime_ns != after.mtime_ns || before.size != after.size {
                let full = self.overlay_upper.join(path.trim_start_matches('/'));
                let (sha256, size) = hash_file_opt(&full);
                events.push(FileChangeEvent {
                    timestamp: ts.clone(),
                    event: "modified".to_string(),
                    path: path.to_string(),
                    sha256,
                    size_bytes: size,
                });
            }
        }

        tracing::info!(
            "FilesystemDiff: {} created, {} deleted, {} modified",
            events.iter().filter(|e| e.event == "created").count(),
            events.iter().filter(|e| e.event == "deleted").count(),
            events.iter().filter(|e| e.event == "modified").count(),
        );

        // Write evidence file
        fs::create_dir_all(evidence_dir)?;
        let out_path = evidence_dir.join("file_changes.jsonl");
        let mut file = std::io::BufWriter::new(
            fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&out_path)?,
        );
        for event in &events {
            let line = serde_json::to_string(event)?;
            writeln!(file, "{}", line)?;
        }
        file.flush()?;

        // Record summary in hash chain
        let summary = format!(
            "created:{} deleted:{} modified:{}",
            events.iter().filter(|e| e.event == "created").count(),
            events.iter().filter(|e| e.event == "deleted").count(),
            events.iter().filter(|e| e.event == "modified").count(),
        );
        let _ = vault.record_event("FILE_CHANGES", &summary);

        Ok(out_path)
    }
}

fn walk_dir(root: &Path) -> Result<HashMap<String, FileSnapshot>> {
    let mut map = HashMap::new();
    walk_dir_recursive(root, root, &mut map)?;
    Ok(map)
}

fn walk_dir_recursive(
    root: &Path,
    current: &Path,
    map: &mut HashMap<String, FileSnapshot>,
) -> Result<()> {
    if !current.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(current)?.flatten() {
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .map(|p| format!("/{}", p.to_string_lossy()))
            .unwrap_or_default();

        if path.is_symlink() || path.is_file() {
            if let Ok(meta) = fs::metadata(&path) {
                use std::os::unix::fs::MetadataExt;
                let mtime_ns = meta.mtime() as u128 * 1_000_000_000 + meta.mtime_nsec() as u128;
                map.insert(
                    rel,
                    FileSnapshot {
                        size: meta.len(),
                        mtime_ns,
                    },
                );
            }
        } else if path.is_dir() {
            walk_dir_recursive(root, &path, map)?;
        }
    }
    Ok(())
}

fn hash_file_opt(path: &Path) -> (Option<String>, Option<u64>) {
    if let Ok(meta) = fs::metadata(path) {
        let size = meta.len();
        // Only hash files <50MB to avoid blocking on huge artifacts
        if size < 50 * 1024 * 1024 {
            if let Ok(h) = sha256_file(path) {
                return (Some(h), Some(size));
            }
        }
        (None, Some(size))
    } else {
        (None, None)
    }
}
