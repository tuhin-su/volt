use anyhow::{bail, Context, Result};
use chrono::DateTime;
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::utils::crypto::sha256_bytes;
use crate::utils::timestamps::now_rfc3339;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainBlock {
    pub index: u64,
    pub timestamp: String,
    pub event_type: String,
    pub payload_hash: String,
    pub prev_hash: String,
    pub block_hash: String,
}

pub struct HashChain {
    file_path: PathBuf,
    last_block: Mutex<Option<ChainBlock>>,
}

impl HashChain {
    pub fn open_or_init<P: AsRef<Path>>(file_path: P, genesis_seed: &str) -> Result<Self> {
        use std::os::unix::io::AsRawFd;
        let path = file_path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let lock_path = PathBuf::from(format!("{}.lock", path.display()));
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(&lock_path)?;
        unsafe {
            libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX);
        }

        let mut last_block = read_last_block(&path)?;

        // If file was empty or didn't exist, create Genesis Block 0 under lock
        if last_block.is_none() {
            let timestamp = now_rfc3339();
            let genesis_hash = sha256_bytes(genesis_seed.as_bytes());
            let prev_hash = "0".repeat(64);
            let block_hash =
                sha256_bytes(format!("0:{}:{}:{}", timestamp, "GENESIS", genesis_hash).as_bytes());

            let genesis = ChainBlock {
                index: 0,
                timestamp,
                event_type: "GENESIS".to_string(),
                payload_hash: genesis_hash,
                prev_hash,
                block_hash,
            };

            let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
            let json = serde_json::to_string(&genesis)?;
            writeln!(file, "{}", json)?;
            file.sync_all()?;
            last_block = Some(genesis);
        }

        unsafe {
            libc::flock(lock_file.as_raw_fd(), libc::LOCK_UN);
        }

        Ok(Self {
            file_path: path,
            last_block: Mutex::new(last_block),
        })
    }

    /// Append a new event to the chain with cross-process file locking and monotonic timestamp enforcement.
    pub fn append(&self, event_type: &str, payload_hash: &str) -> Result<ChainBlock> {
        use std::os::unix::io::AsRawFd;

        // Serialize threads in this process first, then acquire cross-process flock
        let mut last_guard = self
            .last_block
            .lock()
            .map_err(|_| anyhow::anyhow!("HashChain mutex poisoned"))?;

        let lock_path = PathBuf::from(format!("{}.lock", self.file_path.display()));
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(&lock_path)?;
        unsafe {
            libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX);
        }

        // Re-sync tail block from disk under lock so concurrent `volt join` / `volt screenshot`
        // processes never fork or collide on block indices.
        if let Ok(Some(disk_last)) = read_last_block(&self.file_path) {
            *last_guard = Some(disk_last);
        }

        let prev = last_guard
            .as_ref()
            .context("HashChain invariant violated: genesis block missing")?;

        let index = prev.index + 1;
        let now = now_rfc3339();
        // Clamp timestamp monotonically so host clock skew backwards cannot reorder blocks
        let timestamp = clamp_monotonic_timestamp(&prev.timestamp, &now);
        let prev_hash = prev.block_hash.clone();

        let raw = format!(
            "{}:{}:{}:{}:{}",
            index, timestamp, event_type, payload_hash, prev_hash
        );
        let block_hash = sha256_bytes(raw.as_bytes());

        let new_block = ChainBlock {
            index,
            timestamp,
            event_type: event_type.to_string(),
            payload_hash: payload_hash.to_string(),
            prev_hash,
            block_hash,
        };

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.file_path)?;
        let json = serde_json::to_string(&new_block)?;
        writeln!(file, "{}", json)?;
        file.sync_all()?;

        *last_guard = Some(new_block.clone());
        unsafe {
            libc::flock(lock_file.as_raw_fd(), libc::LOCK_UN);
        }
        Ok(new_block)
    }

    /// Get current tip hash of the chain
    pub fn current_tip(&self) -> String {
        self.last_block
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|b| b.block_hash.clone()))
            .unwrap_or_default()
    }

    /// Verify an entire chain file on disk (indexes, links, hashes, and monotonic timestamps)
    pub fn verify_file<P: AsRef<Path>>(file_path: P) -> Result<u64> {
        let file = File::open(file_path)?;
        let reader = BufReader::new(file);
        let mut count = 0u64;
        let mut expected_prev_hash: Option<String> = None;
        let mut prev_ts: Option<chrono::DateTime<chrono::FixedOffset>> = None;

        for (line_idx, line) in reader.lines().enumerate() {
            let line_str = line?;
            if line_str.trim().is_empty() {
                continue;
            }
            let block: ChainBlock = serde_json::from_str(&line_str)?;

            if block.index != count {
                bail!(
                    "Chain verification failed at line {}: expected block index {} but found {}",
                    line_idx + 1,
                    count,
                    block.index
                );
            }

            if let Ok(ts) = DateTime::parse_from_rfc3339(&block.timestamp) {
                if let Some(prev) = prev_ts {
                    if ts < prev {
                        bail!(
                            "Non-monotonic timestamp detected at block {}: {} < {}",
                            block.index,
                            block.timestamp,
                            prev.to_rfc3339()
                        );
                    }
                }
                prev_ts = Some(ts);
            }

            if let Some(prev) = expected_prev_hash {
                if block.prev_hash != prev {
                    bail!(
                        "Chain verification failed at block {}: prev_hash mismatch! Found {} vs expected {}",
                        block.index,
                        block.prev_hash,
                        prev
                    );
                }
            } else if block.index == 0 {
                let expected_genesis = sha256_bytes(
                    format!("0:{}:{}:{}", block.timestamp, "GENESIS", block.payload_hash)
                        .as_bytes(),
                );
                if block.block_hash != expected_genesis {
                    bail!("Corrupted Genesis block hash at line {}", line_idx + 1);
                }
            }

            if block.index > 0 {
                let raw = format!(
                    "{}:{}:{}:{}:{}",
                    block.index,
                    block.timestamp,
                    block.event_type,
                    block.payload_hash,
                    block.prev_hash
                );
                let computed = sha256_bytes(raw.as_bytes());
                if computed != block.block_hash {
                    bail!(
                        "Tampering detected at block {}: hash mismatch! Expected {} but calculated {}",
                        block.index,
                        block.block_hash,
                        computed
                    );
                }
            }

            expected_prev_hash = Some(block.block_hash.clone());
            count += 1;
        }

        Ok(count)
    }
}

fn clamp_monotonic_timestamp(prev_rfc3339: &str, now_rfc3339: &str) -> String {
    match (
        DateTime::parse_from_rfc3339(prev_rfc3339),
        DateTime::parse_from_rfc3339(now_rfc3339),
    ) {
        (Ok(prev), Ok(now)) if now < prev => prev_rfc3339.to_string(),
        _ => now_rfc3339.to_string(),
    }
}

fn read_last_block(path: &Path) -> Result<Option<ChainBlock>> {
    if !path.exists() {
        return Ok(None);
    }
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    let mut last_line = None;
    for line in reader.lines() {
        let l = line?;
        if !l.trim().is_empty() {
            last_line = Some(l);
        }
    }
    if let Some(l) = last_line {
        let blk: ChainBlock = serde_json::from_str(&l)?;
        Ok(Some(blk))
    } else {
        Ok(None)
    }
}
