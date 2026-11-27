use anyhow::{bail, Result};
use chrono::DateTime;
use serde::Deserialize;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;

#[derive(Debug, Deserialize)]
struct ReplayChunk {
    timestamp: String,
    direction: String,
    data_hex: String,
}

/// Replay a recorded PTY session (`terminal_stream_*.jsonl`) with original timing
/// adjusted by `speed` (e.g. `1.0` real-time, `4.0` 4x faster, `0.0` instant).
pub fn replay_terminal_stream(log_file: &Path, speed: f64) -> Result<()> {
    if !log_file.exists() {
        bail!("Terminal stream file not found: {}", log_file.display());
    }
    let file = File::open(log_file)?;
    let reader = BufReader::new(file);
    let mut stdout = io::stdout();
    let mut prev_ts: Option<chrono::DateTime<chrono::FixedOffset>> = None;

    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let Ok(chunk) = serde_json::from_str::<ReplayChunk>(&line) else {
            continue;
        };
        if chunk.direction != "stdout" {
            continue;
        }
        if speed > 0.0 {
            if let Ok(ts) = DateTime::parse_from_rfc3339(&chunk.timestamp) {
                if let Some(prev) = prev_ts {
                    let delta_ms = (ts - prev).num_milliseconds().max(0) as f64;
                    let wait_ms = (delta_ms / speed).min(2000.0);
                    if wait_ms >= 5.0 {
                        std::thread::sleep(std::time::Duration::from_millis(wait_ms as u64));
                    }
                }
                prev_ts = Some(ts);
            }
        }
        if let Ok(bytes) = hex::decode(&chunk.data_hex) {
            let _ = stdout.write_all(&bytes);
            let _ = stdout.flush();
        }
    }
    println!();
    Ok(())
}
