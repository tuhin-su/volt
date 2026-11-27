use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::sleep;

use crate::evidence::EvidenceVault;
use crate::utils::crypto::sha256_file;

pub struct TcpdumpManager {
    pcaps_dir: PathBuf,
    rotate_mb: u64,
    /// Optional: PID of the sandbox's bwrap process, used to enter its network namespace.
    pub sandbox_pid: Option<u32>,
}

impl TcpdumpManager {
    pub fn new<P: AsRef<Path>>(pcaps_dir: P, rotate_mb: u64) -> Self {
        Self {
            pcaps_dir: pcaps_dir.as_ref().to_path_buf(),
            rotate_mb,
            sandbox_pid: None,
        }
    }

    /// Attach this manager to a sandbox process so tcpdump captures inside the netns.
    pub fn with_sandbox_pid(mut self, pid: u32) -> Self {
        self.sandbox_pid = Some(pid);
        self
    }

    /// Spawn background tcpdump process.
    ///
    /// **FIX:** When a sandbox PID is known (proxy/isolated mode), tcpdump is entered into
    /// the sandbox's network namespace via `nsenter --net=/proc/<pid>/ns/net`.
    /// This ensures we capture actual sandbox traffic, not (empty) host traffic.
    ///
    /// In system-network mode (no sandbox_pid), tcpdump runs on the host as before.
    pub fn spawn(&self) -> Result<Child> {
        let pcap_pattern = self.pcaps_dir.join("capture_%Y%m%d_%H%M%S.pcap");
        let pcap_str = pcap_pattern.to_string_lossy().to_string();

        std::fs::create_dir_all(&self.pcaps_dir)?;

        let child = if let Some(pid) = self.sandbox_pid {
            // Capture INSIDE the sandbox network namespace (include --userns when rootless)
            let netns = format!("/proc/{}/ns/net", pid);
            let userns = format!("/proc/{}/ns/user", pid);
            tracing::info!(
                "tcpdump: entering sandbox netns via {} (sandbox PID {})",
                netns,
                pid
            );
            let mut cmd = Command::new("nsenter");
            if !nix::unistd::geteuid().is_root() && Path::new(&userns).exists() {
                cmd.arg(format!("--user={}", userns));
            }
            cmd.arg(format!("--net={}", netns))
                .arg("--")
                .arg("tcpdump")
                .arg("-i")
                .arg("any")
                .arg("-U")
                .arg("-C")
                .arg(self.rotate_mb.to_string())
                .arg("-G")
                .arg("3600")
                .arg("-w")
                .arg(&pcap_str)
                .stderr(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .spawn()
                .with_context(|| "Failed to spawn nsenter+tcpdump for sandbox netns capture")?
        } else {
            // System network mode: capture on host
            Command::new("tcpdump")
                .arg("-i")
                .arg("any")
                .arg("-U")
                .arg("-C")
                .arg(self.rotate_mb.to_string())
                .arg("-G")
                .arg("3600")
                .arg("-w")
                .arg(&pcap_str)
                .stderr(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .spawn()
                .with_context(|| "Failed to spawn background tcpdump capture process")?
        };

        std::thread::sleep(Duration::from_millis(200));
        tracing::info!(
            "Started always-on tcpdump (PID: {}) writing to {:?}",
            child.id(),
            self.pcaps_dir
        );

        Ok(child)
    }

    /// Background monitor to hash rotated PCAP files into evidence vault
    pub async fn monitor_and_hash(
        pcaps_dir: PathBuf,
        vault: Arc<EvidenceVault>,
        running: Arc<AtomicBool>,
    ) {
        let mut seen = std::collections::HashSet::new();

        while running.load(Ordering::Relaxed) {
            sleep(Duration::from_secs(5)).await;
            if let Ok(entries) = std::fs::read_dir(&pcaps_dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_file() && path.extension().map(|e| e == "pcap").unwrap_or(false) {
                        let path_str = path.to_string_lossy().to_string();
                        if !seen.contains(&path_str) {
                            if let Ok(hash) = sha256_file(&path) {
                                let _ = vault.record_event("PCAP_ROTATED", &hash);
                                seen.insert(path_str);
                                tracing::debug!("Hashed PCAP chunk {:?}", path);
                            }
                        }
                    }
                }
            }
        }

        // Final pass when session ends
        if let Ok(entries) = std::fs::read_dir(&pcaps_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() {
                    let path_str = path.to_string_lossy().to_string();
                    if !seen.contains(&path_str) {
                        if let Ok(hash) = sha256_file(&path) {
                            let _ = vault.record_event("PCAP_FINAL", &hash);
                            seen.insert(path_str);
                        }
                    }
                }
            }
        }
    }
}
