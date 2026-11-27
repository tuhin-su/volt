use anyhow::{bail, Result};
use std::path::Path;

use crate::backend::BackendKind;

pub struct Preflight;

impl Preflight {
    /// Run backend-specific safety checks before starting a VOLT session.
    /// Does NOT require `bwrap` when launching Podman or KVM backends.
    pub fn check_safety_for_backend(case_dir: &Path, backend: &BackendKind) -> Result<()> {
        if !case_dir.exists() {
            bail!(
                "Preflight failed: Case directory {:?} does not exist",
                case_dir
            );
        }

        let test_write = case_dir.join(".preflight_test");
        if let Err(e) = std::fs::write(&test_write, b"preflight") {
            bail!("Preflight failed: Case directory is not writable: {}", e);
        }
        let _ = std::fs::remove_file(test_write);

        match backend {
            BackendKind::Sandbox => {
                let bwrap_check = std::process::Command::new("bwrap")
                    .arg("--version")
                    .output();
                match bwrap_check {
                    Ok(o) if o.status.success() => {
                        tracing::debug!("Preflight: bubblewrap binary detected");
                    }
                    _ => {
                        bail!("Preflight failed: 'bwrap' (bubblewrap) is required for sandbox backend");
                    }
                }
                if std::process::Command::new("tcpdump")
                    .arg("--version")
                    .output()
                    .is_err()
                {
                    tracing::warn!("Preflight notice: tcpdump not found; packet capture may be limited");
                }
            }
            BackendKind::Podman => {
                let podman_check = std::process::Command::new("podman")
                    .arg("--version")
                    .output();
                match podman_check {
                    Ok(o) if o.status.success() => {
                        tracing::debug!("Preflight: podman binary detected");
                    }
                    _ => {
                        bail!("Preflight failed: 'podman' binary is required for podman backend");
                    }
                }
            }
            BackendKind::Kvm => {
                let q = std::process::Command::new("qemu-system-x86_64")
                    .arg("--version")
                    .output();
                let qi = std::process::Command::new("qemu-img")
                    .arg("--version")
                    .output();
                if !q.map(|o| o.status.success()).unwrap_or(false)
                    || !qi.map(|o| o.status.success()).unwrap_or(false)
                {
                    bail!("Preflight failed: 'qemu-system-x86_64' and 'qemu-img' are required for kvm backend");
                }
            }
        }

        tracing::info!("Preflight checks passed successfully for {:?} backend", backend);
        Ok(())
    }

    /// Backwards-compatible wrapper for sandbox backend.
    pub fn check_safety(case_dir: &Path) -> Result<()> {
        Self::check_safety_for_backend(case_dir, &BackendKind::Sandbox)
    }
}
