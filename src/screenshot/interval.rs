use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::sleep;

use crate::backend::kvm::KvmLauncher;
use crate::evidence::EvidenceVault;
use crate::screenshot::capture::ScreenshotEngine;
use crate::utils::crypto::sha256_file;

pub struct IntervalScreenshotWorker {
    engine: ScreenshotEngine,
    vault: Arc<EvidenceVault>,
    interval: Duration,
    running: Arc<AtomicBool>,
    qmp_case_dir: Option<PathBuf>,
}

impl IntervalScreenshotWorker {
    pub fn new(
        engine: ScreenshotEngine,
        vault: Arc<EvidenceVault>,
        interval_secs: u64,
        running: Arc<AtomicBool>,
    ) -> Self {
        Self {
            engine,
            vault,
            interval: Duration::from_secs(interval_secs),
            running,
            qmp_case_dir: None,
        }
    }

    pub fn with_qmp_case_dir(mut self, case_dir: PathBuf) -> Self {
        self.qmp_case_dir = Some(case_dir);
        self
    }

    pub async fn run(self) {
        tracing::info!(
            "Screenshot interval worker started (every {:?})",
            self.interval
        );
        while self.running.load(Ordering::Relaxed) {
            sleep(self.interval).await;
            if !self.running.load(Ordering::Relaxed) {
                break;
            }

            if let Some(ref cdir) = self.qmp_case_dir {
                if cdir.join("vm/qmp.sock").exists() {
                    match KvmLauncher::qmp_screendump(cdir, Some("interval")) {
                        Ok(ppm) => {
                            if let Ok(sha) = sha256_file(&ppm) {
                                let _ = self.vault.record_event("SCREENSHOT_QMP_INTERVAL", &sha);
                            }
                            continue;
                        }
                        Err(e) => {
                            tracing::debug!("QMP interval screendump skipped: {}", e);
                        }
                    }
                }
            }

            match self.engine.capture("interval", None) {
                Ok(rec) => {
                    let _ = self.vault.record_event("SCREENSHOT_INTERVAL", &rec.sha256);
                    tracing::debug!("Captured interval screenshot: {}", rec.filename);
                }
                Err(e) => {
                    tracing::warn!("Interval screenshot failed: {}", e);
                }
            }
        }
        tracing::info!("Screenshot interval worker stopped");
    }
}
