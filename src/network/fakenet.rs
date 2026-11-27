use anyhow::{Context, Result};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;

use crate::utils::timestamps::now_rfc3339;

/// Lightweight INetSim-style offline FakeNet sink server.
/// Listens on `<case_dir>/proxy/fakenet.sock` and responds plausibly to HTTP,
/// DNS-over-TCP, SMTP/FTP banners, and arbitrary TCP beacons while logging every
/// C2/network request into `<case_dir>/evidence/fakenet_requests.jsonl`.
pub struct FakeNetServer {
    running: Arc<AtomicBool>,
    pub socket_path: PathBuf,
    pub log_path: PathBuf,
}

impl FakeNetServer {
    pub fn new(case_dir: &Path) -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            socket_path: case_dir.join("proxy/fakenet.sock"),
            log_path: case_dir.join("evidence/fakenet_requests.jsonl"),
        }
    }

    pub fn start(&mut self) -> Result<PathBuf> {
        if let Some(p) = self.socket_path.parent() {
            fs::create_dir_all(p)?;
        }
        if let Some(p) = self.log_path.parent() {
            fs::create_dir_all(p)?;
        }
        if self.socket_path.exists() {
            let _ = fs::remove_file(&self.socket_path);
        }

        let listener = std::os::unix::net::UnixListener::bind(&self.socket_path)
            .with_context(|| format!("Failed to bind FakeNet socket {}", self.socket_path.display()))?;
        listener.set_nonblocking(true)?;
        let _ = fs::set_permissions(&self.socket_path, fs::Permissions::from_mode(0o660));
        let tokio_listener = UnixListener::from_std(listener)?;

        let running = Arc::new(AtomicBool::new(true));
        self.running = running.clone();
        let log_path = self.log_path.clone();

        tokio::spawn(async move {
            while running.load(Ordering::Relaxed) {
                tokio::select! {
                    res = tokio_listener.accept() => {
                        if let Ok((client, _)) = res {
                            let lp = log_path.clone();
                            tokio::spawn(async move {
                                let _ = handle_fakenet_conn(client, &lp).await;
                            });
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(200)) => {
                        if !running.load(Ordering::Relaxed) {
                            break;
                        }
                    }
                }
            }
        });

        tracing::info!("VOLT FakeNet sink listening at {}", self.socket_path.display());
        Ok(self.socket_path.clone())
    }

    pub fn stop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        if self.socket_path.exists() {
            let _ = fs::remove_file(&self.socket_path);
        }
    }
}

async fn handle_fakenet_conn(mut client: tokio::net::UnixStream, log_path: &Path) -> Result<()> {
    let mut buf = vec![0u8; 8192];
    let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
        .await
        .unwrap_or(Ok(0))?;
    if n == 0 {
        return Ok(());
    }
    let data = &buf[..n];
    let text = String::from_utf8_lossy(data);

    let (proto, summary, response): (&str, String, Vec<u8>) = if text.starts_with("GET ")
        || text.starts_with("POST ")
        || text.starts_with("PUT ")
        || text.starts_with("HEAD ")
        || text.starts_with("OPTIONS ")
    {
        let first_line = text.lines().next().unwrap_or("").to_string();
        let host = text
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("host:"))
            .map(|l| l.split_once(':').map(|(_, v)| v.trim()).unwrap_or(""))
            .unwrap_or("-");
        let body = "{\"status\":\"ok\",\"server\":\"volt-fakenet\"}";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nServer: Apache/2.4.58\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        ("HTTP", format!("{} (Host: {})", first_line, host), resp.into_bytes())
    } else if text.starts_with("CONNECT ") {
        let first_line = text.lines().next().unwrap_or("").to_string();
        ("HTTP_CONNECT", first_line, b"HTTP/1.1 200 Connection Established\r\n\r\n".to_vec())
    } else if data.len() > 14 && (u16::from_be_bytes([data[0], data[1]]) as usize + 2 == data.len()) {
        // TCP-framed DNS query: synthesize minimal A-record reply -> 10.0.2.250
        let txid = &data[2..4];
        let mut dns = Vec::new();
        dns.extend_from_slice(txid);
        dns.extend_from_slice(&[0x81, 0x80]); // standard query response, no error
        dns.extend_from_slice(&data[6..8]);   // qdcount
        dns.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00]); // 1 answer
        let mut q_end = 14usize;
        while q_end < data.len() && data[q_end] != 0 {
            q_end += 1 + (data[q_end] as usize);
        }
        q_end = (q_end + 5).min(data.len());
        dns.extend_from_slice(&data[14..q_end]);
        // Answer pointer 0xc00c -> A IN TTL 60 -> 10.0.2.250
        dns.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 10, 0, 2, 250]);
        let mut framed = (dns.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&dns);
        ("DNS_TCP", format!("dns_query_len={}", data.len()), framed)
    } else {
        ("TCP_RAW", hex::encode(&data[..data.len().min(64)]), b"+OK VOLT-FakeNet\r\n".to_vec())
    };

    let rec = serde_json::json!({
        "timestamp": now_rfc3339(),
        "protocol": proto,
        "summary": summary,
        "bytes_rx": n,
    });
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_path) {
        let _ = writeln!(f, "{}", rec);
    }

    let _ = client.write_all(&response).await;
    Ok(())
}
