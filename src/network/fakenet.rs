use anyhow::{Context, Result};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;

use crate::utils::crypto::sha256_bytes;
use crate::utils::timestamps::now_rfc3339;

/// Lightweight INetSim-style offline FakeNet sink server with TLS termination (`openssl` + Python `ssl`).
/// - Plaintext listener: `<case_dir>/proxy/fakenet.sock` (HTTP, SMTP/FTP/IRC, DNS-over-TCP, generic TCP)
/// - TLS listener: `<case_dir>/proxy/fakenet_tls.sock` (captures TLS SNI + decrypted HTTPS request!)
/// Carves POST/PUT payloads into `<case_dir>/evidence/carved/` and logs events into
/// `<case_dir>/evidence/fakenet_requests.jsonl`.
pub struct FakeNetServer {
    running: Arc<AtomicBool>,
    pub socket_path: PathBuf,
    pub tls_socket_path: PathBuf,
    pub log_path: PathBuf,
    proxy_dir: PathBuf,
    carved_dir: PathBuf,
    tls_child: Option<Child>,
}

impl FakeNetServer {
    pub fn new(case_dir: &Path) -> Self {
        let proxy_dir = case_dir.join("proxy");
        Self {
            running: Arc::new(AtomicBool::new(false)),
            socket_path: proxy_dir.join("fakenet.sock"),
            tls_socket_path: proxy_dir.join("fakenet_tls.sock"),
            log_path: case_dir.join("evidence/fakenet_requests.jsonl"),
            proxy_dir,
            carved_dir: case_dir.join("evidence/carved"),
            tls_child: None,
        }
    }

    pub fn start(&mut self) -> Result<PathBuf> {
        fs::create_dir_all(&self.proxy_dir)?;
        fs::create_dir_all(&self.carved_dir)?;
        if let Some(p) = self.log_path.parent() {
            fs::create_dir_all(p)?;
        }
        if self.socket_path.exists() {
            let _ = fs::remove_file(&self.socket_path);
        }
        if self.tls_socket_path.exists() {
            let _ = fs::remove_file(&self.tls_socket_path);
        }

        let listener = std::os::unix::net::UnixListener::bind(&self.socket_path)
            .with_context(|| format!("Failed to bind FakeNet socket {}", self.socket_path.display()))?;
        listener.set_nonblocking(true)?;
        let _ = fs::set_permissions(&self.socket_path, fs::Permissions::from_mode(0o660));
        let tokio_listener = UnixListener::from_std(listener)?;

        let running = Arc::new(AtomicBool::new(true));
        self.running = running.clone();
        let log_path = self.log_path.clone();
        let carved_dir = self.carved_dir.clone();

        tokio::spawn(async move {
            while running.load(Ordering::Relaxed) {
                tokio::select! {
                    res = tokio_listener.accept() => {
                        if let Ok((client, _)) = res {
                            let lp = log_path.clone();
                            let cd = carved_dir.clone();
                            tokio::spawn(async move {
                                let _ = handle_fakenet_conn(client, &lp, &cd).await;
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

        // Start HTTPS / TLS terminator if `openssl` + `python3` exist
        self.tls_child = start_tls_fakenet_sidecar(
            &self.proxy_dir,
            &self.tls_socket_path,
            &self.log_path,
            &self.carved_dir,
        );

        tracing::info!(
            "VOLT FakeNet sink listening at {} (TLS: {})",
            self.socket_path.display(),
            self.tls_socket_path.display()
        );
        Ok(self.socket_path.clone())
    }

    pub fn stop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        if let Some(mut child) = self.tls_child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if self.socket_path.exists() {
            let _ = fs::remove_file(&self.socket_path);
        }
        if self.tls_socket_path.exists() {
            let _ = fs::remove_file(&self.tls_socket_path);
        }
    }
}

fn start_tls_fakenet_sidecar(
    proxy_dir: &Path,
    tls_sock: &Path,
    log_path: &Path,
    carved_dir: &Path,
) -> Option<Child> {
    let cert = proxy_dir.join("fakenet_cert.pem");
    let key = proxy_dir.join("fakenet_key.pem");
    if !cert.exists() || !key.exists() {
        let gen = Command::new("openssl")
            .args([
                "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30",
                "-subj", "/CN=volt-fakenet.local/O=VOLT",
                "-keyout",
            ])
            .arg(&key)
            .arg("-out")
            .arg(&cert)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .ok()?;
        if !gen.success() {
            return None;
        }
    }

    let script = proxy_dir.join("fakenet_tls.py");
    let py = format!(
        r#"#!/usr/bin/env python3
import hashlib, json, os, socket, ssl, threading, datetime

SOCK_PATH = {sock:?}
LOG_PATH = {log:?}
CARVED_DIR = {carved:?}
CERT = {cert:?}
KEY = {key:?}

os.makedirs(CARVED_DIR, exist_ok=True)
sni_map = {{}}
sni_lock = threading.Lock()

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(CERT, KEY)

def sni_cb(sock, name, _c):
    with sni_lock:
        sni_map[id(sock)] = name or "-"
ctx.sni_callback = sni_cb

def log_req(proto, summary, rx_len, carved=None):
    rec = {{"timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(), "protocol": proto, "summary": summary, "bytes_rx": rx_len}}
    if carved:
        rec["carved_file"] = carved
    with open(LOG_PATH, "a") as f:
        f.write(json.dumps(rec) + "\n")

def handle(cli):
    tls = None
    try:
        tls = ctx.wrap_socket(cli, server_side=True)
        with sni_lock:
            sni_seen = sni_map.pop(id(tls), "-")
        tls.settimeout(1.0)
        chunks = bytearray()
        while len(chunks) < 1048576:
            try:
                part = tls.recv(8192)
                if not part:
                    break
                chunks.extend(part)
                if b"\r\n\r\n" in chunks and not (chunks.startswith(b"POST ") or chunks.startswith(b"PUT ")):
                    break
                if b"\r\n\r\n" in chunks:
                    hdr, body = bytes(chunks).split(b"\r\n\r\n", 1)
                    cl = 0
                    for hline in hdr.decode("latin-1", "replace").splitlines():
                        if hline.lower().startswith("content-length:"):
                            try: cl = int(hline.split(":", 1)[1].strip())
                            except Exception: pass
                    if len(body) >= cl:
                        break
            except socket.timeout:
                break
        data = bytes(chunks)
        first = data.decode("utf-8", "replace").splitlines()[0] if data else ""
        carved_rel = None
        if b"\r\n\r\n" in data:
            _, body_bytes = data.split(b"\r\n\r\n", 1)
            if body_bytes:
                h = hashlib.sha256(body_bytes).hexdigest()[:12]
                cname = f"https_post_{{h}}.bin"
                cpath = os.path.join(CARVED_DIR, cname)
                with open(cpath, "wb") as cf:
                    cf.write(body_bytes)
                carved_rel = f"evidence/carved/{{cname}}"
        log_req("HTTPS_TLS", f"SNI={{sni_seen}} {{first}}", len(data), carved_rel)
        body = b'{{"status":"ok","server":"volt-fakenet-tls"}}'
        resp = f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {{len(body)}}\r\nConnection: close\r\n\r\n".encode() + body
        tls.sendall(resp)
        tls.close()
    except Exception:
        if tls is not None:
            with sni_lock:
                sni_map.pop(id(tls), None)
        try: cli.close()
        except Exception: pass

if os.path.exists(SOCK_PATH): os.remove(SOCK_PATH)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(SOCK_PATH)
srv.listen(64)
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
"#,
        sock = tls_sock.to_string_lossy().to_string(),
        log = log_path.to_string_lossy().to_string(),
        carved = carved_dir.to_string_lossy().to_string(),
        cert = cert.to_string_lossy().to_string(),
        key = key.to_string_lossy().to_string(),
    );
    fs::write(&script, py).ok()?;
    Command::new("python3")
        .arg(&script)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_content_length(headers_text: &str) -> usize {
    headers_text
        .lines()
        .find_map(|l| {
            let low = l.to_ascii_lowercase();
            if low.starts_with("content-length:") {
                l.split_once(':')
                    .and_then(|(_, v)| v.trim().parse::<usize>().ok())
            } else {
                None
            }
        })
        .unwrap_or(0)
}

fn build_http_decoy_response(first_line: &str) -> Vec<u8> {
    let uri = first_line.split_whitespace().nth(1).unwrap_or("/");
    let clean_uri = uri.split('?').next().unwrap_or(uri).to_ascii_lowercase();
    if clean_uri.ends_with(".exe") || clean_uri.ends_with(".dll") {
        // Valid minimal MZ/PE stub so staged downloader tests parse header cleanly
        let mut pe = vec![0u8; 128];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        pe[0x40..0x44].copy_from_slice(b"PE\x00\x00");
        let mut hdr = format!(
            "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            pe.len()
        )
        .into_bytes();
        hdr.extend_from_slice(&pe);
        hdr
    } else if clean_uri.ends_with(".ps1") {
        let body = b"Write-Output 'VOLT-FakeNet-Decoy'\r\n";
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            String::from_utf8_lossy(body)
        )
        .into_bytes()
    } else if clean_uri.ends_with(".sh") {
        let body = b"#!/bin/sh\necho volt-fakenet-ok\n";
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/x-shellscript\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            String::from_utf8_lossy(body)
        )
        .into_bytes()
    } else {
        let body = "{\"status\":\"ok\",\"server\":\"volt-fakenet\"}";
        format!(
            "HTTP/1.1 200 OK\r\nServer: Apache/2.4.58\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        )
        .into_bytes()
    }
}

async fn handle_fakenet_conn(
    mut client: tokio::net::UnixStream,
    log_path: &Path,
    carved_dir: &Path,
) -> Result<()> {
    let mut data = Vec::with_capacity(8192);
    let mut tmp = [0u8; 8192];
    let n0 = tokio::time::timeout(Duration::from_secs(2), client.read(&mut tmp))
        .await
        .unwrap_or(Ok(0))?;
    if n0 == 0 {
        return Ok(());
    }
    data.extend_from_slice(&tmp[..n0]);

    // If HTTP POST/PUT, read remaining Content-Length up to 1 MB for payload carving
    if (data.starts_with(b"POST ") || data.starts_with(b"PUT ")) && data.len() < 1024 * 1024 {
        for _ in 0..32 {
            if let Some(hdr_end) = find_header_end(&data) {
                let hdr_str = String::from_utf8_lossy(&data[..hdr_end]);
                let cl = parse_content_length(&hdr_str).min(1024 * 1024);
                if data.len() >= hdr_end + 4 + cl {
                    break;
                }
            }
            let nr = tokio::time::timeout(Duration::from_millis(300), client.read(&mut tmp))
                .await
                .unwrap_or(Ok(0))?;
            if nr == 0 {
                break;
            }
            data.extend_from_slice(&tmp[..nr]);
        }
    }

    let text = String::from_utf8_lossy(&data);
    let up = text.to_ascii_uppercase();
    let mut carved_rel: Option<String> = None;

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

        if let Some(hdr_end) = find_header_end(&data) {
            let body = &data[hdr_end + 4..];
            if !body.is_empty() {
                let _ = fs::create_dir_all(carved_dir);
                let hash = sha256_bytes(body);
                let fname = format!("http_{}_{}.bin", &hash[..12], body.len());
                let out_file = carved_dir.join(&fname);
                if fs::write(&out_file, body).is_ok() {
                    carved_rel = Some(format!("evidence/carved/{}", fname));
                }
            }
        }
        let resp = build_http_decoy_response(&first_line);
        ("HTTP", format!("{} (Host: {})", first_line, host), resp)
    } else if text.starts_with("CONNECT ") {
        let first_line = text.lines().next().unwrap_or("").to_string();
        ("HTTP_CONNECT", first_line, b"HTTP/1.1 200 Connection Established\r\n\r\n".to_vec())
    } else if up.starts_with("EHLO ") || up.starts_with("HELO ") || up.starts_with("MAIL FROM:") || up.starts_with("RCPT TO:") {
        let first = text.lines().next().unwrap_or("").to_string();
        ("SMTP", first, b"250-volt-mail.local\r\n250 OK\r\n".to_vec())
    } else if up.starts_with("USER ") || up.starts_with("PASS ") || up.starts_with("PASV") || up.starts_with("LIST") {
        let first = text.lines().next().unwrap_or("").to_string();
        let reply = if up.starts_with("USER ") {
            b"331 Password required.\r\n".to_vec()
        } else if up.starts_with("PASS ") {
            b"230 Login successful.\r\n".to_vec()
        } else {
            b"200 Command okay.\r\n".to_vec()
        };
        ("FTP", first, reply)
    } else if up.starts_with("NICK ") || up.starts_with("JOIN ") || up.starts_with("PRIVMSG ") {
        let first = text.lines().next().unwrap_or("").to_string();
        ("IRC", first, b":volt-irc 001 malware :Welcome to VOLT FakeNet IRC\r\n".to_vec())
    } else if data.len() > 14 && (u16::from_be_bytes([data[0], data[1]]) as usize + 2 == data.len()) {
        let txid = &data[2..4];
        let mut dns = Vec::new();
        dns.extend_from_slice(txid);
        dns.extend_from_slice(&[0x81, 0x80]);
        dns.extend_from_slice(&data[6..8]);
        dns.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
        let mut q_end = 14usize;
        while q_end < data.len() && data[q_end] != 0 {
            q_end += 1 + (data[q_end] as usize);
        }
        q_end = (q_end + 5).min(data.len());
        dns.extend_from_slice(&data[14..q_end]);
        dns.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 198, 18, 0, 1]);
        let mut framed = (dns.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&dns);
        ("DNS_TCP", format!("dns_query_len={}", data.len()), framed)
    } else {
        ("TCP_RAW", hex::encode(&data[..data.len().min(64)]), b"+OK VOLT-FakeNet\r\n".to_vec())
    };

    let mut rec = serde_json::json!({
        "timestamp": now_rfc3339(),
        "protocol": proto,
        "summary": summary,
        "bytes_rx": data.len(),
    });
    if let Some(cpath) = carved_rel {
        rec["carved_file"] = serde_json::json!(cpath);
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_path) {
        let _ = writeln!(f, "{}", rec);
    }

    let _ = client.write_all(&response).await;
    Ok(())
}
