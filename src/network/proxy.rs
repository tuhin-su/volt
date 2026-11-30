use anyhow::{bail, Context, Result};
use std::fs;
use std::net::{TcpStream as StdTcpStream, ToSocketAddrs};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixListener};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyConfig {
    pub scheme: String,
    pub auth: Option<String>,
    pub host: String,
    pub port: u16,
    pub raw: String,
}

impl ProxyConfig {
    /// Parse a proxy string.
    /// Returns `Ok(None)` for `"none"`, `""`, `"system"`, or `"direct"`.
    /// Accepts `<scheme>://[user:pass@]<host>:<port>` or `<host>:<port>`.
    pub fn parse(input: &str) -> Result<Option<Self>> {
        let trimmed = input.trim();
        let lower = trimmed.to_lowercase();
        if trimmed.is_empty() || lower == "none" || lower == "system" || lower == "direct" {
            return Ok(None);
        }

        let (scheme, rest) = if let Some((s, r)) = trimmed.split_once("://") {
            let s_lower = s.to_lowercase();
            match s_lower.as_str() {
                "http" | "https" | "socks4" | "socks4a" | "socks5" | "socks5h" => (s_lower, r),
                _ => bail!(
                    "Unsupported proxy scheme '{}'. Supported schemes: socks5h, socks5, socks4, socks4a, http, https",
                    s
                ),
            }
        } else {
            ("socks5h".to_string(), trimmed)
        };

        let rest = rest.trim_end_matches('/');
        if rest.is_empty() {
            bail!("Invalid proxy '{}': missing host and port", input);
        }

        let (auth, host_port) = if let Some((a, hp)) = rest.rsplit_once('@') {
            if a.is_empty() {
                (None, hp)
            } else {
                (Some(a.to_string()), hp)
            }
        } else {
            (None, rest)
        };

        let (host, port_str) = if host_port.starts_with('[') {
            let Some((h, p)) = host_port.rsplit_once("]:") else {
                bail!("Invalid IPv6 proxy address '{}': expected [host]:port", input);
            };
            let h = h.trim_start_matches('[');
            (h, p)
        } else {
            let Some((h, p)) = host_port.rsplit_once(':') else {
                bail!("Invalid proxy '{}': expected host:port", input);
            };
            (h, p)
        };

        if host.is_empty() {
            bail!("Invalid proxy '{}': empty host", input);
        }

        let port: u16 = port_str
            .parse()
            .with_context(|| format!("Invalid proxy port in '{}'", input))?;
        if port == 0 {
            bail!("Invalid proxy '{}': port cannot be 0", input);
        }

        Ok(Some(Self {
            scheme,
            auth,
            host: host.to_string(),
            port,
            raw: trimmed.to_string(),
        }))
    }

    /// Port bound on 127.0.0.1 inside the isolated sandbox namespace.
    pub fn local_port(&self) -> u16 {
        if self.port >= 1024 {
            self.port
        } else {
            18080
        }
    }

    /// Proxy URL exposed inside the isolated sandbox namespace pointing to the local bridge.
    pub fn local_proxy_url(&self) -> String {
        let port = self.local_port();
        if let Some(ref auth) = self.auth {
            format!("{}://{}@127.0.0.1:{}", self.scheme, auth, port)
        } else {
            format!("{}://127.0.0.1:{}", self.scheme, port)
        }
    }

    /// Upstream TCP address (`host:port`) on the host side.
    pub fn upstream_addr(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Whether this is a SOCKS5/SOCKS5H proxy.
    pub fn is_socks5(&self) -> bool {
        matches!(self.scheme.as_str(), "socks5" | "socks5h")
    }

    /// Whether this is a SOCKS4/SOCKS4A proxy.
    pub fn is_socks4(&self) -> bool {
        matches!(self.scheme.as_str(), "socks4" | "socks4a")
    }
}

pub struct ProxyManager {
    pub config: ProxyConfig,
    bridge_running: Arc<AtomicBool>,
    pub socket_path: PathBuf,
    pub conn_log_path: Option<PathBuf>,
}

impl ProxyManager {
    pub fn new(case_dir: &Path, config: ProxyConfig) -> Self {
        let proxy_dir = case_dir.join("proxy");
        let _ = fs::create_dir_all(&proxy_dir);
        let socket_path = proxy_dir.join("proxy.sock");
        let evidence_dir = case_dir.join("evidence");
        let conn_log_path = if evidence_dir.exists() {
            Some(evidence_dir.join("proxy_connections.jsonl"))
        } else {
            None
        };

        Self {
            config,
            bridge_running: Arc::new(AtomicBool::new(false)),
            socket_path,
            conn_log_path,
        }
    }

    pub fn with_conn_log(mut self, path: PathBuf) -> Self {
        self.conn_log_path = Some(path);
        self
    }

    /// Check whether the upstream proxy is currently accepting TCP connections on the host.
    pub fn is_upstream_reachable(&self) -> bool {
        let addr_str = self.config.upstream_addr();
        let Ok(addrs) = addr_str.to_socket_addrs() else {
            return false;
        };
        for addr in addrs {
            if StdTcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_ok() {
                return true;
            }
        }
        false
    }

    /// Start the host-side Unix-socket proxy bridge.
    ///
    /// Protocol-aware dispatching per incoming connection:
    /// - If the client starts with a SOCKS5 greeting (`0x05`) and the upstream proxy is
    ///   non-SOCKS5 (`http`, `https`, `socks4`, `socks4a`) or requires credential injection
    ///   (`user:pass`), VOLT completes the SOCKS5 handshake locally and translates/authenticates
    ///   the tunnel to the upstream proxy protocol.
    /// - Otherwise (HTTP proxy requests, SOCKS4 clients, no-auth SOCKS5 clients talking to a
    ///   SOCKS5 upstream, or raw streams), bytes are forwarded transparently after replaying
    ///   the inspected initial byte.
    pub fn start_bridge(&mut self) -> Result<PathBuf> {
        if let Some(parent) = self.socket_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let sock_path = self.socket_path.clone();
        if sock_path.exists() {
            let _ = fs::remove_file(&sock_path);
        }

        let listener = std::os::unix::net::UnixListener::bind(&sock_path)
            .with_context(|| format!("Failed to bind proxy Unix socket at {}", sock_path.display()))?;
        listener.set_nonblocking(true)?;
        // Owner-only read/write when running as same user, 0666 allows mapped userns access
        let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o660));

        let tokio_listener = UnixListener::from_std(listener)?;
        let upstream_host = self.config.host.clone();
        let upstream_port = self.config.port;
        let upstream_auth = self.config.auth.clone();
        let scheme = self.config.scheme.clone();
        let conn_log = self.conn_log_path.clone();
        let running = Arc::new(AtomicBool::new(true));
        self.bridge_running = running.clone();

        tokio::spawn(async move {
            while running.load(Ordering::Relaxed) {
                tokio::select! {
                    accept_res = tokio_listener.accept() => {
                        match accept_res {
                            Ok((client, _)) => {
                                let host = upstream_host.clone();
                                let auth = upstream_auth.clone();
                                let sc = scheme.clone();
                                let clog = conn_log.clone();
                                tokio::spawn(async move {
                                    if let Err(e) = handle_client(client, &host, upstream_port, auth.as_deref(), &sc, clog.as_deref()).await {
                                        tracing::debug!("Proxy bridge client error: {}", e);
                                    }
                                });
                            }
                            Err(e) => {
                                tracing::debug!("Proxy bridge accept error: {}", e);
                            }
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

        tracing::info!(
            "Proxy bridge ({}) listening on {} -> {}",
            self.config.scheme,
            sock_path.display(),
            self.config.upstream_addr()
        );
        Ok(sock_path)
    }

    pub fn stop(&mut self) {
        self.bridge_running.store(false, Ordering::Relaxed);
        if self.socket_path.exists() {
            let _ = fs::remove_file(&self.socket_path);
        }
    }
}

async fn handle_client(
    mut client: tokio::net::UnixStream,
    upstream_host: &str,
    upstream_port: u16,
    upstream_auth: Option<&str>,
    upstream_scheme: &str,
    conn_log: Option<&Path>,
) -> Result<()> {
    let mut first = [0u8; 1];
    let n = client.read(&mut first).await?;
    if n == 0 {
        return Ok(());
    }

    let is_socks5_upstream = matches!(upstream_scheme, "socks5" | "socks5h");
    let should_translate_socks5 = first[0] == 0x05 && (!is_socks5_upstream || upstream_auth.is_some());

    if should_translate_socks5 {
        handle_socks5_translation(
            client,
            upstream_host,
            upstream_port,
            upstream_auth,
            upstream_scheme,
            conn_log,
        )
        .await
    } else {
        // Peek HTTP CONNECT / Host line if HTTP proxy passthrough, without consuming bytes permanently
        let upstream_addr = format_host_port(upstream_host, upstream_port);
        let mut upstream = TcpStream::connect(&upstream_addr)
            .await
            .with_context(|| format!("Cannot reach upstream proxy at {}", upstream_addr))?;

        let mut head = Vec::with_capacity(4096);
        head.push(first[0]);
        if first[0] == 0x05 {
            // Transparent SOCKS5 passthrough while still parsing destination host/port for proxy_connections.jsonl
            return handle_socks5_passthrough_logged(
                client,
                upstream,
                conn_log,
                upstream_host,
                upstream_port,
            )
            .await;
        }

        // Drain any bytes already buffered on the Unix socket so the initial write isn't split into a 1-byte segment
        let mut extra = [0u8; 4095];
        match client.try_read(&mut extra) {
            Ok(m) if m > 0 => head.extend_from_slice(&extra[..m]),
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if matches!(first[0], b'C' | b'G' | b'P' | b'H' | b'D' | b'O') {
                    if let Ok(Ok(m)) = tokio::time::timeout(Duration::from_millis(15), client.read(&mut extra)).await {
                        if m > 0 {
                            head.extend_from_slice(&extra[..m]);
                        }
                    }
                }
            }
            _ => {}
        }

        if matches!(first[0], b'C' | b'G' | b'P' | b'H' | b'D' | b'O') && head.len() > 1 {
            let txt = String::from_utf8_lossy(&head);
            if let Some(line) = txt.lines().next() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 && parts[0].eq_ignore_ascii_case("CONNECT") {
                    let (h, p) = parts[1].rsplit_once(':').unwrap_or((parts[1], "443"));
                    log_proxy_connection(conn_log, "http_connect", h, p.parse().unwrap_or(443));
                } else if parts.len() >= 2 && (parts[1].starts_with("http://") || parts[1].starts_with("https://")) {
                    log_proxy_connection(conn_log, "http_proxy", parts[1], 80);
                }
            }
        }

        upstream.write_all(&head).await?;
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
        Ok(())
    }
}

/// Relay SOCKS5 handshake transparently to a no-auth upstream SOCKS5 server (e.g. Tor),
/// inspecting the CONNECT target domain/IP along the way so `proxy_connections.jsonl`
/// records real destinations instead of `127.0.0.1:9050`.
async fn handle_socks5_passthrough_logged(
    mut client: tokio::net::UnixStream,
    mut upstream: TcpStream,
    conn_log: Option<&Path>,
    upstream_host: &str,
    upstream_port: u16,
) -> Result<()> {
    let nmethods = read_byte(&mut client).await? as usize;
    let mut methods = vec![0u8; nmethods];
    client.read_exact(&mut methods).await?;

    let mut greeting = Vec::with_capacity(2 + nmethods);
    greeting.push(0x05);
    greeting.push(nmethods as u8);
    greeting.extend_from_slice(&methods);
    upstream.write_all(&greeting).await?;

    let mut method_rep = [0u8; 2];
    upstream.read_exact(&mut method_rep).await?;
    client.write_all(&method_rep).await?;

    if method_rep[0] == 0x05 && method_rep[1] == 0x00 {
        // Intercept only header + address bytes to log destination, then forward raw bytes untouched
        let mut req_hdr = [0u8; 4];
        client.read_exact(&mut req_hdr).await?;
        let atyp = req_hdr[3];
        let mut raw_addr = Vec::with_capacity(64);
        let host = match atyp {
            0x01 => {
                let mut a = [0u8; 4];
                client.read_exact(&mut a).await?;
                raw_addr.extend_from_slice(&a);
                format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3])
            }
            0x03 => {
                let len = read_byte(&mut client).await?;
                let mut name = vec![0u8; len as usize];
                client.read_exact(&mut name).await?;
                raw_addr.push(len);
                raw_addr.extend_from_slice(&name);
                String::from_utf8_lossy(&name).to_string()
            }
            0x04 => {
                let mut a = [0u8; 16];
                client.read_exact(&mut a).await?;
                raw_addr.extend_from_slice(&a);
                let segs: Vec<String> = a.chunks(2).map(|c| format!("{:02x}{:02x}", c[0], c[1])).collect();
                format!("[{}]", segs.join(":"))
            }
            _ => {
                log_proxy_connection(conn_log, "socks5h", upstream_host, upstream_port);
                upstream.write_all(&req_hdr).await?;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
                return Ok(());
            }
        };
        let mut port_buf = [0u8; 2];
        client.read_exact(&mut port_buf).await?;
        let port = u16::from_be_bytes(port_buf);
        log_proxy_connection(conn_log, "socks5h", &host, port);

        let mut full_req = Vec::with_capacity(6 + raw_addr.len());
        full_req.extend_from_slice(&req_hdr);
        full_req.extend_from_slice(&raw_addr);
        full_req.extend_from_slice(&port_buf);
        upstream.write_all(&full_req).await?;
    } else {
        log_proxy_connection(conn_log, "socks5_auth_passthrough", upstream_host, upstream_port);
    }

    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

fn log_proxy_connection(log_path: Option<&Path>, protocol: &str, target_host: &str, target_port: u16) {
    let Some(path) = log_path else { return; };
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let rec = serde_json::json!({
        "timestamp": crate::utils::timestamps::now_rfc3339(),
        "protocol": protocol,
        "target_host": target_host,
        "target_port": target_port,
    });
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) {
        use std::io::Write;
        let _ = writeln!(f, "{}", rec);
    }
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{}]:{}", host, port)
    } else {
        format!("{}:{}", host, port)
    }
}

async fn handle_socks5_translation(
    mut client: tokio::net::UnixStream,
    upstream_host: &str,
    upstream_port: u16,
    upstream_auth: Option<&str>,
    upstream_scheme: &str,
    conn_log: Option<&Path>,
) -> Result<()> {
    // Client greeting already consumed VER=0x05; read NMETHODS + METHODS
    let nmethods = read_byte(&mut client).await? as usize;
    let mut methods = vec![0u8; nmethods];
    client.read_exact(&mut methods).await?;

    // Reply NO_AUTH (0x00) to sandbox client; bridge handles upstream credentials
    client.write_all(&[0x05, 0x00]).await?;

    // Request phase: VER CMD RSV ATYP DST.ADDR DST.PORT
    let _ver2 = read_byte(&mut client).await?;
    let cmd = read_byte(&mut client).await?;
    let _rsv = read_byte(&mut client).await?;
    let atyp = read_byte(&mut client).await?;

    let (target_host, target_port) = read_socks5_addr(&mut client, atyp).await?;
    log_proxy_connection(conn_log, upstream_scheme, &target_host, target_port);

    if cmd != 0x01 {
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        bail!("Unsupported SOCKS5 command: 0x{:02x}", cmd);
    }

    let upstream_addr = format_host_port(upstream_host, upstream_port);
    let upstream = match TcpStream::connect(&upstream_addr).await {
        Ok(s) => s,
        Err(e) => {
            let _ = client
                .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(e).with_context(|| format!("Cannot reach upstream proxy at {}", upstream_addr));
        }
    };

    let tunnel_res = match upstream_scheme {
        "socks5" | "socks5h" => {
            socks5_connect_upstream(upstream, &target_host, target_port, upstream_auth).await
        }
        "socks4" | "socks4a" => {
            socks4_connect_upstream(upstream, &target_host, target_port).await
        }
        "http" | "https" => {
            http_connect_upstream(upstream, &target_host, target_port, upstream_auth).await
        }
        _ => Ok(upstream),
    };

    let mut upstream = match tunnel_res {
        Ok(u) => u,
        Err(e) => {
            let _ = client
                .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(e);
        }
    };

    // Reply success
    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;

    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

async fn socks5_connect_upstream(
    mut upstream: TcpStream,
    target_host: &str,
    target_port: u16,
    upstream_auth: Option<&str>,
) -> Result<TcpStream> {
    if upstream_auth.is_some() {
        // Offer NO_AUTH (0x00) and USER/PASS (0x02)
        upstream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        upstream.write_all(&[0x05, 0x01, 0x00]).await?;
    }

    let mut resp = [0u8; 2];
    upstream.read_exact(&mut resp).await?;
    if resp[0] != 0x05 {
        bail!("Upstream returned non-SOCKS5 greeting version 0x{:02x}", resp[0]);
    }

    match resp[1] {
        0x00 => {}
        0x02 => {
            let auth = upstream_auth.context("Upstream SOCKS5 requested auth, none configured")?;
            let (user, pass) = auth.split_once(':').unwrap_or((auth, ""));
            let ubytes = user.as_bytes();
            let pbytes = pass.as_bytes();
            if ubytes.len() > 255 || pbytes.len() > 255 {
                bail!("SOCKS5 username or password exceeds 255 bytes");
            }
            let mut auth_req = Vec::with_capacity(3 + ubytes.len() + pbytes.len());
            auth_req.push(0x01); // RFC 1929 subnegotiation version
            auth_req.push(ubytes.len() as u8);
            auth_req.extend_from_slice(ubytes);
            auth_req.push(pbytes.len() as u8);
            auth_req.extend_from_slice(pbytes);
            upstream.write_all(&auth_req).await?;

            let mut auth_resp = [0u8; 2];
            upstream.read_exact(&mut auth_resp).await?;
            if auth_resp[1] != 0x00 {
                bail!("Upstream SOCKS5 authentication failed");
            }
        }
        other => bail!("Upstream SOCKS5 rejected authentication methods (0x{:02x})", other),
    }

    let host_bytes = target_host.as_bytes();
    if host_bytes.len() > 255 {
        bail!("Target hostname exceeds 255 bytes");
    }
    let mut req = vec![0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8];
    req.extend_from_slice(host_bytes);
    req.push((target_port >> 8) as u8);
    req.push(target_port as u8);
    upstream.write_all(&req).await?;

    let mut hdr = [0u8; 4];
    upstream.read_exact(&mut hdr).await?;
    if hdr[1] != 0x00 {
        bail!("Upstream SOCKS5 CONNECT failed with code 0x{:02x}", hdr[1]);
    }
    consume_socks5_addr(&mut upstream, hdr[3]).await?;

    Ok(upstream)
}

async fn socks4_connect_upstream(
    mut upstream: TcpStream,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream> {
    let mut req = vec![0x04, 0x01];
    req.push((target_port >> 8) as u8);
    req.push(target_port as u8);
    req.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
    req.push(0x00);
    req.extend_from_slice(target_host.as_bytes());
    req.push(0x00);
    upstream.write_all(&req).await?;

    let mut reply = [0u8; 8];
    upstream.read_exact(&mut reply).await?;
    if reply[1] != 0x5A {
        bail!("Upstream SOCKS4 CONNECT failed with code 0x{:02x}", reply[1]);
    }
    Ok(upstream)
}

async fn http_connect_upstream(
    mut upstream: TcpStream,
    target_host: &str,
    target_port: u16,
    upstream_auth: Option<&str>,
) -> Result<TcpStream> {
    let auth_header = if let Some(auth) = upstream_auth {
        format!("Proxy-Authorization: Basic {}\r\n", base64_encode(auth.as_bytes()))
    } else {
        String::new()
    };

    let request = format!(
        "CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\n{}Proxy-Connection: keep-alive\r\n\r\n",
        target_host, target_port, target_host, target_port, auth_header
    );
    upstream.write_all(request.as_bytes()).await?;

    let mut response = Vec::with_capacity(256);
    let mut buf = [0u8; 1];
    loop {
        upstream.read_exact(&mut buf).await?;
        response.push(buf[0]);
        if response.ends_with(b"\r\n\r\n") {
            break;
        }
        if response.len() > 8192 {
            bail!("HTTP proxy response header too large");
        }
    }

    let status_line = std::str::from_utf8(&response)
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("");
    if !status_line.contains(" 200") {
        bail!("HTTP proxy CONNECT failed: {}", status_line);
    }

    Ok(upstream)
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 63) as usize] as char } else { '=' });
    }
    out
}

async fn read_socks5_addr(
    stream: &mut tokio::net::UnixStream,
    atyp: u8,
) -> Result<(String, u16)> {
    let host = match atyp {
        0x01 => {
            let mut addr = [0u8; 4];
            stream.read_exact(&mut addr).await?;
            format!("{}.{}.{}.{}", addr[0], addr[1], addr[2], addr[3])
        }
        0x03 => {
            let len = read_byte(stream).await? as usize;
            let mut name = vec![0u8; len];
            stream.read_exact(&mut name).await?;
            String::from_utf8(name).context("Invalid domain in SOCKS5 request")?
        }
        0x04 => {
            let mut addr = [0u8; 16];
            stream.read_exact(&mut addr).await?;
            let segments: Vec<String> = addr
                .chunks(2)
                .map(|c| format!("{:02x}{:02x}", c[0], c[1]))
                .collect();
            format!("[{}]", segments.join(":"))
        }
        _ => bail!("Unknown SOCKS5 ATYP: 0x{:02x}", atyp),
    };
    let mut port_buf = [0u8; 2];
    stream.read_exact(&mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);
    Ok((host, port))
}

async fn consume_socks5_addr(stream: &mut TcpStream, atyp: u8) -> Result<()> {
    match atyp {
        0x01 => {
            let mut b = [0u8; 6];
            stream.read_exact(&mut b).await?;
        }
        0x03 => {
            let len = read_byte_tcp(stream).await? as usize;
            let mut b = vec![0u8; len + 2];
            stream.read_exact(&mut b).await?;
        }
        0x04 => {
            let mut b = [0u8; 18];
            stream.read_exact(&mut b).await?;
        }
        _ => {}
    }
    Ok(())
}

async fn read_byte(stream: &mut tokio::net::UnixStream) -> Result<u8> {
    let mut buf = [0u8; 1];
    stream.read_exact(&mut buf).await?;
    Ok(buf[0])
}

async fn read_byte_tcp(stream: &mut TcpStream) -> Result<u8> {
    let mut buf = [0u8; 1];
    stream.read_exact(&mut buf).await?;
    Ok(buf[0])
}
