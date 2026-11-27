use anyhow::{bail, Context, Result};
use std::fs;
use std::net::{TcpStream as StdTcpStream, ToSocketAddrs};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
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
}

pub struct ProxyManager {
    pub config: ProxyConfig,
    bridge_running: Arc<AtomicBool>,
    pub socket_path: PathBuf,
}

impl ProxyManager {
    pub fn new(case_dir: &Path, config: ProxyConfig) -> Self {
        let proxy_dir = case_dir.join("proxy");
        let _ = fs::create_dir_all(&proxy_dir);
        let socket_path = proxy_dir.join("proxy.sock");

        Self {
            config,
            bridge_running: Arc::new(AtomicBool::new(false)),
            socket_path,
        }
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

    /// Start the host-side Unix-to-TCP bridge forwarding sandbox proxy traffic to the upstream proxy.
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
        let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o666));

        let tokio_listener = UnixListener::from_std(listener)?;
        let upstream_host = self.config.host.clone();
        let upstream_port = self.config.port;
        let running = Arc::new(AtomicBool::new(true));
        self.bridge_running = running.clone();

        tokio::spawn(async move {
            while running.load(Ordering::Relaxed) {
                tokio::select! {
                    accept_res = tokio_listener.accept() => {
                        match accept_res {
                            Ok((mut client, _)) => {
                                let host = upstream_host.clone();
                                tokio::spawn(async move {
                                    match TcpStream::connect((host.as_str(), upstream_port)).await {
                                        Ok(mut server) => {
                                            let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                                        }
                                        Err(e) => {
                                            tracing::debug!("Upstream proxy connect error ({}:{}): {}", host, upstream_port, e);
                                        }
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
            "Proxy bridge listening on {} -> {}",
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
