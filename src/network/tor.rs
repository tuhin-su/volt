use anyhow::{Context, Result};
use std::fs;
use std::net::{SocketAddr, TcpStream as StdTcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpStream, UnixListener};

pub struct TorManager {
    case_dir: PathBuf,
    tor_child: Option<Child>,
    bridge_running: Arc<AtomicBool>,
    pub tor_port: u16,
    pub socket_path: PathBuf,
}

impl TorManager {
    pub fn new(case_dir: &Path) -> Self {
        let tor_dir = case_dir.join("tor");
        let _ = fs::create_dir_all(&tor_dir);
        let socket_path = tor_dir.join("socks.sock");

        Self {
            case_dir: case_dir.to_path_buf(),
            tor_child: None,
            bridge_running: Arc::new(AtomicBool::new(false)),
            tor_port: 9050,
            socket_path,
        }
    }

    /// Check if a TCP port is open on 127.0.0.1
    pub fn is_port_open(port: u16) -> bool {
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        StdTcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok()
    }

    /// Ensure Tor is running either via system daemon or ephemeral instance
    pub fn ensure_tor_running(&mut self) -> Result<u16> {
        // 1. Check standard system Tor port (9050)
        if Self::is_port_open(9050) {
            tracing::info!("Connected to active system Tor on 127.0.0.1:9050");
            self.tor_port = 9050;
            return Ok(9050);
        }

        // 2. Check existing ephemeral Tor port (19050)
        if Self::is_port_open(19050) {
            tracing::info!("Connected to active ephemeral Tor on 127.0.0.1:19050");
            self.tor_port = 19050;
            return Ok(19050);
        }

        // 3. Spawn ephemeral Tor daemon
        let tor_bin = which_tor().ok_or_else(|| {
            anyhow::anyhow!(
                "Tor service is not active and 'tor' binary was not found in PATH.\n\
                 Please install tor (e.g. 'sudo pacman -S tor') or start the service ('sudo systemctl start tor')."
            )
        })?;

        let tor_dir = self.case_dir.join("tor");
        let tor_data = tor_dir.join("data");
        let tor_log = tor_dir.join("tor.log");
        let torrc = tor_dir.join("torrc");

        fs::create_dir_all(&tor_data)?;
        let _ = fs::set_permissions(&tor_data, fs::Permissions::from_mode(0o700));

        let torrc_content = format!(
            "SocksPort 127.0.0.1:19050\nDataDirectory {}\nLog notice file {}\n",
            tor_data.display(),
            tor_log.display()
        );
        fs::write(&torrc, torrc_content)?;

        println!("⚡ [VOLT] Bootstrapping Tor circuit on 127.0.0.1:19050...");
        let child = Command::new(&tor_bin)
            .arg("-f")
            .arg(&torrc)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .context("Failed to spawn Tor daemon")?;

        self.tor_child = Some(child);
        self.tor_port = 19050;

        // Poll for Tor bootstrap completion (up to 30 seconds)
        let mut bootstrapped = false;
        for _ in 0..60 {
            std::thread::sleep(Duration::from_millis(500));
            if Self::is_port_open(19050) {
                if let Ok(log_content) = fs::read_to_string(&tor_log) {
                    if log_content.contains("Bootstrapped 100%") {
                        bootstrapped = true;
                        break;
                    }
                }
            }
            if let Some(ref mut c) = self.tor_child {
                if let Ok(Some(status)) = c.try_wait() {
                    anyhow::bail!("Tor daemon exited unexpectedly with status: {}", status);
                }
            }
        }

        if bootstrapped {
            println!("✓ [VOLT] Tor circuit bootstrapped successfully (127.0.0.1:19050).");
        } else if Self::is_port_open(19050) {
            println!("✓ [VOLT] Tor SOCKS listener ready on 127.0.0.1:19050.");
        } else {
            anyhow::bail!("Timed out waiting for Tor to bootstrap on 127.0.0.1:19050.");
        }

        Ok(19050)
    }

    /// Start the Unix-to-TCP SOCKS bridge on the host
    pub fn start_bridge(&mut self) -> Result<PathBuf> {
        let sock_path = self.socket_path.clone();
        if sock_path.exists() {
            let _ = fs::remove_file(&sock_path);
        }

        let listener = std::os::unix::net::UnixListener::bind(&sock_path)
            .with_context(|| format!("Failed to bind Unix socket at {}", sock_path.display()))?;
        listener.set_nonblocking(true)?;

        let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o666));

        let tokio_listener = UnixListener::from_std(listener)?;
        let port = self.tor_port;
        let running = Arc::new(AtomicBool::new(true));
        self.bridge_running = running.clone();

        tokio::spawn(async move {
            while running.load(Ordering::Relaxed) {
                tokio::select! {
                    accept_res = tokio_listener.accept() => {
                        match accept_res {
                            Ok((mut client, _)) => {
                                tokio::spawn(async move {
                                    if let Ok(mut server) = TcpStream::connect(("127.0.0.1", port)).await {
                                        let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                                    }
                                });
                            }
                            Err(e) => {
                                tracing::debug!("Tor bridge accept error: {}", e);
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

        tracing::info!("Tor bridge listening on {}", sock_path.display());
        Ok(sock_path)
    }

    pub fn stop(&mut self) {
        self.bridge_running.store(false, Ordering::Relaxed);

        if let Some(mut child) = self.tor_child.take() {
            tracing::info!("Stopping ephemeral Tor daemon...");
            let _ = child.kill();
            let _ = child.wait();
        }

        if self.socket_path.exists() {
            let _ = fs::remove_file(&self.socket_path);
        }
    }
}

fn which_tor() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("PATH") {
        for p in path.split(':') {
            let candidate = PathBuf::from(p).join("tor");
            if candidate.is_file() && is_executable(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

fn is_executable(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}
