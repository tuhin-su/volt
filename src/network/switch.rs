use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, Mutex};

/// Default directory for VOLT virtual L2 switches (~/.volt/switches, fallback /tmp/volt-switches)
pub fn default_switch_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("VOLT_SWITCH_DIR") {
        return PathBuf::from(dir);
    }
    if let Ok(home) = std::env::var("HOME") {
        let p = PathBuf::from(home).join(".volt/switches");
        if fs::create_dir_all(&p).is_ok() {
            return p;
        }
    }
    PathBuf::from("/tmp/volt-switches")
}

pub fn switch_socket_path(switch_name: &str) -> Result<PathBuf> {
    if switch_name.is_empty()
        || switch_name.contains('/')
        || switch_name.contains('\\')
        || switch_name.contains("..")
    {
        bail!("Invalid switch name '{}'", switch_name);
    }
    Ok(default_switch_dir().join(format!("{}.sock", switch_name)))
}

/// Userspace L2 Ethernet Frame Switch over a Unix stream socket.
///
/// Compatible with QEMU `-netdev stream,id=net0,addr.type=unix,addr.path=<sock>`.
/// QEMU's stream netdev sends Ethernet frames prefixed by a 4-byte big-endian length.
/// Each connected VM acts as a switch port:
/// - Learns source MAC addresses per port
/// - Forwards unicast frames to the learned destination port
/// - Floods broadcast (`ff:ff:ff:ff:ff:ff`), multicast, or unknown-unicast frames
/// - Optionally dumps every frame into a standard PCAP file (`capture_pcap`)
pub struct VirtualSwitch {
    pub name: String,
    pub socket_path: PathBuf,
    running: Arc<AtomicBool>,
}

impl VirtualSwitch {
    pub fn new(name: &str) -> Result<Self> {
        let socket_path = switch_socket_path(name)?;
        Ok(Self {
            name: name.to_string(),
            socket_path,
            running: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn with_socket_path(name: &str, socket_path: PathBuf) -> Self {
        Self {
            name: name.to_string(),
            socket_path,
            running: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Returns `true` if a live listener is already accepting on `socket_path`.
    pub fn is_active(socket_path: &Path) -> bool {
        std::os::unix::net::UnixStream::connect(socket_path).is_ok()
    }

    /// Start the async L2 switch loop on `self.socket_path`.
    pub fn start(&mut self, pcap_out: Option<PathBuf>) -> Result<PathBuf> {
        if let Some(parent) = self.socket_path.parent() {
            fs::create_dir_all(parent)?;
        }
        if self.socket_path.exists() {
            if Self::is_active(&self.socket_path) {
                tracing::info!(
                    "Joining existing active VOLT L2 switch '{}' at {}",
                    self.name,
                    self.socket_path.display()
                );
                return Ok(self.socket_path.clone());
            }
            let _ = fs::remove_file(&self.socket_path);
        }

        let std_listener = std::os::unix::net::UnixListener::bind(&self.socket_path)
            .with_context(|| {
                format!(
                    "Failed to bind virtual L2 switch socket {}",
                    self.socket_path.display()
                )
            })?;
        std_listener.set_nonblocking(true)?;
        let listener = UnixListener::from_std(std_listener)?;

        let pcap_writer = pcap_out.and_then(|p| init_pcap_file(&p).ok().map(|f| Arc::new(std::sync::Mutex::new(f))));

        let running = Arc::new(AtomicBool::new(true));
        self.running = running.clone();

        let peers: Arc<Mutex<HashMap<usize, mpsc::UnboundedSender<Vec<u8>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let mac_table: Arc<Mutex<HashMap<[u8; 6], usize>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let sw_name = self.name.clone();
        tokio::spawn(async move {
            let mut next_port_id: usize = 1;
            while running.load(Ordering::Relaxed) {
                tokio::select! {
                    res = listener.accept() => {
                        match res {
                            Ok((stream, _)) => {
                                let port_id = next_port_id;
                                next_port_id += 1;
                                let peers_ref = peers.clone();
                                let mac_ref = mac_table.clone();
                                let pcap_ref = pcap_writer.clone();
                                tokio::spawn(async move {
                                    handle_switch_port(port_id, stream, peers_ref, mac_ref, pcap_ref).await;
                                });
                            }
                            Err(e) => tracing::debug!("Switch '{}' accept error: {}", sw_name, e),
                        }
                    }
                    _ = tokio::time::sleep(std::time::Duration::from_millis(200)) => {
                        if !running.load(Ordering::Relaxed) {
                            break;
                        }
                    }
                }
            }
        });

        tracing::info!(
            "VOLT L2 VM-only switch '{}' started at {}",
            self.name,
            self.socket_path.display()
        );
        Ok(self.socket_path.clone())
    }

    pub fn stop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        if self.socket_path.exists() {
            let _ = fs::remove_file(&self.socket_path);
        }
    }
}

/// Spawn a detached background `volt switch start` daemon so VM1 stopping never tears down
/// the L2 switch while VM2 / VM3 remain attached. Tracked via `<switch_dir>/<name>.pid`.
pub fn spawn_detached_switch(name: &str, pcap_out: Option<&Path>) -> Result<PathBuf> {
    let sock = switch_socket_path(name)?;
    if VirtualSwitch::is_active(&sock) {
        return Ok(sock);
    }

    let exe = std::env::current_exe().context("Cannot resolve current volt executable")?;
    let mut cmd = Command::new(exe);
    cmd.args(["switch", "start", name]);
    if let Some(p) = pcap_out {
        cmd.arg("--pcap").arg(p);
    }
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }

    let child = cmd.spawn().context("Failed to spawn detached L2 switch daemon")?;
    let pid_path = sock.with_extension("pid");
    let _ = fs::write(&pid_path, child.id().to_string());

    for _ in 0..40 {
        if VirtualSwitch::is_active(&sock) {
            return Ok(sock);
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    Ok(sock)
}

/// Terminate a running detached L2 switch daemon (if active) and remove its socket/pid files.
pub fn stop_switch_daemon(name: &str) -> Result<bool> {
    let sock = switch_socket_path(name)?;
    let pid_path = sock.with_extension("pid");
    let mut stopped = false;

    if let Ok(pid_str) = fs::read_to_string(&pid_path) {
        if let Ok(pid) = pid_str.trim().parse::<i32>() {
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(pid),
                nix::sys::signal::Signal::SIGTERM,
            );
            stopped = true;
        }
        let _ = fs::remove_file(&pid_path);
    }
    if sock.exists() {
        let _ = fs::remove_file(&sock);
        stopped = true;
    }
    Ok(stopped)
}

async fn handle_switch_port(
    port_id: usize,
    stream: UnixStream,
    peers: Arc<Mutex<HashMap<usize, mpsc::UnboundedSender<Vec<u8>>>>>,
    mac_table: Arc<Mutex<HashMap<[u8; 6], usize>>>,
    pcap: Option<Arc<std::sync::Mutex<File>>>,
) {
    let (mut reader, mut writer) = stream.into_split();
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();

    peers.lock().await.insert(port_id, tx);

    let write_task = tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            let len = (frame.len() as u32).to_be_bytes();
            if writer.write_all(&len).await.is_err() {
                break;
            }
            if writer.write_all(&frame).await.is_err() {
                break;
            }
        }
    });

    // Read loop: 4-byte BE length prefix + Ethernet frame
    let mut len_buf = [0u8; 4];
    loop {
        if reader.read_exact(&mut len_buf).await.is_err() {
            break;
        }
        let frame_len = u32::from_be_bytes(len_buf) as usize;
        if frame_len == 0 || frame_len > 65536 {
            break;
        }
        let mut frame = vec![0u8; frame_len];
        if reader.read_exact(&mut frame).await.is_err() {
            break;
        }

        if let Some(ref p) = pcap {
            write_pcap_packet(p, &frame);
        }

        // Standard Ethernet frame has >= 14 bytes (6 dst + 6 src + 2 ethertype)
        let mut target_port: Option<usize> = None;
        if frame.len() >= 12 {
            let mut src_mac = [0u8; 6];
            src_mac.copy_from_slice(&frame[6..12]);
            mac_table.lock().await.insert(src_mac, port_id);

            let dst_is_multicast = (frame[0] & 0x01) != 0;
            if !dst_is_multicast {
                let mut dst_mac = [0u8; 6];
                dst_mac.copy_from_slice(&frame[0..6]);
                if let Some(&learned) = mac_table.lock().await.get(&dst_mac) {
                    if learned != port_id {
                        target_port = Some(learned);
                    } else {
                        continue; // self-loop guard
                    }
                }
            }
        }

        let peers_guard = peers.lock().await;
        if let Some(dst_id) = target_port {
            if let Some(peer_tx) = peers_guard.get(&dst_id) {
                let _ = peer_tx.send(frame);
            }
        } else {
            // Broadcast / unknown unicast: flood to all other ports
            for (&id, peer_tx) in peers_guard.iter() {
                if id != port_id {
                    let _ = peer_tx.send(frame.clone());
                }
            }
        }
    }

    peers.lock().await.remove(&port_id);
    mac_table.lock().await.retain(|_, &mut p| p != port_id);
    write_task.abort();
}

fn init_pcap_file(path: &Path) -> Result<File> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut f = OpenOptions::new().create(true).write(true).truncate(true).open(path)?;
    // Standard little-endian libpcap global header (LINKTYPE_ETHERNET = 1)
    let mut hdr = [0u8; 24];
    hdr[0..4].copy_from_slice(&0xa1b2c3d4u32.to_le_bytes());
    hdr[4..6].copy_from_slice(&2u16.to_le_bytes()); // major
    hdr[6..8].copy_from_slice(&4u16.to_le_bytes()); // minor
    hdr[16..20].copy_from_slice(&65535u32.to_le_bytes()); // snaplen
    hdr[20..24].copy_from_slice(&1u32.to_le_bytes()); // Ethernet
    f.write_all(&hdr)?;
    f.flush()?;
    Ok(f)
}

fn write_pcap_packet(pcap: &Arc<std::sync::Mutex<File>>, frame: &[u8]) {
    if let Ok(mut f) = pcap.lock() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let ts_sec = now.as_secs() as u32;
        let ts_usec = now.subsec_micros();
        let len = frame.len() as u32;
        let mut pkt_hdr = [0u8; 16];
        pkt_hdr[0..4].copy_from_slice(&ts_sec.to_le_bytes());
        pkt_hdr[4..8].copy_from_slice(&ts_usec.to_le_bytes());
        pkt_hdr[8..12].copy_from_slice(&len.to_le_bytes());
        pkt_hdr[12..16].copy_from_slice(&len.to_le_bytes());
        let _ = f.write_all(&pkt_hdr);
        let _ = f.write_all(frame);
        let _ = f.flush();
    }
}

/// Create an isolated host Linux bridge (no physical NIC enslaved) using `ip link` (requires root).
pub fn create_isolated_linux_bridge(br_name: &str) -> Result<()> {
    if br_name.is_empty() || !br_name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        bail!("Invalid bridge interface name '{}'", br_name);
    }
    let add = Command::new("ip")
        .args(["link", "add", "name", br_name, "type", "bridge"])
        .output()
        .context("Failed to execute 'ip link add'")?;
    if !add.status.success() {
        let err = String::from_utf8_lossy(&add.stderr);
        if !err.contains("File exists") {
            bail!("Failed to create bridge '{}': {}", br_name, err.trim());
        }
    }
    let up = Command::new("ip")
        .args(["link", "set", "dev", br_name, "up"])
        .output()
        .context("Failed to execute 'ip link set up'")?;
    if !up.status.success() {
        bail!(
            "Failed to bring bridge '{}' up: {}",
            br_name,
            String::from_utf8_lossy(&up.stderr).trim()
        );
    }
    Ok(())
}

pub fn interface_exists(ifname: &str) -> bool {
    Path::new(&format!("/sys/class/net/{}", ifname)).exists()
}
