use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{SystemTime, UNIX_EPOCH};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::sync::{mpsc, Mutex};

const GW_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x01];
const GW_IP: [u8; 4] = [10, 0, 2, 1];
const DNS_IP: [u8; 4] = [10, 0, 2, 3];
const GUEST_IP: [u8; 4] = [10, 0, 2, 15];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayMode {
    /// Whonix-style split-VM transparent proxy: routes every guest TCP + DNS-over-SOCKS5h
    /// into `<case_dir>/proxy/proxy.sock` (SOCKS5 client speaking to `ProxyManager`).
    TransparentProxy,
    /// INetSim-style offline FakeNet sink: intercepts ALL IPs/ports + UDP 53 DNS,
    /// routing HTTPS (443/8443) to TLS FakeNet (`fakenet_tls.sock`) and everything else
    /// to `fakenet.sock`.
    FakeNetSink,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct TcpTuple {
    src_ip: [u8; 4],
    src_port: u16,
    dst_ip: [u8; 4],
    dst_port: u16,
}

struct TcpSessionState {
    guest_seq: u32,
    gw_seq: u32,
    tx_to_upstream: mpsc::UnboundedSender<Vec<u8>>,
}

/// Pure-Rust L2/L3 QEMU Virtual Gateway attached to `-netdev stream` Unix socket.
/// Implements ARP, DHCPv4 (`10.0.2.15`), UDP DNS (`10.0.2.3`), ICMP Echo,
/// host-to-guest SSH forwarding, and full TCP-to-Proxy / TCP-to-FakeNet bridging.
pub struct VoltVmGateway {
    pub socket_path: PathBuf,
    pub mode: GatewayMode,
    proxy_sock: PathBuf,
    fakenet_sock: PathBuf,
    fakenet_tls_sock: PathBuf,
    conn_log_path: PathBuf,
    pcap_path: PathBuf,
    ssh_port: Option<u16>,
    running: Arc<AtomicBool>,
}

impl VoltVmGateway {
    pub fn new(
        case_dir: &Path,
        socket_path: PathBuf,
        mode: GatewayMode,
        ssh_port: Option<u16>,
    ) -> Self {
        Self {
            socket_path,
            mode,
            proxy_sock: case_dir.join("proxy/proxy.sock"),
            fakenet_sock: case_dir.join("proxy/fakenet.sock"),
            fakenet_tls_sock: case_dir.join("proxy/fakenet_tls.sock"),
            conn_log_path: case_dir.join("evidence/proxy_connections.jsonl"),
            pcap_path: case_dir.join("pcaps/vm_gateway.pcap"),
            ssh_port,
            running: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn start(&mut self) -> Result<PathBuf> {
        if let Some(p) = self.socket_path.parent() {
            fs::create_dir_all(p)?;
        }
        if self.socket_path.exists() {
            let _ = fs::remove_file(&self.socket_path);
        }

        let pcap_writer = init_gateway_pcap_writer(&self.pcap_path);

        let listener = std::os::unix::net::UnixListener::bind(&self.socket_path)
            .with_context(|| format!("Failed to bind VM gateway socket {}", self.socket_path.display()))?;
        listener.set_nonblocking(true)?;
        let tokio_listener = UnixListener::from_std(listener)?;

        let running = Arc::new(AtomicBool::new(true));
        self.running = running.clone();

        let mode = self.mode.clone();
        let proxy_sock = self.proxy_sock.clone();
        let fakenet_sock = self.fakenet_sock.clone();
        let fakenet_tls_sock = self.fakenet_tls_sock.clone();
        let conn_log = self.conn_log_path.clone();
        let ssh_port = self.ssh_port;

        tokio::spawn(async move {
            while running.load(Ordering::Relaxed) {
                tokio::select! {
                    res = tokio_listener.accept() => {
                        if let Ok((stream, _)) = res {
                            let m = mode.clone();
                            let ps = proxy_sock.clone();
                            let fs_sock = fakenet_sock.clone();
                            let fts = fakenet_tls_sock.clone();
                            let cl = conn_log.clone();
                            let pw = pcap_writer.clone();
                            let run_ref = running.clone();
                            tokio::spawn(async move {
                                let _ = run_gateway_connection(
                                    stream, m, ps, fs_sock, fts, cl, pw, ssh_port, run_ref,
                                ).await;
                            });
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
            "VOLT transparent VM L2/L3 gateway ({:?}) listening at {}",
            self.mode,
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

#[allow(clippy::too_many_arguments)]
async fn run_gateway_connection(
    stream: UnixStream,
    mode: GatewayMode,
    proxy_sock: PathBuf,
    fakenet_sock: PathBuf,
    fakenet_tls_sock: PathBuf,
    conn_log: PathBuf,
    pcap_writer: Option<Arc<StdMutex<File>>>,
    ssh_port: Option<u16>,
    running: Arc<AtomicBool>,
) -> Result<()> {
    let (mut reader, mut writer) = stream.into_split();
    let (tx_frame, mut rx_frame) = mpsc::unbounded_channel::<Vec<u8>>();

    let pw_tx = pcap_writer.clone();
    let write_task = tokio::spawn(async move {
        while let Some(frame) = rx_frame.recv().await {
            if let Some(ref pw) = pw_tx {
                write_pcap_packet(pw, &frame);
            }
            let hdr = (frame.len() as u32).to_be_bytes();
            if writer.write_all(&hdr).await.is_err() || writer.write_all(&frame).await.is_err() {
                break;
            }
        }
    });

    let tcp_sessions: Arc<Mutex<HashMap<TcpTuple, TcpSessionState>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let dns_map: Arc<Mutex<HashMap<[u8; 4], String>>> = Arc::new(Mutex::new(HashMap::new()));
    let guest_mac: Arc<Mutex<[u8; 6]>> = Arc::new(Mutex::new([0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc]));
    let mut next_dns_ip_counter: u16 = 1;

    // Optional host -> guest SSH forward (`127.0.0.1:<ssh_port>` -> `10.0.2.15:22`)
    if let Some(port) = ssh_port {
        let tx_ssh = tx_frame.clone();
        let sessions_ssh = tcp_sessions.clone();
        let mac_ssh = guest_mac.clone();
        let run_ssh = running.clone();
        tokio::spawn(async move {
            if let Ok(ssh_listener) = TcpListener::bind(("127.0.0.1", port)).await {
                let mut eph_port: u16 = 45000;
                while run_ssh.load(Ordering::Relaxed) {
                    if let Ok((host_cli, _)) = ssh_listener.accept().await {
                        eph_port = eph_port.wrapping_add(1).max(40000);
                        let gmac = *mac_ssh.lock().await;
                        spawn_host_to_guest_tcp(
                            host_cli,
                            eph_port,
                            gmac,
                            tx_ssh.clone(),
                            sessions_ssh.clone(),
                        )
                        .await;
                    }
                }
            }
        });
    }

    let mut len_buf = [0u8; 4];
    loop {
        if reader.read_exact(&mut len_buf).await.is_err() {
            break;
        }
        let flen = u32::from_be_bytes(len_buf) as usize;
        if flen < 14 || flen > 65536 {
            break;
        }
        let mut frame = vec![0u8; flen];
        if reader.read_exact(&mut frame).await.is_err() {
            break;
        }
        if let Some(ref pw) = pcap_writer {
            write_pcap_packet(pw, &frame);
        }

        let mut src_mac = [0u8; 6];
        src_mac.copy_from_slice(&frame[6..12]);
        *guest_mac.lock().await = src_mac;

        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        let payload = &frame[14..];

        match ethertype {
            // ARP (0x0806)
            0x0806 if payload.len() >= 28 => {
                let op = u16::from_be_bytes([payload[6], payload[7]]);
                if op == 1 {
                    // ARP request -> respond as GW_MAC for gateway IP, DNS IP, or any target IP
                    let mut target_ip = [0u8; 4];
                    target_ip.copy_from_slice(&payload[24..28]);
                    let mut sender_ip = [0u8; 4];
                    sender_ip.copy_from_slice(&payload[14..18]);
                    let reply = build_arp_reply(src_mac, sender_ip, GW_MAC, target_ip);
                    let _ = tx_frame.send(reply);
                }
            }
            // IPv4 (0x0800)
            0x0800 if payload.len() >= 20 => {
                let ihl = ((payload[0] & 0x0f) as usize) * 4;
                if ihl < 20 || payload.len() < ihl {
                    continue;
                }
                let proto = payload[9];
                let mut src_ip = [0u8; 4];
                let mut dst_ip = [0u8; 4];
                src_ip.copy_from_slice(&payload[12..16]);
                dst_ip.copy_from_slice(&payload[16..20]);
                let l4 = &payload[ihl..];

                match proto {
                    // ICMP Echo (1)
                    1 if l4.len() >= 8 && l4[0] == 8 => {
                        let mut icmp_reply = l4.to_vec();
                        icmp_reply[0] = 0; // Echo Reply
                        icmp_reply[2] = 0;
                        icmp_reply[3] = 0;
                        let csum = inet_checksum(&icmp_reply);
                        icmp_reply[2..4].copy_from_slice(&csum.to_be_bytes());
                        let pkt = build_ipv4_packet(GW_MAC, src_mac, dst_ip, src_ip, 1, &icmp_reply);
                        let _ = tx_frame.send(pkt);
                    }
                    // UDP (17): DHCP + DNS
                    17 if l4.len() >= 8 => {
                        let sport = u16::from_be_bytes([l4[0], l4[1]]);
                        let dport = u16::from_be_bytes([l4[2], l4[3]]);
                        let udp_data = &l4[8..];

                        if sport == 68 && dport == 67 {
                            if let Some(dhcp_rep) = handle_dhcp_request(udp_data, src_mac) {
                                let udp_rep = build_udp_segment(67, 68, GW_IP, [255, 255, 255, 255], &dhcp_rep);
                                let frame_out = build_ipv4_packet(GW_MAC, [0xff; 6], GW_IP, [255, 255, 255, 255], 17, &udp_rep);
                                let _ = tx_frame.send(frame_out);
                            }
                        } else if dport == 53 && udp_data.len() >= 12 {
                            let (domain, qtype, dns_resp_opt) = handle_dns_udp_query(
                                udp_data,
                                &mode,
                                &mut next_dns_ip_counter,
                                &dns_map,
                            )
                            .await;
                            if !domain.is_empty() {
                                let qlabel = match qtype {
                                    1 => "dns_udp_A",
                                    15 => "dns_udp_MX",
                                    16 => "dns_udp_TXT",
                                    28 => "dns_udp_AAAA",
                                    _ => "dns_udp",
                                };
                                log_gateway_event(&conn_log, qlabel, &domain, 53);
                            }
                            if let Some(dns_rep) = dns_resp_opt {
                                let udp_rep = build_udp_segment(53, sport, dst_ip, src_ip, &dns_rep);
                                let frame_out = build_ipv4_packet(GW_MAC, src_mac, dst_ip, src_ip, 17, &udp_rep);
                                let _ = tx_frame.send(frame_out);
                            }
                        }
                    }
                    // TCP (6): Intercept EVERY IPv4 destination -> Proxy or FakeNet
                    6 if l4.len() >= 20 => {
                        let sport = u16::from_be_bytes([l4[0], l4[1]]);
                        let dport = u16::from_be_bytes([l4[2], l4[3]]);
                        let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
                        let ack = u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]);
                        let data_off = ((l4[12] >> 4) as usize) * 4;
                        let flags = l4[13];
                        if data_off < 20 || l4.len() < data_off {
                            continue;
                        }
                        let data = &l4[data_off..];
                        let tuple = TcpTuple {
                            src_ip,
                            src_port: sport,
                            dst_ip,
                            dst_port: dport,
                        };

                        if (flags & 0x02) != 0 && (flags & 0x10) == 0 {
                            // SYN from guest
                            let mut target_host = dns_map
                                .lock()
                                .await
                                .get(&dst_ip)
                                .cloned()
                                .unwrap_or_else(|| Ipv4Addr::from(dst_ip).to_string());
                            if target_host == "10.0.2.250" && mode == GatewayMode::FakeNetSink {
                                target_host = "fakenet.local".to_string();
                            }

                            let proto_label = match mode {
                                GatewayMode::TransparentProxy => "vm_gw_socks5",
                                GatewayMode::FakeNetSink => "vm_gw_fakenet",
                            };
                            log_gateway_event(&conn_log, proto_label, &target_host, dport);

                            let (tx_up, rx_up) = mpsc::unbounded_channel::<Vec<u8>>();
                            let gw_isn = 0x4142_0000u32.wrapping_add(sport as u32);
                            let guest_next = seq.wrapping_add(1);

                            {
                                let mut sess = tcp_sessions.lock().await;
                                sess.insert(
                                    tuple.clone(),
                                    TcpSessionState {
                                        guest_seq: guest_next,
                                        gw_seq: gw_isn.wrapping_add(1),
                                        tx_to_upstream: tx_up,
                                    },
                                );
                            }

                            // Send SYN+ACK immediately so guest handshake completes cleanly
                            let syn_ack = build_tcp_segment(
                                dport,
                                sport,
                                dst_ip,
                                src_ip,
                                gw_isn,
                                guest_next,
                                0x12, // SYN+ACK
                                &[],
                            );
                            let _ = tx_frame.send(build_ipv4_packet(GW_MAC, src_mac, dst_ip, src_ip, 6, &syn_ack));

                            let m_clone = mode.clone();
                            let tx_f = tx_frame.clone();
                            let sess_clone = tcp_sessions.clone();
                            let t_clone = tuple.clone();
                            let ps_clone = proxy_sock.clone();
                            let fs_clone = fakenet_sock.clone();
                            let fts_clone = fakenet_tls_sock.clone();
                            let cl_clone = conn_log.clone();
                            tokio::spawn(async move {
                                let _ = bridge_tcp_session(
                                    t_clone,
                                    src_mac,
                                    ps_clone,
                                    fs_clone,
                                    fts_clone,
                                    cl_clone,
                                    m_clone,
                                    target_host,
                                    dport,
                                    rx_up,
                                    tx_f,
                                    sess_clone,
                                )
                                .await;
                            });
                        } else {
                            let mut close_sess = false;
                            let mut send_fin_ack = false;
                            let mut ack_to_send: Option<(u32, u32)> = None;

                            {
                                let mut sess = tcp_sessions.lock().await;
                                if let Some(st) = sess.get_mut(&tuple) {
                                    // SYN+ACK from guest (for host->guest SSH forward)
                                    if (flags & 0x12) == 0x12 {
                                        st.guest_seq = seq.wrapping_add(1);
                                        ack_to_send = Some((st.gw_seq, st.guest_seq));
                                    } else {
                                        if !data.is_empty() && seq == st.guest_seq {
                                            st.guest_seq = st.guest_seq.wrapping_add(data.len() as u32);
                                            let _ = st.tx_to_upstream.send(data.to_vec());
                                            ack_to_send = Some((st.gw_seq, st.guest_seq));
                                        }
                                        if (flags & 0x01) != 0 {
                                            // FIN
                                            st.guest_seq = seq.wrapping_add(data.len() as u32).wrapping_add(1);
                                            send_fin_ack = true;
                                            close_sess = true;
                                        } else if (flags & 0x04) != 0 {
                                            // RST
                                            close_sess = true;
                                        }
                                    }
                                    let _ = ack;
                                }
                            }

                            if send_fin_ack {
                                let (gseq, aseq) = ack_to_send.unwrap_or((0, seq.wrapping_add(1)));
                                let fin_ack = build_tcp_segment(dport, sport, dst_ip, src_ip, gseq, aseq, 0x11, &[]);
                                let _ = tx_frame.send(build_ipv4_packet(GW_MAC, src_mac, dst_ip, src_ip, 6, &fin_ack));
                            } else if let Some((gseq, aseq)) = ack_to_send {
                                let ack_seg = build_tcp_segment(dport, sport, dst_ip, src_ip, gseq, aseq, 0x10, &[]);
                                let _ = tx_frame.send(build_ipv4_packet(GW_MAC, src_mac, dst_ip, src_ip, 6, &ack_seg));
                            }

                            if close_sess {
                                tcp_sessions.lock().await.remove(&tuple);
                            }
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    write_task.abort();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn bridge_tcp_session(
    tuple: TcpTuple,
    guest_mac: [u8; 6],
    proxy_sock: PathBuf,
    fakenet_sock: PathBuf,
    fakenet_tls_sock: PathBuf,
    conn_log: PathBuf,
    mode: GatewayMode,
    target_host: String,
    target_port: u16,
    mut rx_from_guest: mpsc::UnboundedReceiver<Vec<u8>>,
    tx_frame: mpsc::UnboundedSender<Vec<u8>>,
    sessions: Arc<Mutex<HashMap<TcpTuple, TcpSessionState>>>,
) -> Result<()> {
    let mut initial_chunk: Option<Vec<u8>> = None;

    let upstream_unix = match mode {
        GatewayMode::TransparentProxy => {
            if let Ok(Some(first)) = tokio::time::timeout(
                std::time::Duration::from_millis(120),
                rx_from_guest.recv(),
            )
            .await
            {
                if let Some((sni_opt, ja3)) = extract_tls_client_hello(&first) {
                    let sni_label = sni_opt.unwrap_or_else(|| target_host.clone());
                    log_gateway_event(
                        &conn_log,
                        "tls_client_hello",
                        &format!("{} ja3_sha8={}", sni_label, ja3),
                        target_port,
                    );
                }
                initial_chunk = Some(first);
            }
            proxy_sock
        }
        GatewayMode::FakeNetSink => {
            // Peek first client payload so ANY TLS port (443, 8443, 4443, 9443, ...) auto-routes to TLS sidecar,
            // while server-banner protocols (SMTP 25/587, FTP 21, POP3 110) emit a realistic banner right away.
            if matches!(target_port, 21 | 25 | 110 | 587) {
                let banner: &[u8] = match target_port {
                    21 => b"220 ProFTPD Server ready.\r\n",
                    25 | 587 => b"220 mail.corp.local ESMTP Postfix\r\n",
                    110 => b"+OK Dovecot ready.\r\n",
                    _ => b"+OK VOLT-FakeNet\r\n",
                };
                if let Some((seq_now, ack_now)) = {
                    let mut guard = sessions.lock().await;
                    guard.get_mut(&tuple).map(|st| {
                        let s = st.gw_seq;
                        st.gw_seq = st.gw_seq.wrapping_add(banner.len() as u32);
                        (s, st.guest_seq)
                    })
                } {
                    let seg = build_tcp_segment(
                        tuple.dst_port,
                        tuple.src_port,
                        tuple.dst_ip,
                        tuple.src_ip,
                        seq_now,
                        ack_now,
                        0x18,
                        banner,
                    );
                    let _ = tx_frame.send(build_ipv4_packet(
                        GW_MAC,
                        guest_mac,
                        tuple.dst_ip,
                        tuple.src_ip,
                        6,
                        &seg,
                    ));
                }
                fakenet_sock
            } else {
                match tokio::time::timeout(
                    std::time::Duration::from_millis(250),
                    rx_from_guest.recv(),
                )
                .await
                {
                    Ok(Some(first)) => {
                        let is_tls = if let Some((sni_opt, ja3)) = extract_tls_client_hello(&first) {
                            let sni_label = sni_opt.unwrap_or_else(|| target_host.clone());
                            log_gateway_event(
                                &conn_log,
                                "tls_client_hello",
                                &format!("{} ja3_sha8={}", sni_label, ja3),
                                target_port,
                            );
                            true
                        } else {
                            false
                        };
                        initial_chunk = Some(first);
                        if is_tls && fakenet_tls_sock.exists() {
                            fakenet_tls_sock
                        } else {
                            fakenet_sock
                        }
                    }
                    _ => {
                        if matches!(target_port, 443 | 8443) && fakenet_tls_sock.exists() {
                            fakenet_tls_sock
                        } else {
                            fakenet_sock
                        }
                    }
                }
            }
        }
    };

    let mut up = match UnixStream::connect(&upstream_unix).await {
        Ok(s) => s,
        Err(e) => {
            send_rst(&tuple, guest_mac, &tx_frame, &sessions).await;
            return Err(e.into());
        }
    };

    if mode == GatewayMode::TransparentProxy {
        if socks5_unix_connect(&mut up, &target_host, target_port).await.is_err() {
            send_rst(&tuple, guest_mac, &tx_frame, &sessions).await;
            bail!("SOCKS5 gateway connect failed for {}:{}", target_host, target_port);
        }
    }

    if let Some(first) = initial_chunk {
        if up.write_all(&first).await.is_err() {
            send_rst(&tuple, guest_mac, &tx_frame, &sessions).await;
            return Ok(());
        }
    }

    let (mut up_r, mut up_w) = up.into_split();

    let w_task = tokio::spawn(async move {
        while let Some(bytes) = rx_from_guest.recv().await {
            if up_w.write_all(&bytes).await.is_err() {
                break;
            }
        }
    });

    let mut buf = [0u8; 1380];
    loop {
        match up_r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let (seq_now, ack_now) = {
                    let mut guard = sessions.lock().await;
                    let Some(st) = guard.get_mut(&tuple) else { break; };
                    let s = st.gw_seq;
                    st.gw_seq = st.gw_seq.wrapping_add(n as u32);
                    (s, st.guest_seq)
                };
                let seg = build_tcp_segment(
                    tuple.dst_port,
                    tuple.src_port,
                    tuple.dst_ip,
                    tuple.src_ip,
                    seq_now,
                    ack_now,
                    0x18, // PSH+ACK
                    &buf[..n],
                );
                let _ = tx_frame.send(build_ipv4_packet(
                    GW_MAC,
                    guest_mac,
                    tuple.dst_ip,
                    tuple.src_ip,
                    6,
                    &seg,
                ));
            }
        }
    }

    w_task.abort();

    // Send FIN+ACK cleanly to guest on upstream EOF
    if let Some((gseq, aseq)) = {
        let mut guard = sessions.lock().await;
        guard.remove(&tuple).map(|st| (st.gw_seq, st.guest_seq))
    } {
        let fin = build_tcp_segment(
            tuple.dst_port,
            tuple.src_port,
            tuple.dst_ip,
            tuple.src_ip,
            gseq,
            aseq,
            0x11,
            &[],
        );
        let _ = tx_frame.send(build_ipv4_packet(
            GW_MAC,
            guest_mac,
            tuple.dst_ip,
            tuple.src_ip,
            6,
            &fin,
        ));
    }

    Ok(())
}

async fn spawn_host_to_guest_tcp(
    host_cli: tokio::net::TcpStream,
    host_sport: u16,
    guest_mac: [u8; 6],
    tx_frame: mpsc::UnboundedSender<Vec<u8>>,
    sessions: Arc<Mutex<HashMap<TcpTuple, TcpSessionState>>>,
) {
    let tuple = TcpTuple {
        src_ip: GUEST_IP,
        src_port: 22,
        dst_ip: GW_IP,
        dst_port: host_sport,
    };
    let (tx_up, mut rx_up) = mpsc::unbounded_channel::<Vec<u8>>();
    let gw_isn = 0x5555_0000u32.wrapping_add(host_sport as u32);

    sessions.lock().await.insert(
        tuple.clone(),
        TcpSessionState {
            guest_seq: 0,
            gw_seq: gw_isn.wrapping_add(1),
            tx_to_upstream: tx_up,
        },
    );

    let syn = build_tcp_segment(host_sport, 22, GW_IP, GUEST_IP, gw_isn, 0, 0x02, &[]);
    let _ = tx_frame.send(build_ipv4_packet(GW_MAC, guest_mac, GW_IP, GUEST_IP, 6, &syn));

    let (mut hr, mut hw) = host_cli.into_split();
    tokio::spawn(async move {
        while let Some(d) = rx_up.recv().await {
            if hw.write_all(&d).await.is_err() {
                break;
            }
        }
    });

    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        let mut buf = [0u8; 1380];
        loop {
            match hr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let (seq_now, ack_now) = {
                        let mut guard = sessions.lock().await;
                        let Some(st) = guard.get_mut(&tuple) else { break; };
                        let s = st.gw_seq;
                        st.gw_seq = st.gw_seq.wrapping_add(n as u32);
                        (s, st.guest_seq)
                    };
                    let seg = build_tcp_segment(host_sport, 22, GW_IP, GUEST_IP, seq_now, ack_now, 0x18, &buf[..n]);
                    let _ = tx_frame.send(build_ipv4_packet(GW_MAC, guest_mac, GW_IP, GUEST_IP, 6, &seg));
                }
            }
        }
        sessions.lock().await.remove(&tuple);
    });
}

async fn send_rst(
    tuple: &TcpTuple,
    guest_mac: [u8; 6],
    tx_frame: &mpsc::UnboundedSender<Vec<u8>>,
    sessions: &Arc<Mutex<HashMap<TcpTuple, TcpSessionState>>>,
) {
    if let Some(st) = sessions.lock().await.remove(tuple) {
        let rst = build_tcp_segment(
            tuple.dst_port,
            tuple.src_port,
            tuple.dst_ip,
            tuple.src_ip,
            st.gw_seq,
            st.guest_seq,
            0x14, // RST+ACK
            &[],
        );
        let _ = tx_frame.send(build_ipv4_packet(
            GW_MAC,
            guest_mac,
            tuple.dst_ip,
            tuple.src_ip,
            6,
            &rst,
        ));
    }
}

async fn socks5_unix_connect(sock: &mut UnixStream, host: &str, port: u16) -> Result<()> {
    sock.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut rep = [0u8; 2];
    sock.read_exact(&mut rep).await?;
    if rep[0] != 0x05 || rep[1] != 0x00 {
        bail!("SOCKS5 greeting failed");
    }
    let hb = host.as_bytes();
    let mut req = vec![0x05, 0x01, 0x00, 0x03, hb.len() as u8];
    req.extend_from_slice(hb);
    req.push((port >> 8) as u8);
    req.push(port as u8);
    sock.write_all(&req).await?;

    let mut hdr = [0u8; 4];
    sock.read_exact(&mut hdr).await?;
    if hdr[1] != 0x00 {
        bail!("SOCKS5 CONNECT failed code {}", hdr[1]);
    }
    match hdr[3] {
        0x01 => {
            let mut b = [0u8; 6];
            sock.read_exact(&mut b).await?;
        }
        0x03 => {
            let mut l = [0u8; 1];
            sock.read_exact(&mut l).await?;
            let mut b = vec![0u8; l[0] as usize + 2];
            sock.read_exact(&mut b).await?;
        }
        0x04 => {
            let mut b = [0u8; 18];
            sock.read_exact(&mut b).await?;
        }
        _ => {}
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// DHCPv4 & DNS UDP packet builders/parsers
// ---------------------------------------------------------------------------
fn handle_dhcp_request(data: &[u8], client_mac: [u8; 6]) -> Option<Vec<u8>> {
    if data.len() < 240 || data[0] != 1 {
        return None;
    }
    let xid = &data[4..8];
    let mut msg_type = 0u8;
    let mut i = 240usize;
    while i < data.len() {
        let opt = data[i];
        if opt == 255 {
            break;
        }
        if opt == 0 {
            i += 1;
            continue;
        }
        if i + 1 >= data.len() {
            break;
        }
        let olen = data[i + 1] as usize;
        if i + 2 + olen > data.len() {
            break;
        }
        if opt == 53 && olen >= 1 {
            msg_type = data[i + 2];
        }
        i += 2 + olen;
    }
    let reply_type = match msg_type {
        1 => 2u8, // DISCOVER -> OFFER
        3 => 5u8, // REQUEST -> ACK
        _ => return None,
    };

    let mut pkt = vec![0u8; 240];
    pkt[0] = 2; // BOOTREPLY
    pkt[1] = 1; // Ethernet
    pkt[2] = 6; // HLEN
    pkt[4..8].copy_from_slice(xid);
    pkt[16..20].copy_from_slice(&GUEST_IP);
    pkt[20..24].copy_from_slice(&GW_IP);
    pkt[28..34].copy_from_slice(&client_mac);
    pkt[236..240].copy_from_slice(&[99, 130, 83, 99]); // DHCP magic cookie

    // Option 53: DHCP Message Type
    pkt.extend_from_slice(&[53, 1, reply_type]);
    // Option 54: Server Identifier
    pkt.extend_from_slice(&[54, 4, GW_IP[0], GW_IP[1], GW_IP[2], GW_IP[3]]);
    // Option 1: Subnet Mask
    pkt.extend_from_slice(&[1, 4, 255, 255, 255, 0]);
    // Option 3: Router
    pkt.extend_from_slice(&[3, 4, GW_IP[0], GW_IP[1], GW_IP[2], GW_IP[3]]);
    // Option 6: DNS
    pkt.extend_from_slice(&[6, 4, DNS_IP[0], DNS_IP[1], DNS_IP[2], DNS_IP[3]]);
    // Option 51: Lease Time (86400s)
    pkt.extend_from_slice(&[51, 4, 0x00, 0x01, 0x51, 0x80]);
    pkt.push(255); // End
    Some(pkt)
}

async fn handle_dns_udp_query(
    data: &[u8],
    _mode: &GatewayMode,
    next_id: &mut u16,
    dns_map: &Arc<Mutex<HashMap<[u8; 4], String>>>,
) -> (String, u16, Option<Vec<u8>>) {
    let txid = [data[0], data[1]];
    let mut pos = 12usize;
    let mut labels = Vec::new();
    while pos < data.len() {
        let len = data[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if pos + len > data.len() {
            return (String::new(), 0, None);
        }
        labels.push(String::from_utf8_lossy(&data[pos..pos + len]).to_string());
        pos += len;
    }
    if pos + 4 > data.len() {
        return (String::new(), 0, None);
    }
    let qtype = u16::from_be_bytes([data[pos], data[pos + 1]]);
    let q_end = pos + 4;
    let domain = labels.join(".");

    // Allocate synthetic RFC 2544 benchmarking IP (198.18.X.Y) mapped back to domain!
    let idx = *next_id;
    *next_id = next_id.wrapping_add(1).max(1);
    let synth_ip = [198, 18, ((idx >> 8) as u8), (idx as u8)];
    dns_map.lock().await.insert(synth_ip, domain.clone());

    let mut rep = Vec::with_capacity(q_end + 64);
    rep.extend_from_slice(&txid);
    rep.extend_from_slice(&[0x81, 0x80]); // Standard query response, no error
    rep.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
    let ancount = if matches!(qtype, 1 | 15 | 16 | 28) { 1u16 } else { 0u16 };
    rep.extend_from_slice(&ancount.to_be_bytes());
    rep.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // NS/AR = 0
    rep.extend_from_slice(&data[12..q_end]);
    match qtype {
        1 => {
            // A record -> synthetic 198.18.X.Y
            rep.extend_from_slice(&[
                0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
            ]);
            rep.extend_from_slice(&synth_ip);
        }
        28 => {
            // AAAA record -> synthetic fd00:198:18::X:Y
            rep.extend_from_slice(&[
                0xc0, 0x0c, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x10,
                0xfd, 0x00, 0x01, 0x98, 0x00, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                synth_ip[0], synth_ip[1], synth_ip[2], synth_ip[3],
            ]);
        }
        16 => {
            // TXT record -> synthetic SPF/status string
            let txt = b"v=spf1 ~all";
            let rdlen = (1 + txt.len()) as u16;
            rep.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c]);
            rep.extend_from_slice(&rdlen.to_be_bytes());
            rep.push(txt.len() as u8);
            rep.extend_from_slice(txt);
        }
        15 => {
            // MX record -> preference 10, mail.<domain>
            let mut mx_name = vec![4u8];
            mx_name.extend_from_slice(b"mail");
            mx_name.extend_from_slice(&[0xc0, 0x0c]); // pointer to domain
            let rdlen = (2 + mx_name.len()) as u16;
            rep.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x0f, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c]);
            rep.extend_from_slice(&rdlen.to_be_bytes());
            rep.extend_from_slice(&10u16.to_be_bytes());
            rep.extend_from_slice(&mx_name);
        }
        _ => {}
    }
    (domain, qtype, Some(rep))
}

// ---------------------------------------------------------------------------
// Raw L2/L3/L4 frame builders & checksum helpers
// ---------------------------------------------------------------------------
fn build_arp_reply(dst_mac: [u8; 6], dst_ip: [u8; 4], src_mac: [u8; 6], src_ip: [u8; 4]) -> Vec<u8> {
    let mut f = Vec::with_capacity(42);
    f.extend_from_slice(&dst_mac);
    f.extend_from_slice(&src_mac);
    f.extend_from_slice(&0x0806u16.to_be_bytes());
    f.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]); // Ethernet/IPv4/Reply
    f.extend_from_slice(&src_mac);
    f.extend_from_slice(&src_ip);
    f.extend_from_slice(&dst_mac);
    f.extend_from_slice(&dst_ip);
    f
}

fn build_ipv4_packet(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    proto: u8,
    l4_payload: &[u8],
) -> Vec<u8> {
    let total_len = 20 + l4_payload.len();
    let mut f = Vec::with_capacity(14 + total_len);
    f.extend_from_slice(&dst_mac);
    f.extend_from_slice(&src_mac);
    f.extend_from_slice(&0x0800u16.to_be_bytes());

    let hdr_start = f.len();
    f.push(0x45); // v4, ihl=5
    f.push(0);
    f.extend_from_slice(&(total_len as u16).to_be_bytes());
    f.extend_from_slice(&0x1234u16.to_be_bytes());
    f.extend_from_slice(&0x4000u16.to_be_bytes()); // DF
    f.push(64); // TTL
    f.push(proto);
    f.extend_from_slice(&[0, 0]); // checksum placeholder
    f.extend_from_slice(&src_ip);
    f.extend_from_slice(&dst_ip);
    let csum = inet_checksum(&f[hdr_start..hdr_start + 20]);
    f[hdr_start + 10..hdr_start + 12].copy_from_slice(&csum.to_be_bytes());
    f.extend_from_slice(l4_payload);
    f
}

fn build_udp_segment(sport: u16, dport: u16, src_ip: [u8; 4], dst_ip: [u8; 4], data: &[u8]) -> Vec<u8> {
    let len = (8 + data.len()) as u16;
    let mut u = Vec::with_capacity(len as usize);
    u.extend_from_slice(&sport.to_be_bytes());
    u.extend_from_slice(&dport.to_be_bytes());
    u.extend_from_slice(&len.to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(data);
    let csum = pseudo_checksum(src_ip, dst_ip, 17, &u);
    u[6..8].copy_from_slice(&csum.to_be_bytes());
    u
}

#[allow(clippy::too_many_arguments)]
fn build_tcp_segment(
    sport: u16,
    dport: u16,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    seq: u32,
    ack: u32,
    flags: u8,
    data: &[u8],
) -> Vec<u8> {
    let mut t = Vec::with_capacity(20 + data.len());
    t.extend_from_slice(&sport.to_be_bytes());
    t.extend_from_slice(&dport.to_be_bytes());
    t.extend_from_slice(&seq.to_be_bytes());
    t.extend_from_slice(&ack.to_be_bytes());
    t.push(0x50); // data offset = 5 (20 bytes)
    t.push(flags);
    t.extend_from_slice(&65535u16.to_be_bytes()); // window
    t.extend_from_slice(&[0, 0]); // checksum placeholder
    t.extend_from_slice(&[0, 0]); // urgent ptr
    t.extend_from_slice(data);
    let csum = pseudo_checksum(src_ip, dst_ip, 6, &t);
    t[16..18].copy_from_slice(&csum.to_be_bytes());
    t
}

fn inet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in data.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]]) as u32
        } else {
            (chunk[0] as u32) << 8
        };
        sum += word;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn pseudo_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], proto: u8, payload: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    sum += u16::from_be_bytes([src_ip[0], src_ip[1]]) as u32;
    sum += u16::from_be_bytes([src_ip[2], src_ip[3]]) as u32;
    sum += u16::from_be_bytes([dst_ip[0], dst_ip[1]]) as u32;
    sum += u16::from_be_bytes([dst_ip[2], dst_ip[3]]) as u32;
    sum += proto as u32;
    sum += payload.len() as u32;
    for chunk in payload.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]]) as u32
        } else {
            (chunk[0] as u32) << 8
        };
        sum += word;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn log_gateway_event(path: &Path, protocol: &str, host: &str, port: u16) {
    if let Some(p) = path.parent() {
        let _ = fs::create_dir_all(p);
    }
    let rec = serde_json::json!({
        "timestamp": crate::utils::timestamps::now_rfc3339(),
        "protocol": protocol,
        "target_host": host,
        "target_port": port,
    });
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{}", rec);
    }
}

/// Create/open a standard libpcap (LINKTYPE_ETHERNET = 1) capture file for live KVM gateway traffic.
fn init_gateway_pcap_writer(path: &Path) -> Option<Arc<StdMutex<File>>> {
    if let Some(p) = path.parent() {
        let _ = fs::create_dir_all(p);
    }
    let need_hdr = fs::metadata(path).map(|m| m.len() < 24).unwrap_or(true);
    let mut f = OpenOptions::new().create(true).append(true).open(path).ok()?;
    if need_hdr {
        // Libpcap global header: magic 0xa1b2c3d4, ver 2.4, zone 0, sigfigs 0, snaplen 65535, linktype 1
        let mut hdr = Vec::with_capacity(24);
        hdr.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
        hdr.extend_from_slice(&2u16.to_le_bytes());
        hdr.extend_from_slice(&4u16.to_le_bytes());
        hdr.extend_from_slice(&0i32.to_le_bytes());
        hdr.extend_from_slice(&0u32.to_le_bytes());
        hdr.extend_from_slice(&65535u32.to_le_bytes());
        hdr.extend_from_slice(&1u32.to_le_bytes());
        let _ = f.write_all(&hdr);
        let _ = f.flush();
    }
    Some(Arc::new(StdMutex::new(f)))
}

fn write_pcap_packet(writer: &Arc<StdMutex<File>>, frame: &[u8]) {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let ts_sec = dur.as_secs() as u32;
    let ts_usec = dur.subsec_micros();
    let cap_len = (frame.len().min(65535)) as u32;
    if let Ok(mut f) = writer.lock() {
        let _ = f.write_all(&ts_sec.to_le_bytes());
        let _ = f.write_all(&ts_usec.to_le_bytes());
        let _ = f.write_all(&cap_len.to_le_bytes());
        let _ = f.write_all(&(frame.len() as u32).to_le_bytes());
        let _ = f.write_all(&frame[..cap_len as usize]);
    }
}

/// Extract SNI hostname and short JA3-style TLS ClientHello fingerprint (SHA-256 prefix)
/// from a raw TLS ClientHello record without external dependencies.
pub fn extract_tls_client_hello(data: &[u8]) -> Option<(Option<String>, String)> {
    if data.len() < 44 || data[0] != 0x16 || data[1] != 0x03 || data[5] != 0x01 {
        return None;
    }
    // Handshake starts at offset 5: type(1), len(3), client_version(2), random(32)
    let client_ver = u16::from_be_bytes([data[9], data[10]]);
    let mut pos = 43usize;
    if pos >= data.len() {
        return None;
    }
    let sid_len = data[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > data.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    if pos + cs_len > data.len() {
        return None;
    }
    let mut ciphers = Vec::new();
    for c in data[pos..pos + cs_len].chunks_exact(2) {
        let code = u16::from_be_bytes([c[0], c[1]]);
        if !is_grease(code) {
            ciphers.push(code.to_string());
        }
    }
    pos += cs_len;
    if pos >= data.len() {
        return None;
    }
    let comp_len = data[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > data.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(data.len());

    let mut exts = Vec::new();
    let mut sni: Option<String> = None;

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let ext_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if !is_grease(ext_type) {
            exts.push(ext_type.to_string());
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            // server_name extension
            let sni_data = &data[pos..pos + ext_len];
            if sni_data.len() >= 5 && sni_data[2] == 0x00 {
                let name_len = u16::from_be_bytes([sni_data[3], sni_data[4]]) as usize;
                if 5 + name_len <= sni_data.len() {
                    let s = String::from_utf8_lossy(&sni_data[5..5 + name_len]).to_string();
                    if !s.is_empty() {
                        sni = Some(s);
                    }
                }
            }
        }
        pos += ext_len;
    }

    let ja3_raw = format!("{},{},{}", client_ver, ciphers.join("-"), exts.join("-"));
    let digest = Sha256::digest(ja3_raw.as_bytes());
    let ja3_short = hex::encode(&digest[..8]);
    Some((sni, ja3_short))
}

fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && ((v >> 8) == (v & 0xff))
}
