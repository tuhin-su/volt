use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader as TokioBufReader};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::mpsc;

use crate::backend::kvm::KvmLauncher;
use crate::backend::BackendKind;
use crate::core::case::Case;
use crate::evidence::vault::EvidenceVault;
use crate::hwgen::HardwareProfile;
use crate::sandbox::{seccomp, SandboxLauncher, SandboxMounts};
use crate::screenshot::ScreenshotEngine;
use crate::utils::crypto::sha256_file;
use crate::utils::timestamps::now_rfc3339;

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

#[derive(Clone)]
pub enum McpIsolationRunner {
    /// Execute strictly inside `bwrap` sandbox (preferring `nsenter` into live keepalive PID when allowed,
    /// falling back to `bwrap` with identical isolation/mounts/seccomp/proxy — never host shell).
    Sandbox {
        case_dir: PathBuf,
        profile: HardwareProfile,
        proxy: String,
        headless: bool,
        ephemeral: bool,
        keepalive_pid: Option<u32>,
        use_nsenter: bool,
    },
    /// Execute inside running Podman container (`podman exec <cname> /bin/sh -c ...`).
    Podman { case_name: String },
    /// Execute inside running KVM VM over forwarded `--ssh-port`.
    Kvm {
        case_dir: PathBuf,
        ssh_port: Option<u16>,
    },
    /// Deterministic test-only runner for unit/protocol tests.
    #[cfg(test)]
    Mock(Arc<dyn Fn(&str) -> (i32, String, String) + Send + Sync>),
}

impl std::fmt::Debug for McpIsolationRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            McpIsolationRunner::Sandbox { case_dir, use_nsenter, .. } => f
                .debug_struct("Sandbox")
                .field("case_dir", case_dir)
                .field("use_nsenter", use_nsenter)
                .finish(),
            McpIsolationRunner::Podman { case_name } => {
                f.debug_struct("Podman").field("case_name", case_name).finish()
            }
            McpIsolationRunner::Kvm { case_dir, ssh_port } => f
                .debug_struct("Kvm")
                .field("case_dir", case_dir)
                .field("ssh_port", ssh_port)
                .finish(),
            #[cfg(test)]
            McpIsolationRunner::Mock(_) => f.write_str("Mock(...)"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpAuditRecord {
    pub timestamp: String,
    pub tool: String,
    pub args: Value,
    pub exit_code: i32,
    pub duration_ms: u128,
    pub summary: String,
}

#[derive(Debug, Clone)]
pub struct McpServerHandle {
    pub http_url: String,
    pub http_port: u16,
    pub unix_socket: PathBuf,
    pub config_path: PathBuf,
    pub bearer_token: Option<String>,
    pub running: Arc<AtomicBool>,
}

impl McpServerHandle {
    pub fn stop(&self) {
        self.running.store(false, Ordering::Relaxed);
        if self.unix_socket.exists() {
            let _ = fs::remove_file(&self.unix_socket);
        }
    }
}

pub struct McpRuntime {
    pub case: Case,
    pub backend: BackendKind,
    pub runner: McpIsolationRunner,
    pub vault: Arc<EvidenceVault>,
    pub audit_log_path: PathBuf,
    pub observer_tx: mpsc::UnboundedSender<String>,
    pub bearer_token: Option<String>,
    pub session_id: String,
}

impl McpRuntime {
    pub fn new(
        case: Case,
        backend: BackendKind,
        runner: McpIsolationRunner,
        vault: Arc<EvidenceVault>,
        observer_tx: mpsc::UnboundedSender<String>,
        bearer_token: Option<String>,
    ) -> Self {
        let audit_log_path = case.evidence_dir().join("mcp_audit.jsonl");
        Self {
            case,
            backend,
            runner,
            vault,
            audit_log_path,
            observer_tx,
            bearer_token,
            session_id: uuid::Uuid::new_v4().simple().to_string(),
        }
    }

    fn emit_observer(&self, line: &str) {
        let _ = self.observer_tx.send(line.to_string());
    }

    fn append_audit(&self, rec: &McpAuditRecord) {
        if let Some(p) = self.audit_log_path.parent() {
            let _ = fs::create_dir_all(p);
        }
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&self.audit_log_path) {
            if let Ok(j) = serde_json::to_string(rec) {
                let _ = writeln!(f, "{}", j);
            }
        }
        let digest_payload = format!(
            "{}|exit={}|{}",
            rec.tool, rec.exit_code, rec.summary
        );
        let _ = self.vault.record_event("MCP_TOOL_CALL", &digest_payload);
    }
}

/// Probe whether `nsenter` into a rootless `bwrap` child works in the current kernel/container.
pub fn probe_nsenter_sandbox(pid: u32, unshared_net: bool) -> bool {
    let mut args = vec![
        "--preserve-credentials".to_string(),
        "-t".to_string(),
        pid.to_string(),
        "-U".to_string(),
        "-m".to_string(),
        "-p".to_string(),
        "-i".to_string(),
        "-u".to_string(),
    ];
    if unshared_net {
        args.push("-n".to_string());
    }
    args.extend(["/bin/sh".to_string(), "-c".to_string(), "true".to_string()]);
    Command::new("nsenter")
        .args(&args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Execute a shell command strictly inside the isolated backend box (with timeout enforcement).
pub fn exec_in_box(
    runner: &McpIsolationRunner,
    command: &str,
    workdir: Option<&str>,
    timeout_secs: u64,
) -> Result<(i32, String, String)> {
    let wrapped_cmd = match workdir.filter(|w| !w.trim().is_empty()) {
        Some(wd) => format!("cd {} && {}", shell_single_quote(wd), command),
        None => command.to_string(),
    };

    match runner {
        #[cfg(test)]
        McpIsolationRunner::Mock(f) => Ok(f(&wrapped_cmd)),
        McpIsolationRunner::Sandbox {
            case_dir,
            profile,
            proxy,
            headless,
            ephemeral,
            keepalive_pid,
            use_nsenter,
        } => {
            if *use_nsenter {
                if let Some(pid) = keepalive_pid {
                    let mut ns_args = vec![
                        "--preserve-credentials".to_string(),
                        "-t".to_string(),
                        pid.to_string(),
                        "-U".to_string(),
                        "-m".to_string(),
                        "-p".to_string(),
                        "-i".to_string(),
                        "-u".to_string(),
                    ];
                    if proxy != "none" && !proxy.is_empty() {
                        ns_args.push("-n".to_string());
                    }
                    let inner = format!(
                        "export HOME=/root PATH=/volt-shims:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin; {}",
                        wrapped_cmd
                    );
                    ns_args.extend(["/bin/sh".to_string(), "-c".to_string(), inner]);
                    return run_child_with_timeout("nsenter", &ns_args, timeout_secs);
                }
            }

            use std::os::fd::AsRawFd;
            let mounts = SandboxMounts::prepare(case_dir, profile)?;
            let seccomp_fd = seccomp::create_seccomp_fd().ok().flatten();
            let launcher = SandboxLauncher::new(case_dir, profile.clone())
                .with_proxy(proxy)
                .with_headless(*headless)
                .with_ephemeral(*ephemeral);
            let bwrap_args = launcher.build_bwrap_args_with_seccomp(
                &mounts,
                Some(&wrapped_cmd),
                seccomp_fd.as_ref().map(|f| f.as_raw_fd()),
            );
            let res = run_child_with_timeout("bwrap", &bwrap_args, timeout_secs);
            drop(seccomp_fd);
            res
        }
        McpIsolationRunner::Podman { case_name } => {
            let cname = crate::backend::podman::container_name_for_case(case_name);
            let script = format!(
                "for so in /tmp/volt_tproxy_*.so; do [ -f \"$so\" ] && export LD_PRELOAD=\"$so${{LD_PRELOAD:+:$LD_PRELOAD}}\"; done; export HOME=/root; exec /bin/sh -c {}",
                shell_single_quote(&wrapped_cmd)
            );
            let args = vec![
                "exec".to_string(),
                cname,
                "/bin/sh".to_string(),
                "-c".to_string(),
                script,
            ];
            run_child_with_timeout("podman", &args, timeout_secs)
        }
        McpIsolationRunner::Kvm { ssh_port, .. } => {
            let Some(port) = ssh_port else {
                bail!("KVM --mcp shell execution requires '--ssh-port <PORT>' (with sshd enabled inside VM, e.g. '--cloud-init --ssh-port 2222')");
            };
            let args = vec![
                "-o".to_string(),
                "BatchMode=yes".to_string(),
                "-o".to_string(),
                "StrictHostKeyChecking=no".to_string(),
                "-o".to_string(),
                "UserKnownHostsFile=/dev/null".to_string(),
                "-o".to_string(),
                "ConnectTimeout=5".to_string(),
                "-p".to_string(),
                port.to_string(),
                "root@127.0.0.1".to_string(),
                wrapped_cmd,
            ];
            run_child_with_timeout("ssh", &args, timeout_secs)
        }
    }
}

fn run_child_with_timeout(bin: &str, args: &[String], timeout_secs: u64) -> Result<(i32, String, String)> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .with_context(|| format!("Failed to spawn isolated runner '{}'", bin))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_handle = std::thread::spawn(move || -> String {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });
    let err_handle = std::thread::spawn(move || -> String {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1).min(600));
    let mut timed_out = false;
    let exit_code = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.code().unwrap_or(-1),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break 124;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => break -1,
        }
    };

    let stdout = out_handle.join().unwrap_or_default();
    let mut stderr = err_handle.join().unwrap_or_default();
    if timed_out {
        stderr.push_str(&format!("\n[VOLT MCP] Command timed out after {}s", timeout_secs));
    }
    Ok((exit_code, truncate_output(&stdout, 32768), truncate_output(&stderr, 16384)))
}

fn truncate_output(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!(
        "{}\n... [truncated {} bytes]",
        &s[..end],
        s.len().saturating_sub(end)
    )
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

// ---------------------------------------------------------------------------
// MCP Server Startup (HTTP Streamable + Unix Socket Bridge)
// ---------------------------------------------------------------------------

pub async fn start_mcp_server(
    runtime: Arc<McpRuntime>,
    requested_port: Option<u16>,
) -> Result<McpServerHandle> {
    let mcp_dir = runtime.case.dir.join("mcp");
    fs::create_dir_all(&mcp_dir)?;

    let unix_socket = mcp_dir.join("mcp.sock");
    if unix_socket.exists() {
        let _ = fs::remove_file(&unix_socket);
    }
    let std_unix = std::os::unix::net::UnixListener::bind(&unix_socket)
        .with_context(|| format!("Failed to bind MCP Unix socket {}", unix_socket.display()))?;
    std_unix.set_nonblocking(true)?;
    let unix_listener = UnixListener::from_std(std_unix)?;

    let bind_port = requested_port.unwrap_or(0);
    let tcp_listener = TcpListener::bind(("127.0.0.1", bind_port))
        .await
        .with_context(|| format!("Failed to bind MCP HTTP server on 127.0.0.1:{}", bind_port))?;
    let http_port = tcp_listener.local_addr()?.port();
    let http_url = format!("http://127.0.0.1:{}/mcp", http_port);

    let config_path = mcp_dir.join("mcp_client_config.json");
    let mut client_cfg = json!({
        "mcpServers": {
            "volt-box-http": {
                "url": http_url,
                "transport": "streamable-http"
            },
            "volt-box-stdio": {
                "command": "volt",
                "args": ["mcp-bridge", runtime.case.metadata.case_name]
            }
        }
    });
    if let Some(ref tok) = runtime.bearer_token {
        client_cfg["mcpServers"]["volt-box-http"]["headers"] = json!({
            "Authorization": format!("Bearer {}", tok)
        });
    }
    fs::write(&config_path, serde_json::to_string_pretty(&client_cfg)?)?;

    let running = Arc::new(AtomicBool::new(true));

    // Spawn TCP HTTP JSON-RPC listener
    let rt_http = runtime.clone();
    let run_http = running.clone();
    tokio::spawn(async move {
        while run_http.load(Ordering::Relaxed) {
            tokio::select! {
                res = tcp_listener.accept() => {
                    if let Ok((stream, _)) = res {
                        let rt = rt_http.clone();
                        tokio::spawn(async move {
                            let _ = handle_http_mcp_connection(stream, rt).await;
                        });
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(150)) => {}
            }
        }
    });

    // Spawn Unix Socket JSON-RPC listener (for `volt mcp-bridge`)
    let rt_unix = runtime.clone();
    let run_unix = running.clone();
    tokio::spawn(async move {
        while run_unix.load(Ordering::Relaxed) {
            tokio::select! {
                res = unix_listener.accept() => {
                    if let Ok((stream, _)) = res {
                        let rt = rt_unix.clone();
                        tokio::spawn(async move {
                            let _ = handle_unix_mcp_connection(stream, rt).await;
                        });
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(150)) => {}
            }
        }
    });

    Ok(McpServerHandle {
        http_url,
        http_port,
        unix_socket,
        config_path,
        bearer_token: runtime.bearer_token.clone(),
        running,
    })
}

async fn handle_http_mcp_connection(
    mut stream: tokio::net::TcpStream,
    runtime: Arc<McpRuntime>,
) -> Result<()> {
    let mut buf = Vec::with_capacity(8192);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp))
            .await
            .unwrap_or(Ok(0))?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 65536 {
            return Ok(());
        }
    };

    let hdr_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let first_line = hdr_str.lines().next().unwrap_or("");
    let mut fl_parts = first_line.split_whitespace();
    let method = fl_parts.next().unwrap_or("");
    let path = fl_parts.next().unwrap_or("/");

    // Optional Bearer auth check
    if let Some(ref expected) = runtime.bearer_token {
        let authorized = hdr_str.lines().any(|l| {
            if let Some((k, v)) = l.split_once(':') {
                k.trim().eq_ignore_ascii_case("authorization")
                    && v.trim() == format!("Bearer {}", expected)
            } else {
                false
            }
        });
        if !authorized {
            let body = "{\"error\":\"unauthorized\"}";
            let resp = format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            return Ok(());
        }
    }

    if method.eq_ignore_ascii_case("GET") && (path.starts_with("/mcp") || path.starts_with("/health")) {
        let body = json!({
            "status": "ok",
            "case": runtime.case.metadata.case_name,
            "backend": runtime.backend.as_str(),
            "mcp_protocol": MCP_PROTOCOL_VERSION,
            "isolation": "strict-inbox"
        })
        .to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            runtime.session_id,
            body.len(),
            body
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        return Ok(());
    }

    if !method.eq_ignore_ascii_case("POST") {
        let resp = "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = stream.write_all(resp.as_bytes()).await;
        return Ok(());
    }

    let content_length: usize = hdr_str
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0)
        .min(8 * 1024 * 1024);

    let body_start = header_end + 4;
    while buf.len() < body_start + content_length {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp))
            .await
            .unwrap_or(Ok(0))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body_bytes = &buf[body_start..(body_start + content_length).min(buf.len())];
    let body_text = String::from_utf8_lossy(body_bytes);

    let (status_code, resp_json_opt) = process_jsonrpc_payload(&runtime, &body_text).await;
    if let Some(resp_val) = resp_json_opt {
        let body = resp_val.to_string();
        let resp = format!(
            "HTTP/1.1 {} OK\r\nContent-Type: application/json\r\nMcp-Session-Id: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            status_code,
            runtime.session_id,
            body.len(),
            body
        );
        let _ = stream.write_all(resp.as_bytes()).await;
    } else {
        let resp = format!(
            "HTTP/1.1 202 Accepted\r\nMcp-Session-Id: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            runtime.session_id
        );
        let _ = stream.write_all(resp.as_bytes()).await;
    }
    Ok(())
}

async fn handle_unix_mcp_connection(
    stream: tokio::net::UnixStream,
    runtime: Arc<McpRuntime>,
) -> Result<()> {
    let (r, mut w) = stream.into_split();
    let mut reader = TokioBufReader::new(r);
    let mut line = String::new();
    while reader.read_line(&mut line).await? > 0 {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            let (_, resp_opt) = process_jsonrpc_payload(&runtime, trimmed).await;
            if let Some(resp) = resp_opt {
                let s = format!("{}\n", resp);
                if w.write_all(s.as_bytes()).await.is_err() {
                    break;
                }
                let _ = w.flush().await;
            }
        }
        line.clear();
    }
    Ok(())
}

/// Stdio-to-Unix-socket MCP bridge (`volt mcp-bridge <CASE>`).
pub fn run_stdio_bridge(case_dir: &Path) -> Result<()> {
    let sock_path = case_dir.join("mcp/mcp.sock");
    if !sock_path.exists() {
        bail!(
            "No active MCP socket at '{}'. Start the box first with: volt start <CASE> --mcp",
            sock_path.display()
        );
    }
    let mut stream = StdUnixStream::connect(&sock_path)
        .with_context(|| format!("Failed to connect to MCP socket {}", sock_path.display()))?;
    let mut sock_read = stream.try_clone()?;

    let out_thread = std::thread::spawn(move || {
        let mut br = BufReader::new(&mut sock_read);
        let mut stdout = std::io::stdout();
        let mut line = String::new();
        while br.read_line(&mut line).unwrap_or(0) > 0 {
            let _ = stdout.write_all(line.as_bytes());
            let _ = stdout.flush();
            line.clear();
        }
    });

    let stdin = std::io::stdin();
    for line in BufReader::new(stdin.lock()).lines() {
        let Ok(l) = line else {
            break;
        };
        if l.trim().is_empty() {
            continue;
        }
        writeln!(stream, "{}", l)?;
        stream.flush()?;
    }
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let _ = out_thread.join();
    Ok(())
}

// ---------------------------------------------------------------------------
// JSON-RPC 2.0 Dispatcher & Sandboxed Tool Handlers
// ---------------------------------------------------------------------------

pub async fn process_jsonrpc_payload(runtime: &Arc<McpRuntime>, raw: &str) -> (u16, Option<Value>) {
    let parsed: Result<Value, _> = serde_json::from_str(raw);
    let Ok(val) = parsed else {
        return (
            200,
            Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": {"code": -32700, "message": "Parse error"}
            })),
        );
    };

    if let Some(arr) = val.as_array() {
        let mut resps = Vec::new();
        for item in arr {
            if let Some(r) = dispatch_single_rpc(runtime, item).await {
                resps.push(r);
            }
        }
        if resps.is_empty() {
            (202, None)
        } else {
            (200, Some(Value::Array(resps)))
        }
    } else {
        match dispatch_single_rpc(runtime, &val).await {
            Some(r) => (200, Some(r)),
            None => (202, None),
        }
    }
}

async fn dispatch_single_rpc(runtime: &Arc<McpRuntime>, req: &Value) -> Option<Value> {
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    // Notifications (no id) require no JSON-RPC response
    if id.is_none() || method.starts_with("notifications/") {
        return None;
    }
    let id = id.unwrap_or(Value::Null);

    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {
                "tools": { "listChanged": false }
            },
            "serverInfo": {
                "name": "volt-mcp-box",
                "version": env!("CARGO_PKG_VERSION")
            },
            "instructions": format!(
                "You are connected to an isolated VOLT {} environment (case '{}'). All commands and file operations execute strictly inside this box; there is zero direct host access. Install packages, run scripts, and explore inside '/root' or '/tmp' freely.",
                runtime.backend.as_str(),
                runtime.case.metadata.case_name
            )
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": mcp_tool_definitions() })),
        "tools/call" => {
            let name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            Ok(execute_mcp_tool(runtime, name, &args).await)
        }
        _ => Err((-32601, format!("Method '{}' not found", method))),
    };

    match result {
        Ok(res) => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": res
        })),
        Err((code, msg)) => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": code, "message": msg }
        })),
    }
}

pub fn mcp_tool_definitions() -> Value {
    json!([
        {
            "name": "shell_exec",
            "description": "Execute a shell command strictly inside the isolated VOLT box (install software, compile code, run tools). No host access outside the sandbox/container/VM.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": { "type": "string", "description": "Shell command to run inside the isolated box" },
                    "workdir": { "type": "string", "description": "Optional working directory inside box (default: /root)" },
                    "timeout_secs": { "type": "integer", "description": "Max execution seconds (default: 60)" }
                },
                "required": ["command"]
            }
        },
        {
            "name": "read_file",
            "description": "Read a file from inside the isolated VOLT box filesystem.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path inside the isolated box (e.g. /root/app.py)" },
                    "start_line": { "type": "integer", "description": "Optional 1-based start line" },
                    "end_line": { "type": "integer", "description": "Optional 1-based end line" }
                },
                "required": ["path"]
            }
        },
        {
            "name": "write_file",
            "description": "Create, overwrite, or append a file strictly inside the isolated VOLT box filesystem.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Target file path inside the box (e.g. /root/script.py)" },
                    "content": { "type": "string", "description": "UTF-8 file contents" },
                    "append": { "type": "boolean", "description": "Append instead of overwriting (default: false)" }
                },
                "required": ["path", "content"]
            }
        },
        {
            "name": "list_dir",
            "description": "List files and directories strictly inside the isolated VOLT box.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Directory inside box (default: /root)" }
                }
            }
        },
        {
            "name": "process_list",
            "description": "List running processes inside the isolated VOLT box.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "take_screenshot",
            "description": "Capture an isolated desktop/KVM display screenshot via VOLT screenshot engine.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "label": { "type": "string", "description": "Optional label for screenshot artifact" }
                }
            }
        },
        {
            "name": "env_manage",
            "description": "Inspect or update shared case environment variables synchronized with operator `volt join` terminals.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["list", "get", "set", "unset"] },
                    "key": { "type": "string" },
                    "value": { "type": "string" }
                },
                "required": ["action"]
            }
        },
        {
            "name": "case_info",
            "description": "Inspect current VOLT case metadata, backend isolation mode, hardware profile, and proxy configuration.",
            "inputSchema": { "type": "object", "properties": {} }
        }
    ])
}

async fn execute_mcp_tool(runtime: &Arc<McpRuntime>, tool: &str, args: &Value) -> Value {
    let t0 = Instant::now();
    let ts_short = chrono::Utc::now().format("%H:%M:%S");
    let preview_args = truncate_output(&args.to_string(), 140);
    runtime.emit_observer(&format!(
        "\x1b[2m[{}]\x1b[0m \x1b[1;36m🤖 AI ▶ {}\x1b[0m {}",
        ts_short, tool, preview_args
    ));

    let runner = runtime.runner.clone();
    let rt_clone = runtime.clone();
    let tool_name = tool.to_string();
    let args_clone = args.clone();

    let (exit_code, result_val, obs_summary): (i32, Value, String) = match tool {
        "shell_exec" => {
            let cmd = args_clone
                .get("command")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let wd = args_clone
                .get("workdir")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let timeout = args_clone
                .get("timeout_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(60);
            if cmd.trim().is_empty() {
                (-1, tool_err("Missing 'command'"), "missing command".to_string())
            } else {
                let res = tokio::task::spawn_blocking(move || {
                    exec_in_box(&runner, &cmd, wd.as_deref(), timeout)
                })
                .await
                .unwrap_or_else(|e| Err(anyhow::anyhow!("{}", e)));

                match res {
                    Ok((rc, out, err)) => {
                        let text = format!("exit_code: {}\n--- STDOUT ---\n{}\n--- STDERR ---\n{}", rc, out, err);
                        let sum = out.lines().next().unwrap_or(err.lines().next().unwrap_or(""));
                        (rc, tool_ok_or_rc(rc == 0, &text), truncate_output(sum, 100))
                    }
                    Err(e) => (-1, tool_err(&format!("Execution error: {}", e)), format!("err: {}", e)),
                }
            }
        }
        "read_file" => {
            let path = args_clone
                .get("path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let start = args_clone.get("start_line").and_then(|v| v.as_u64());
            let end = args_clone.get("end_line").and_then(|v| v.as_u64());
            if path.is_empty() {
                (-1, tool_err("Missing 'path'"), "missing path".to_string())
            } else {
                let cmd = match (start, end) {
                    (Some(s), Some(e)) => format!("sed -n '{},{}p' {}", s.max(1), e.max(s), shell_single_quote(&path)),
                    (Some(s), None) => format!("sed -n '{},$p' {}", s.max(1), shell_single_quote(&path)),
                    _ => format!("cat {}", shell_single_quote(&path)),
                };
                match tokio::task::spawn_blocking(move || exec_in_box(&runner, &cmd, None, 20)).await {
                    Ok(Ok((0, out, _))) => (0, tool_ok(&out), format!("read {} bytes from {}", out.len(), path)),
                    Ok(Ok((rc, _, err))) => (rc, tool_err(&err), truncate_output(&err, 80)),
                    Ok(Err(e)) => (-1, tool_err(&e.to_string()), e.to_string()),
                    Err(e) => (-1, tool_err(&e.to_string()), e.to_string()),
                }
            }
        }
        "write_file" => {
            let path = args_clone
                .get("path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let content = args_clone
                .get("content")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let append = args_clone.get("append").and_then(|v| v.as_bool()).unwrap_or(false);
            if path.is_empty() {
                (-1, tool_err("Missing 'path'"), "missing path".to_string())
            } else {
                let b64 = encode_base64(content.as_bytes());
                let op = if append { ">>" } else { ">" };
                let qpath = shell_single_quote(&path);
                let cmd = format!(
                    "mkdir -p \"$(dirname {p})\" && printf '%s' {b} | base64 -d {op} {p}",
                    p = qpath,
                    b = shell_single_quote(&b64),
                    op = op
                );
                let bytes_len = content.len();
                match tokio::task::spawn_blocking(move || exec_in_box(&runner, &cmd, None, 20)).await {
                    Ok(Ok((0, _, _))) => {
                        let msg = format!("Wrote {} bytes to {} inside isolated box", bytes_len, path);
                        (0, tool_ok(&msg), msg)
                    }
                    Ok(Ok((rc, _, err))) => (rc, tool_err(&err), truncate_output(&err, 80)),
                    Ok(Err(e)) => (-1, tool_err(&e.to_string()), e.to_string()),
                    Err(e) => (-1, tool_err(&e.to_string()), e.to_string()),
                }
            }
        }
        "list_dir" => {
            let path = args_clone
                .get("path")
                .and_then(|v| v.as_str())
                .unwrap_or("/root")
                .to_string();
            let cmd = format!("ls -la {}", shell_single_quote(&path));
            match tokio::task::spawn_blocking(move || exec_in_box(&runner, &cmd, None, 15)).await {
                Ok(Ok((0, out, _))) => (0, tool_ok(&out), format!("listed {}", path)),
                Ok(Ok((rc, _, err))) => (rc, tool_err(&err), truncate_output(&err, 80)),
                Ok(Err(e)) => (-1, tool_err(&e.to_string()), e.to_string()),
                Err(e) => (-1, tool_err(&e.to_string()), e.to_string()),
            }
        }
        "process_list" => {
            let cmd = "ps aux 2>/dev/null || ps -ef 2>/dev/null || ls /proc | grep -E '^[0-9]+$'".to_string();
            match tokio::task::spawn_blocking(move || exec_in_box(&runner, &cmd, None, 15)).await {
                Ok(Ok((rc, out, err))) => {
                    let body = if out.trim().is_empty() { err } else { out };
                    (rc, tool_ok_or_rc(rc == 0, &body), format!("ps exit={}", rc))
                }
                Ok(Err(e)) => (-1, tool_err(&e.to_string()), e.to_string()),
                Err(e) => (-1, tool_err(&e.to_string()), e.to_string()),
            }
        }
        "take_screenshot" => {
            let label = args_clone
                .get("label")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let cdir = rt_clone.case.dir.clone();
            let sdir = rt_clone.case.screenshots_dir();
            let bk = rt_clone.backend.clone();
            let res = tokio::task::spawn_blocking(move || -> Result<(PathBuf, String, Option<String>)> {
                if bk == BackendKind::Kvm && cdir.join("vm/qmp.sock").exists() {
                    let p = KvmLauncher::qmp_screendump(&cdir, label.as_deref())?;
                    let sha = sha256_file(&p)?;
                    let b64 = if p.extension().and_then(|e| e.to_str()) == Some("png") {
                        fs::read(&p).ok().map(|b| encode_base64(&b))
                    } else {
                        None
                    };
                    Ok((p, sha, b64))
                } else {
                    let engine = ScreenshotEngine::new(&sdir);
                    let rec = engine.capture("mcp", label.as_deref())?;
                    let p = sdir.join(&rec.filename);
                    let b64 = fs::read(&p).ok().map(|b| encode_base64(&b));
                    Ok((p, rec.sha256, b64))
                }
            })
            .await;

            match res {
                Ok(Ok((path, sha, b64_opt))) => {
                    let mut content = vec![json!({
                        "type": "text",
                        "text": format!("Captured screenshot: {} (sha256: {})", path.display(), sha)
                    })];
                    if let Some(b64) = b64_opt {
                        content.push(json!({
                            "type": "image",
                            "data": b64,
                            "mimeType": "image/png"
                        }));
                    }
                    (0, json!({ "content": content, "isError": false }), format!("shot={}", sha))
                }
                Ok(Err(e)) => (-1, tool_err(&format!("Screenshot error: {}", e)), e.to_string()),
                Err(e) => (-1, tool_err(&e.to_string()), e.to_string()),
            }
        }
        "env_manage" => {
            let action = args_clone.get("action").and_then(|v| v.as_str()).unwrap_or("list");
            let key = args_clone.get("key").and_then(|v| v.as_str()).unwrap_or("");
            let val = args_clone.get("value").and_then(|v| v.as_str()).unwrap_or("");
            match handle_mcp_env(&rt_clone.case, action, key, val) {
                Ok(txt) => (0, tool_ok(&txt), format!("env {}", action)),
                Err(e) => (-1, tool_err(&e.to_string()), e.to_string()),
            }
        }
        "case_info" => {
            let info = json!({
                "case_name": rt_clone.case.metadata.case_name,
                "backend": rt_clone.backend.as_str(),
                "mode": rt_clone.case.metadata.operation_mode,
                "hardware_profile": rt_clone.case.metadata.hardware_profile,
                "proxy": rt_clone.case.metadata.proxy,
                "isolation": "strict-inbox (no host escape)"
            });
            let txt = serde_json::to_string_pretty(&info).unwrap_or_default();
            (0, tool_ok(&txt), "case_info".to_string())
        }
        unknown => (-1, tool_err(&format!("Unknown MCP tool '{}'", unknown)), "unknown tool".to_string()),
    };

    let dur = t0.elapsed().as_millis();
    let status_icon = if exit_code == 0 { "\x1b[32m✓\x1b[0m" } else { "\x1b[31m✗\x1b[0m" };
    runtime.emit_observer(&format!(
        "           {} exit={} ({}ms) | {}",
        status_icon, exit_code, dur, obs_summary
    ));
    runtime.append_audit(&McpAuditRecord {
        timestamp: now_rfc3339(),
        tool: tool_name,
        args: args_clone,
        exit_code,
        duration_ms: dur,
        summary: obs_summary,
    });

    result_val
}

fn tool_ok(text: &str) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": false
    })
}

fn tool_ok_or_rc(ok: bool, text: &str) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": !ok
    })
}

fn tool_err(msg: &str) -> Value {
    json!({
        "content": [{ "type": "text", "text": msg }],
        "isError": true
    })
}

fn handle_mcp_env(case: &Case, action: &str, key: &str, val: &str) -> Result<String> {
    let env_file = case.shared_env_file();
    if let Some(p) = env_file.parent() {
        fs::create_dir_all(p)?;
    }
    let mut vars: BTreeMap<String, String> = BTreeMap::new();
    if env_file.exists() {
        for line in fs::read_to_string(&env_file)?.lines() {
            let trimmed = line.trim().strip_prefix("export ").unwrap_or(line.trim());
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                vars.insert(k.trim().to_string(), v.trim().trim_matches('\'').to_string());
            }
        }
    }
    match action {
        "list" => Ok(serde_json::to_string_pretty(&vars)?),
        "get" => Ok(vars
            .get(key)
            .cloned()
            .unwrap_or_else(|| format!("(variable '{}' not set)", key))),
        "set" => {
            if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                bail!("Invalid variable name '{}'", key);
            }
            vars.insert(key.to_string(), val.to_string());
            write_env_vars(&env_file, &case.dir, &vars)?;
            Ok(format!("Set {}={}", key, val))
        }
        "unset" => {
            vars.remove(key);
            write_env_vars(&env_file, &case.dir, &vars)?;
            Ok(format!("Unset {}", key))
        }
        _ => bail!("Invalid action '{}': expected list | get | set | unset", action),
    }
}

fn write_env_vars(env_file: &Path, case_dir: &Path, vars: &BTreeMap<String, String>) -> Result<()> {
    let mut s = String::from("# VOLT Shared Environment Variables (Auto-synchronized)\n");
    for (k, v) in vars {
        s.push_str(&format!("export {}={}\n", k, shell_single_quote(v)));
    }
    fs::write(env_file, s)?;
    let _ = fs::write(case_dir.join("overlay/upper/.volt_env_sync"), "");
    Ok(())
}

fn encode_base64(input: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((input.len() + 2) / 3 * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[((n >> 18) & 63) as usize] as char);
        out.push(TBL[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TBL[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TBL[(n & 63) as usize] as char } else { '=' });
    }
    out
}

// ---------------------------------------------------------------------------
// Read-Only Human Observer Loop (No command execution in this terminal)
// ---------------------------------------------------------------------------

struct ReadOnlyTtyGuard {
    fd: i32,
    orig: libc::termios,
    active: bool,
}

impl ReadOnlyTtyGuard {
    fn enter() -> Option<Self> {
        if unsafe { libc::isatty(libc::STDIN_FILENO) } != 1 {
            return None;
        }
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut orig) } != 0 {
            return None;
        }
        let mut noecho = orig;
        noecho.c_lflag &= !(libc::ICANON | libc::ECHO);
        noecho.c_cc[libc::VMIN] = 0;
        noecho.c_cc[libc::VTIME] = 1;
        if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &noecho) } != 0 {
            return None;
        }
        Some(Self {
            fd: libc::STDIN_FILENO,
            orig,
            active: true,
        })
    }

    fn poll_key(&self) -> Option<u8> {
        let mut b = [0u8; 1];
        let n = unsafe { libc::read(self.fd, b.as_mut_ptr() as *mut _, 1) };
        if n > 0 { Some(b[0]) } else { None }
    }
}

impl Drop for ReadOnlyTtyGuard {
    fn drop(&mut self) {
        if self.active {
            unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig) };
            self.active = false;
        }
    }
}

/// Run the live read-only observer loop in Terminal 1 until stopped via Ctrl+C, 'q', timeout,
/// or keepalive box exit. Human input CANNOT execute inside this session — operator uses `volt join`.
pub async fn run_mcp_observer_loop(
    case_name: &str,
    mut observer_rx: mpsc::UnboundedReceiver<String>,
    handle: &McpServerHandle,
    keepalive_child: Option<Arc<Mutex<Option<Child>>>>,
    timeout_secs: Option<u64>,
) -> i32 {
    let stop_ctrlc = Arc::new(AtomicBool::new(false));
    let sc = stop_ctrlc.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        sc.store(true, Ordering::Relaxed);
    });

    let tty_guard = ReadOnlyTtyGuard::enter();
    let deadline = timeout_secs.map(|s| Instant::now() + Duration::from_secs(s));
    let mut last_notice = Instant::now() - Duration::from_secs(10);

    while handle.running.load(Ordering::Relaxed) && !stop_ctrlc.load(Ordering::Relaxed) {
        while let Ok(msg) = observer_rx.try_recv() {
            println!("{}", msg);
        }

        if let Some(ref child_arc) = keepalive_child {
            if let Ok(mut g) = child_arc.lock() {
                if let Some(ref mut ch) = *g {
                    if let Ok(Some(st)) = ch.try_wait() {
                        println!("\n⚠️  Isolated box process exited cleanly ({:?}); stopping MCP server.", st.code());
                        return st.code().unwrap_or(0);
                    }
                }
            }
        }

        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                println!("\n⏱️  MCP session timeout reached; stopping MCP server cleanly.");
                break;
            }
        }

        if let Some(ref tg) = tty_guard {
            if let Some(byte) = tg.poll_key() {
                match byte {
                    b'q' | b'Q' | 0x03 => {
                        println!("\n🛑 Stopping VOLT MCP session...");
                        break;
                    }
                    _ => {
                        if last_notice.elapsed() >= Duration::from_secs(2) {
                            println!(
                                "\x1b[33m🔒 [READ-ONLY OBSERVER]\x1b[0m Terminal input disabled here. Open another terminal & run: \x1b[1mvolt join {}\x1b[0m  (Press 'q' or Ctrl+C to stop MCP)",
                                case_name
                            );
                            last_notice = Instant::now();
                        }
                    }
                }
            }
        } else {
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
    }

    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::EvidenceVault;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn test_mcp_http_and_unix_protocol_with_auth_and_isolation() {
        let tmp = std::env::temp_dir().join(format!("volt_mcp_unit_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let case = Case::init(
            &tmp,
            "MCP-TEST-01",
            "Tester",
            "laptop-dell",
            "forensics",
            None,
            None,
            None,
            Some("none".into()),
        )
        .unwrap();
        let vault = Arc::new(EvidenceVault::open(&case).unwrap());
        let (tx, mut rx) = mpsc::unbounded_channel();

        let mock_runner = McpIsolationRunner::Mock(Arc::new(|cmd| {
            (0, format!("INBOX_RAN: {}", cmd), String::new())
        }));
        let rt = Arc::new(McpRuntime::new(
            case.clone(),
            BackendKind::Sandbox,
            mock_runner,
            vault,
            tx,
            Some("secret-tok-123".to_string()),
        ));

        let handle = start_mcp_server(rt.clone(), Some(0)).await.unwrap();
        assert!(handle.config_path.exists());
        assert!(handle.unix_socket.exists());

        // 1. Unauthorized HTTP POST must get 401
        let mut unauth = tokio::net::TcpStream::connect(("127.0.0.1", handle.http_port))
            .await
            .unwrap();
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#;
        let req_401 = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        unauth.write_all(req_401.as_bytes()).await.unwrap();
        let mut buf = vec![0u8; 1024];
        let n = unauth.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 401"));

        // 2. Authorized initialize + tools/list + tools/call over HTTP
        let mut auth = tokio::net::TcpStream::connect(("127.0.0.1", handle.http_port))
            .await
            .unwrap();
        let call_body = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shell_exec","arguments":{"command":"id && apt update"}}}"#;
        let req_ok = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok-123\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            call_body.len(),
            call_body
        );
        auth.write_all(req_ok.as_bytes()).await.unwrap();
        let n2 = auth.read(&mut buf).await.unwrap();
        let resp_txt = String::from_utf8_lossy(&buf[..n2]);
        assert!(resp_txt.contains("HTTP/1.1 200 OK"), "{}", resp_txt);
        assert!(resp_txt.contains("INBOX_RAN: id && apt update"), "{}", resp_txt);

        // 3. Unix socket JSON-RPC tools/list + case_info + env_manage
        let mut uconn = tokio::net::UnixStream::connect(&handle.unix_socket).await.unwrap();
        uconn
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\"}\n")
            .await
            .unwrap();
        let mut ubr = TokioBufReader::new(&mut uconn);
        let mut uline = String::new();
        ubr.read_line(&mut uline).await.unwrap();
        assert!(uline.contains("shell_exec") && uline.contains("take_screenshot"));

        // Verify observer received live stream events and mcp_audit.jsonl was recorded
        let mut seen = Vec::new();
        while let Ok(m) = rx.try_recv() {
            seen.push(m);
        }
        assert!(seen.iter().any(|l| l.contains("shell_exec")), "{:?}", seen);
        let audit = fs::read_to_string(case.evidence_dir().join("mcp_audit.jsonl")).unwrap();
        assert!(audit.contains("shell_exec"), "{}", audit);

        handle.stop();
        let _ = fs::remove_dir_all(&tmp);
    }
}
