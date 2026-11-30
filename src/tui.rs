use anyhow::Result;
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::core::case::{CaseMetadata, CaseStatus};
use crate::core::config::VoltConfig;
use crate::core::session::SessionInfo;
use crate::evidence::crypto_ext;
use crate::evidence::hashchain::ChainBlock;
use crate::evidence::TriageReport;
use crate::network::switch::default_switch_dir;

// ---------------------------------------------------------------------------
// Terminal Raw Mode & Alternate Screen RAII Guard (Zero External Crates)
// ---------------------------------------------------------------------------

struct RawTerminalGuard {
    tty_fd: i32,
    _owned_tty: Option<File>,
    orig_termios: libc::termios,
    in_raw: bool,
}

impl RawTerminalGuard {
    fn enter() -> Result<Self> {
        let (tty_fd, owned) = if unsafe { libc::isatty(libc::STDIN_FILENO) } == 1 {
            (libc::STDIN_FILENO, None)
        } else {
            let f = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
            let fd = f.as_raw_fd();
            (fd, Some(f))
        };

        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(tty_fd, &mut orig) } != 0 {
            anyhow::bail!("volt tui requires an interactive TTY terminal");
        }

        let mut guard = Self {
            tty_fd,
            _owned_tty: owned,
            orig_termios: orig,
            in_raw: false,
        };
        guard.resume()?;
        Ok(guard)
    }

    fn resume(&mut self) -> Result<()> {
        if !self.in_raw {
            let mut raw = self.orig_termios;
            unsafe { libc::cfmakeraw(&mut raw) };
            // Non-blocking / 100ms timeout read for responsive loop & resize polling
            raw.c_cc[libc::VMIN] = 0;
            raw.c_cc[libc::VTIME] = 1;
            if unsafe { libc::tcsetattr(self.tty_fd, libc::TCSANOW, &raw) } != 0 {
                anyhow::bail!("Failed to enable raw terminal mode");
            }
            self.in_raw = true;
            let mut out = std::io::stdout();
            let _ = out.write_all(b"\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H");
            let _ = out.flush();
        }
        Ok(())
    }

    fn suspend(&mut self) {
        if self.in_raw {
            let mut out = std::io::stdout();
            let _ = out.write_all(b"\x1b[0m\x1b[?25h\x1b[?1049l");
            let _ = out.flush();
            unsafe { libc::tcsetattr(self.tty_fd, libc::TCSANOW, &self.orig_termios) };
            self.in_raw = false;
        }
    }

    fn terminal_size(&self) -> (usize, usize) {
        let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) };
        if rc == 0 && ws.ws_col >= 40 && ws.ws_row >= 12 {
            (ws.ws_col as usize, ws.ws_row as usize)
        } else {
            (100, 30)
        }
    }

    fn read_keys(&self) -> Vec<KeyEvent> {
        let mut buf = [0u8; 256];
        let n = unsafe { libc::read(self.tty_fd, buf.as_mut_ptr() as *mut _, buf.len()) };
        if n <= 0 {
            return Vec::new();
        }
        parse_key_events(&buf[..n as usize])
    }
}

impl Drop for RawTerminalGuard {
    fn drop(&mut self) {
        self.suspend();
    }
}

// ---------------------------------------------------------------------------
// Keyboard Event Parsing (Pure / Unit-Testable)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyEvent {
    Char(char),
    Enter,
    Esc,
    Tab,
    BackTab,
    Backspace,
    Delete,
    Up,
    Down,
    Left,
    Right,
    PageUp,
    PageDown,
    Home,
    End,
    CtrlC,
}

pub fn parse_key_sequence(bytes: &[u8]) -> Option<KeyEvent> {
    parse_key_events(bytes).into_iter().next()
}

pub fn parse_key_events(bytes: &[u8]) -> Vec<KeyEvent> {
    let mut events = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let rest = &bytes[i..];
        if rest[0] == 0x1b {
            if rest.starts_with(b"\x1b[A") || rest.starts_with(b"\x1bOA") {
                events.push(KeyEvent::Up);
                i += 3;
            } else if rest.starts_with(b"\x1b[B") || rest.starts_with(b"\x1bOB") {
                events.push(KeyEvent::Down);
                i += 3;
            } else if rest.starts_with(b"\x1b[C") || rest.starts_with(b"\x1bOC") {
                events.push(KeyEvent::Right);
                i += 3;
            } else if rest.starts_with(b"\x1b[D") || rest.starts_with(b"\x1bOD") {
                events.push(KeyEvent::Left);
                i += 3;
            } else if rest.starts_with(b"\x1b[Z") {
                events.push(KeyEvent::BackTab);
                i += 3;
            } else if rest.starts_with(b"\x1b[H") || rest.starts_with(b"\x1bOH") {
                events.push(KeyEvent::Home);
                i += 3;
            } else if rest.starts_with(b"\x1b[F") || rest.starts_with(b"\x1bOF") {
                events.push(KeyEvent::End);
                i += 3;
            } else if rest.starts_with(b"\x1b[3~") {
                events.push(KeyEvent::Delete);
                i += 4;
            } else if rest.starts_with(b"\x1b[5~") {
                events.push(KeyEvent::PageUp);
                i += 4;
            } else if rest.starts_with(b"\x1b[6~") {
                events.push(KeyEvent::PageDown);
                i += 4;
            } else if rest.starts_with(b"\x1b[1~") {
                events.push(KeyEvent::Home);
                i += 4;
            } else if rest.starts_with(b"\x1b[4~") {
                events.push(KeyEvent::End);
                i += 4;
            } else if rest.len() == 1 {
                events.push(KeyEvent::Esc);
                i += 1;
            } else {
                i += 1;
            }
        } else {
            match rest[0] {
                0x03 => {
                    events.push(KeyEvent::CtrlC);
                    i += 1;
                }
                b'\r' | b'\n' => {
                    events.push(KeyEvent::Enter);
                    i += 1;
                }
                b'\t' => {
                    events.push(KeyEvent::Tab);
                    i += 1;
                }
                0x7f | 0x08 => {
                    events.push(KeyEvent::Backspace);
                    i += 1;
                }
                b if b < 0x80 => {
                    if !(b as char).is_control() {
                        events.push(KeyEvent::Char(b as char));
                    }
                    i += 1;
                }
                _ => {
                    let s = String::from_utf8_lossy(rest);
                    if let Some(ch) = s.chars().next() {
                        if !ch.is_control() {
                            events.push(KeyEvent::Char(ch));
                        }
                        i += ch.len_utf8().min(rest.len());
                    } else {
                        i += 1;
                    }
                }
            }
        }
    }
    events
}

// ---------------------------------------------------------------------------
// Data Model & Case Discovery
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct TuiCaseEntry {
    pub name: String,
    pub dir: PathBuf,
    pub status_label: String,
    pub is_active: bool,
    pub is_sealed: bool,
    pub is_encrypted: bool,
    pub backend: String,
    pub mode: String,
    pub profile: String,
    pub proxy: String,
    pub image: Option<String>,
    pub investigator: String,
    pub created_at: String,
    pub genesis_hash: String,
    pub triage: Option<TriageReport>,
    pub chain_preview: Vec<String>,
    pub fakenet_preview: Vec<String>,
    pub proxy_preview: Vec<String>,
    pub filediff_preview: Vec<String>,
    pub report_lines: Vec<String>,
    pub terminal_lines: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FocusPane {
    CaseList,
    Detail,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionId {
    StartSession,
    JoinSession,
    StopSession,
    CreateCase,
    DetonateSample,
    RunTriage,
    GenerateReport,
    DiffCase,
    ReplayStream,
    TakeScreenshot,
    CaptureMemdump,
    ManageSnapshot,
    ManageEnv,
    SealVault,
    SealEncryptVault,
    UnsealVault,
    VerifyIntegrity,
    ExportBundle,
    ShredCase,
}

impl ActionId {
    pub fn all() -> &'static [ActionId] {
        &[
            ActionId::StartSession,
            ActionId::JoinSession,
            ActionId::StopSession,
            ActionId::CreateCase,
            ActionId::DetonateSample,
            ActionId::RunTriage,
            ActionId::GenerateReport,
            ActionId::DiffCase,
            ActionId::ReplayStream,
            ActionId::TakeScreenshot,
            ActionId::CaptureMemdump,
            ActionId::ManageSnapshot,
            ActionId::ManageEnv,
            ActionId::SealVault,
            ActionId::SealEncryptVault,
            ActionId::UnsealVault,
            ActionId::VerifyIntegrity,
            ActionId::ExportBundle,
            ActionId::ShredCase,
        ]
    }

    pub fn label(&self) -> &'static str {
        match self {
            ActionId::StartSession => "[s] Start / Resume Session (PTY / Container / KVM)",
            ActionId::JoinSession => "[j] Join Secondary Terminal into Active Session",
            ActionId::StopSession => "[ ] Stop Active Session",
            ActionId::CreateCase => "[c] Create New Case / Security Box...",
            ActionId::DetonateSample => "[d] Automated Detonate Sample Pipeline...",
            ActionId::RunTriage => "[t] Run Forensic Triage (PE/ELF, PCAP, XOR, MITRE, STIX)",
            ActionId::GenerateReport => "[ ] Generate Audit Report (Markdown & HTML)",
            ActionId::DiffCase => "[ ] Diff Case Against Baseline...",
            ActionId::ReplayStream => "[ ] Replay Recorded Terminal Output",
            ActionId::TakeScreenshot => "[ ] Capture On-Demand Screenshot",
            ActionId::CaptureMemdump => "[ ] Capture KVM Guest Physical RAM ELF Core (QMP)",
            ActionId::ManageSnapshot => "[ ] Manage KVM QCOW2 Snapshots (list/create/restore)",
            ActionId::ManageEnv => "[e] Shared Environment Variables (list/set/unset)",
            ActionId::SealVault => "[ ] Seal Evidence Vault (SHA-256 Manifest)",
            ActionId::SealEncryptVault => "[ ] Seal & Encrypt Vault at Rest (GPG)",
            ActionId::UnsealVault => "[ ] Unseal / Decrypt Encrypted Vault (GPG)",
            ActionId::VerifyIntegrity => "[v] Verify Hash Chain & Artifact Integrity",
            ActionId::ExportBundle => "[ ] Export Compressed .volt Bundle",
            ActionId::ShredCase => "[x] Delete / Shred Case Permanently...",
        }
    }
}

#[derive(Debug, Clone)]
pub struct CreateCaseForm {
    pub focused_field: usize,
    pub case_name: String,
    pub investigator: String,
    pub backend_idx: usize,
    pub mode_idx: usize,
    pub profile_idx: usize,
    pub proxy: String,
    pub image: String,
    pub vm_net: String,
    pub headless: bool,
    pub ephemeral: bool,
    pub encrypt: bool,
}

impl CreateCaseForm {
    pub fn new() -> Self {
        let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S");
        Self {
            focused_field: 0,
            case_name: format!("CASE-{}", ts),
            investigator: "Investigator".to_string(),
            backend_idx: 0,
            mode_idx: 0,
            profile_idx: 0,
            proxy: "none".to_string(),
            image: String::new(),
            vm_net: "sink".to_string(),
            headless: false,
            ephemeral: false,
            encrypt: false,
        }
    }

    pub fn backends() -> &'static [&'static str] {
        &["sandbox", "podman", "kvm"]
    }
    pub fn modes() -> &'static [&'static str] {
        &["forensics", "red-team", "blue-team", "malware"]
    }
    pub fn profiles() -> &'static [&'static str] {
        &["laptop-dell", "desktop-hp", "workstation-lenovo", "vm-virtualbox"]
    }
    pub fn field_count() -> usize {
        11
    }
}

#[derive(Debug, Clone)]
pub struct DetonateForm {
    pub focused_field: usize,
    pub sample_path: String,
    pub case_name: String,
    pub backend_idx: usize,
    pub image: String,
    pub timeout_secs: String,
    pub yara_path: String,
    pub trace: bool,
    pub encrypt: bool,
}

impl DetonateForm {
    pub fn new() -> Self {
        Self {
            focused_field: 0,
            sample_path: String::new(),
            case_name: String::new(),
            backend_idx: 0,
            image: String::new(),
            timeout_secs: "25".to_string(),
            yara_path: String::new(),
            trace: false,
            encrypt: false,
        }
    }
    pub fn field_count() -> usize {
        8
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PromptPurpose {
    SealEncryptPassphrase,
    UnsealPassphrase,
    VerifyDecryptPassphrase,
    EnvSetPair,
    EnvUnsetKey,
    SnapshotCreateTag,
    SnapshotRestoreTag,
    SwitchStartName,
    SwitchCreateBridge,
    SwitchStopName,
    VerifyExternalBundle,
}

#[derive(Debug, Clone)]
pub enum TuiModal {
    None,
    CreateCase(CreateCaseForm),
    Detonate(DetonateForm),
    ConfirmShred {
        case_name: String,
        typed: String,
    },
    InputPrompt {
        title: String,
        hint: String,
        value: String,
        masked: bool,
        purpose: PromptPurpose,
    },
    SelectDiffBaseline {
        candidates: Vec<String>,
        selected: usize,
    },
    SwitchMenu {
        selected: usize,
        switches: Vec<String>,
    },
    OutputViewer {
        title: String,
        lines: Vec<String>,
        scroll: usize,
    },
}

pub struct TuiState {
    pub config: VoltConfig,
    pub config_path: Option<PathBuf>,
    pub cases: Vec<TuiCaseEntry>,
    pub filter_mode: bool,
    pub filter_query: String,
    pub selected_case: usize,
    pub focus: FocusPane,
    pub detail_tab: usize, // 0..5 -> Tabs 1..5
    pub selected_action: usize,
    pub detail_scroll: usize,
    pub status_msg: String,
    pub modal: TuiModal,
    pub should_quit: bool,
    pub pending_select_case: Option<String>,
    pub switches_summary: Vec<String>,
    pub doctor_lines: Vec<String>,
}

impl TuiState {
    pub fn new(config: VoltConfig, config_path: Option<PathBuf>) -> Self {
        let mut st = Self {
            config,
            config_path,
            cases: Vec::new(),
            filter_mode: false,
            filter_query: String::new(),
            selected_case: 0,
            focus: FocusPane::CaseList,
            detail_tab: 0,
            selected_action: 0,
            detail_scroll: 0,
            status_msg: "Ready — Press [c] Create, [Enter] Run Action, [1-5] Tabs, [?] Help, [q] Quit".to_string(),
            modal: TuiModal::None,
            should_quit: false,
            pending_select_case: None,
            switches_summary: Vec::new(),
            doctor_lines: collect_doctor_lines(),
        };
        st.refresh();
        st
    }

    pub fn refresh(&mut self) {
        let target_name = self
            .pending_select_case
            .take()
            .or_else(|| self.current_case().map(|c| c.name.clone()));
        self.cases = discover_all_cases(&self.config);
        self.switches_summary = collect_switches_summary();

        let filtered = self.filtered_indices();
        if let Some(prev) = target_name {
            if let Some(pos) = filtered.iter().position(|&idx| self.cases[idx].name == prev) {
                self.selected_case = pos;
                return;
            }
        }
        if self.selected_case >= filtered.len() {
            self.selected_case = filtered.len().saturating_sub(1);
        }
    }

    pub fn filtered_indices(&self) -> Vec<usize> {
        let q = self.filter_query.trim().to_ascii_lowercase();
        self.cases
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                q.is_empty()
                    || c.name.to_ascii_lowercase().contains(&q)
                    || c.backend.to_ascii_lowercase().contains(&q)
                    || c.mode.to_ascii_lowercase().contains(&q)
            })
            .map(|(i, _)| i)
            .collect()
    }

    pub fn current_case(&self) -> Option<&TuiCaseEntry> {
        let filtered = self.filtered_indices();
        filtered.get(self.selected_case).and_then(|&idx| self.cases.get(idx))
    }

    fn move_case_selection(&mut self, delta: isize) {
        let len = self.filtered_indices().len();
        if len == 0 {
            self.selected_case = 0;
            return;
        }
        let cur = self.selected_case as isize;
        let next = (cur + delta).clamp(0, (len - 1) as isize) as usize;
        if next != self.selected_case {
            self.selected_case = next;
            self.detail_scroll = 0;
        }
    }
}

// ---------------------------------------------------------------------------
// Vault & Host Inspection Helpers
// ---------------------------------------------------------------------------

pub fn discover_all_cases(config: &VoltConfig) -> Vec<TuiCaseEntry> {
    let mut dirs = vec![config.cases_dir.clone()];
    if let Ok(home) = std::env::var("HOME") {
        for sub in &[".cases", "cases", "Documents/cases"] {
            let p = PathBuf::from(&home).join(sub);
            if p.exists() && !dirs.contains(&p) {
                dirs.push(p);
            }
        }
    }
    let cwd_cases = PathBuf::from("./cases");
    if cwd_cases.exists() && !dirs.contains(&cwd_cases) {
        dirs.push(cwd_cases);
    }

    let mut seen_canon = HashSet::new();
    let mut out = Vec::new();

    for base in dirs {
        let Ok(entries) = fs::read_dir(&base) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            if !path.join("case.json").exists() && !path.join("case.json.gpg").exists() {
                continue;
            }
            let canon = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if !seen_canon.insert(canon) {
                continue;
            }
            out.push(load_case_entry(&path));
        }
    }

    out.sort_by(|a, b| b.created_at.cmp(&a.created_at).then_with(|| a.name.cmp(&b.name)));
    out
}

fn load_case_entry(path: &Path) -> TuiCaseEntry {
    let fallback_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown")
        .to_string();
    let is_enc = crypto_ext::is_case_encrypted(path) || path.join("case.json.gpg").exists();

    let session_file = SessionInfo::session_file(path);
    let is_active = if session_file.exists() {
        fs::read_to_string(&session_file)
            .ok()
            .and_then(|s| serde_json::from_str::<SessionInfo>(&s).ok())
            .map(|info| Path::new(&format!("/proc/{}", info.pid)).exists())
            .unwrap_or(false)
    } else {
        false
    };

    let meta_opt = fs::read_to_string(path.join("case.json"))
        .ok()
        .and_then(|c| serde_json::from_str::<CaseMetadata>(&c).ok());

    let (name, investigator, mode, backend, profile, proxy, image, created_at, genesis, status_sealed) =
        if let Some(m) = meta_opt {
            (
                m.case_name,
                m.investigator,
                m.operation_mode,
                m.backend,
                m.hardware_profile,
                m.proxy,
                m.image,
                m.created_at,
                m.genesis_hash,
                m.status == CaseStatus::Sealed || path.join("evidence_manifest.json").exists(),
            )
        } else {
            (
                fallback_name,
                if is_enc { "(encrypted)".to_string() } else { "Unknown".to_string() },
                if is_enc { "encrypted".to_string() } else { "unknown".to_string() },
                "sandbox".to_string(),
                "laptop-dell".to_string(),
                "unknown".to_string(),
                None,
                String::new(),
                String::new(),
                path.join("evidence_manifest.json.gpg").exists()
                    || path.join("evidence_manifest.json").exists(),
            )
        };

    let status_label = if is_active {
        "ACTIVE".to_string()
    } else if is_enc {
        "ENCRYPTED".to_string()
    } else if status_sealed {
        "SEALED".to_string()
    } else {
        "IDLE".to_string()
    };

    let triage = fs::read_to_string(path.join("reports").join(format!("{}_triage.json", name)))
        .ok()
        .and_then(|s| serde_json::from_str::<TriageReport>(&s).ok());

    let chain_preview = read_tail_chain(path.join("evidence/chain.jsonl"), 40);
    let fakenet_preview = read_tail_lines(path.join("evidence/fakenet_requests.jsonl"), 40);
    let proxy_preview = read_tail_lines(path.join("evidence/proxy_connections.jsonl"), 40);
    let filediff_preview = read_tail_lines(path.join("evidence/file_changes.jsonl"), 40);

    let report_md_path = path.join("reports").join(format!("{}_audit_report.md", name));
    let report_lines = if report_md_path.exists() {
        read_tail_lines(report_md_path, 120)
    } else {
        vec!["(No audit report generated yet — select 'Generate Audit Report')".to_string()]
    };
    let terminal_lines = read_terminal_preview(path.join("evidence/terminal_stream_primary.jsonl"), 60);

    TuiCaseEntry {
        name,
        dir: path.to_path_buf(),
        status_label,
        is_active,
        is_sealed: status_sealed,
        is_encrypted: is_enc,
        backend,
        mode,
        profile,
        proxy,
        image,
        investigator,
        created_at,
        genesis_hash: genesis,
        triage,
        chain_preview,
        fakenet_preview,
        proxy_preview,
        filediff_preview,
        report_lines,
        terminal_lines,
    }
}

fn read_tail_lines(path: PathBuf, max_lines: usize) -> Vec<String> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let all: Vec<String> = text.lines().map(|l| l.to_string()).collect();
    let start = all.len().saturating_sub(max_lines);
    all[start..].to_vec()
}

fn read_tail_chain(path: PathBuf, max_lines: usize) -> Vec<String> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let all: Vec<String> = text
        .lines()
        .filter_map(|l| serde_json::from_str::<ChainBlock>(l).ok())
        .map(|b| {
            let short: String = b.block_hash.chars().take(12).collect();
            format!("#{:03} {} | {:<18} | {}...", b.index, b.timestamp, b.event_type, short)
        })
        .collect();
    let start = all.len().saturating_sub(max_lines);
    all[start..].to_vec()
}

fn read_terminal_preview(path: PathBuf, max_lines: usize) -> Vec<String> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut joined = String::new();
    for line in text.lines().take(400) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
            let dir = v.get("direction").and_then(|d| d.as_str()).unwrap_or("");
            if dir == "stdin_redacted" {
                joined.push_str("[REDACTED]\n");
                continue;
            }
            if dir == "stdout" {
                if let Some(hx) = v.get("data_hex").and_then(|d| d.as_str()) {
                    if let Ok(raw) = hex::decode(hx) {
                        joined.push_str(&String::from_utf8_lossy(&raw));
                    }
                }
            }
        }
    }
    let clean: Vec<String> = joined
        .lines()
        .map(|l| strip_ansi_simple(l))
        .filter(|l| !l.trim().is_empty())
        .collect();
    let start = clean.len().saturating_sub(max_lines);
    clean[start..].to_vec()
}

fn strip_ansi_simple(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if matches!(chars.peek(), Some('[')) {
                chars.next();
                while let Some(&nc) = chars.peek() {
                    chars.next();
                    if ('@'..='~').contains(&nc) {
                        break;
                    }
                }
            }
        } else if !c.is_control() || c == '\t' {
            out.push(c);
        }
    }
    out
}

fn collect_switches_summary() -> Vec<String> {
    let mut out = Vec::new();
    let dir = default_switch_dir();
    if let Ok(entries) = fs::read_dir(&dir) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.ends_with(".sock") {
                out.push(format!("VirtualSwitch socket: {} ({})", name.trim_end_matches(".sock"), e.path().display()));
            }
        }
    }
    if out.is_empty() {
        out.push("(No active virtual switch sockets detected)".to_string());
    }
    out
}

fn collect_doctor_lines() -> Vec<String> {
    let checks = [
        ("bwrap", "--version", "Sandbox backend"),
        ("podman", "--version", "Podman container backend"),
        ("qemu-system-x86_64", "--version", "KVM/QEMU VM backend"),
        ("qemu-img", "--version", "QCOW2 overlay/snapshots"),
        ("openssl", "version", "FakeNet TLS 443 sidecar"),
        ("python3", "--version", "FakeNet TLS controller"),
        ("gpg", "--version", "At-rest GPG encryption"),
        ("yara", "--version", "External YARA scanning"),
        ("volatility3", "-h", "KVM RAM Volatility3 plugins"),
    ];
    let mut lines = Vec::new();
    for (bin, arg, desc) in &checks {
        let status = match Command::new(bin).arg(arg).output() {
            Ok(o) if o.status.success() => "[OK]",
            Ok(_) => "[OK]",
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied || e.raw_os_error() == Some(1) => "[RESTRICTED/PRESENT]",
            Err(_) => "[MISSING]",
        };
        lines.push(format!("{:<18} {:<20} ({})", bin, status, desc));
    }
    let kvm_rw = fs::OpenOptions::new().read(true).write(true).open("/dev/kvm").is_ok();
    lines.push(format!(
        "/dev/kvm           {:<20} (Hardware acceleration)",
        if kvm_rw { "[R/W READY]" } else { "[NO R/W]" }
    ));
    lines
}

// ---------------------------------------------------------------------------
// Subprocess Runner Bridge (Suspends/Resumes TTY cleanly)
// ---------------------------------------------------------------------------

fn build_subcommand(config_path: Option<&Path>, args: &[String], extra_env: &[(&str, &str)]) -> Result<Command> {
    let exe = std::env::current_exe()?;
    let mut cmd = Command::new(exe);
    if let Some(cp) = config_path {
        cmd.arg("--config").arg(cp);
    }
    cmd.args(args);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    Ok(cmd)
}

fn run_interactive_cmd(
    guard: &mut RawTerminalGuard,
    config_path: Option<&Path>,
    args: &[String],
) -> String {
    guard.suspend();
    let res = build_subcommand(config_path, args, &[]).and_then(|mut c| {
        let st = c.stdin(Stdio::inherit()).stdout(Stdio::inherit()).stderr(Stdio::inherit()).status()?;
        Ok(st)
    });
    println!("\n[VOLT TUI] Session finished. Press ENTER to return to VOLT TUI...");
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    let _ = guard.resume();

    match res {
        Ok(st) if st.success() => format!("Completed '{}' cleanly", args.join(" ")),
        Ok(st) => format!("Command '{}' exited with {:?}", args.join(" "), st.code()),
        Err(e) => format!("Failed running '{}': {}", args.join(" "), e),
    }
}

fn run_captured_cmd(
    config_path: Option<&Path>,
    args: &[String],
    extra_env: &[(&str, &str)],
) -> (bool, Vec<String>) {
    match build_subcommand(config_path, args, extra_env).and_then(|mut c| {
        c.stdin(Stdio::null());
        Ok(c.output()?)
    }) {
        Ok(out) => {
            let mut combined = String::new();
            combined.push_str(&String::from_utf8_lossy(&out.stdout));
            let err_s = String::from_utf8_lossy(&out.stderr);
            if !err_s.trim().is_empty() {
                if !combined.is_empty() {
                    combined.push('\n');
                }
                combined.push_str(&err_s);
            }
            let lines: Vec<String> = combined.lines().map(|l| strip_ansi_simple(l)).collect();
            (out.status.success(), lines)
        }
        Err(e) => (false, vec![format!("Execution error: {}", e)]),
    }
}

// ---------------------------------------------------------------------------
// Public Entry Point
// ---------------------------------------------------------------------------

pub fn run_tui(config: &VoltConfig, config_path: Option<&Path>) -> Result<()> {
    let mut guard = RawTerminalGuard::enter()?;
    let mut state = TuiState::new(config.clone(), config_path.map(|p| p.to_path_buf()));

    while !state.should_quit {
        let (cols, rows) = guard.terminal_size();
        let frame = render_frame_to_string(&state, cols, rows);
        {
            let mut out = std::io::stdout();
            let _ = out.write_all(frame.as_bytes());
            let _ = out.flush();
        }

        for key in guard.read_keys() {
            if let Some(pending) = handle_key_event(&mut state, key) {
                execute_tui_command(&mut guard, &mut state, pending);
                state.refresh();
                break;
            }
        }
    }

    guard.suspend();
    Ok(())
}

#[derive(Debug, Clone)]
pub enum PendingCommand {
    Interactive(Vec<String>),
    Captured {
        title: String,
        args: Vec<String>,
        passphrase: Option<String>,
        show_modal_on_success: bool,
    },
    CapturedBatch {
        title: String,
        batches: Vec<Vec<String>>,
    },
    SaveCasesRefreshOnly(String),
}

fn execute_tui_command(
    guard: &mut RawTerminalGuard,
    state: &mut TuiState,
    cmd: PendingCommand,
) {
    let cp = state.config_path.as_deref();
    match cmd {
        PendingCommand::Interactive(args) => {
            state.status_msg = run_interactive_cmd(guard, cp, &args);
        }
        PendingCommand::Captured {
            title,
            args,
            passphrase,
            show_modal_on_success,
        } => {
            state.status_msg = format!("Running {}...", title);
            let env_pairs: Vec<(&str, &str)> = passphrase
                .as_deref()
                .map(|p| vec![("VOLT_PASSPHRASE", p)])
                .unwrap_or_default();
            let (ok, lines) = run_captured_cmd(cp, &args, &env_pairs);
            state.status_msg = if ok {
                format!("OK: {}", title)
            } else {
                format!("FAILED: {}", title)
            };
            if !ok || show_modal_on_success {
                state.modal = TuiModal::OutputViewer {
                    title: if ok { title } else { format!("{} (Failed)", title) },
                    lines: if lines.is_empty() {
                        vec!["(No output)".to_string()]
                    } else {
                        lines
                    },
                    scroll: 0,
                };
            }
        }
        PendingCommand::CapturedBatch { title, batches } => {
            let mut all_lines = Vec::new();
            let mut all_ok = true;
            for b in batches {
                let (ok, lines) = run_captured_cmd(cp, &b, &[]);
                all_ok &= ok;
                all_lines.extend(lines);
                all_lines.push(String::new());
            }
            state.status_msg = if all_ok {
                format!("OK: {}", title)
            } else {
                format!("FAILED: {}", title)
            };
            state.modal = TuiModal::OutputViewer {
                title,
                lines: all_lines,
                scroll: 0,
            };
        }
        PendingCommand::SaveCasesRefreshOnly(msg) => {
            state.status_msg = msg;
        }
    }
}

// ---------------------------------------------------------------------------
// Input Handling State Machine (Unit-Testable)
// ---------------------------------------------------------------------------

pub fn handle_key_event(state: &mut TuiState, key: KeyEvent) -> Option<PendingCommand> {
    if key == KeyEvent::CtrlC {
        state.should_quit = true;
        return None;
    }

    // Filter search input bar when active on main screen
    if state.filter_mode {
        match key {
            KeyEvent::Esc | KeyEvent::Enter => {
                state.filter_mode = false;
                state.selected_case = 0;
            }
            KeyEvent::Backspace => {
                state.filter_query.pop();
                state.selected_case = 0;
            }
            KeyEvent::Char(c) => {
                state.filter_query.push(c);
                state.selected_case = 0;
            }
            _ => {}
        }
        return None;
    }

    // Active modal takes precedence
    let modal = std::mem::replace(&mut state.modal, TuiModal::None);
    match modal {
        TuiModal::None => {}
        TuiModal::OutputViewer { title, lines, mut scroll } => {
            match key {
                KeyEvent::Esc | KeyEvent::Enter | KeyEvent::Char('q') => {
                    state.modal = TuiModal::None;
                }
                KeyEvent::Up | KeyEvent::Char('k') => {
                    scroll = scroll.saturating_sub(1);
                    state.modal = TuiModal::OutputViewer { title, lines, scroll };
                }
                KeyEvent::Down | KeyEvent::Char('j') => {
                    if scroll + 1 < lines.len() {
                        scroll += 1;
                    }
                    state.modal = TuiModal::OutputViewer { title, lines, scroll };
                }
                KeyEvent::PageUp => {
                    scroll = scroll.saturating_sub(10);
                    state.modal = TuiModal::OutputViewer { title, lines, scroll };
                }
                KeyEvent::PageDown => {
                    scroll = (scroll + 10).min(lines.len().saturating_sub(1));
                    state.modal = TuiModal::OutputViewer { title, lines, scroll };
                }
                _ => {
                    state.modal = TuiModal::OutputViewer { title, lines, scroll };
                }
            }
            return None;
        }
        TuiModal::ConfirmShred { case_name, mut typed } => {
            match key {
                KeyEvent::Esc => {
                    state.status_msg = "Shred cancelled".to_string();
                }
                KeyEvent::Backspace => {
                    typed.pop();
                    state.modal = TuiModal::ConfirmShred { case_name, typed };
                }
                KeyEvent::Enter => {
                    if typed == case_name || typed.eq_ignore_ascii_case("YES") {
                        return Some(PendingCommand::Captured {
                            title: format!("Shred Case {}", case_name),
                            args: vec!["shred".to_string(), case_name, "--yes".to_string()],
                            passphrase: None,
                            show_modal_on_success: true,
                        });
                    } else {
                        state.status_msg = format!(
                            "Type '{}' or YES cleanly to confirm deletion",
                            case_name
                        );
                        state.modal = TuiModal::ConfirmShred { case_name, typed };
                    }
                }
                KeyEvent::Char(c) => {
                    typed.push(c);
                    state.modal = TuiModal::ConfirmShred { case_name, typed };
                }
                _ => {
                    state.modal = TuiModal::ConfirmShred { case_name, typed };
                }
            }
            return None;
        }
        TuiModal::InputPrompt {
            title,
            hint,
            mut value,
            masked,
            purpose,
        } => {
            match key {
                KeyEvent::Esc => {
                    state.status_msg = format!("{} cancelled", title);
                    return None;
                }
                KeyEvent::Backspace => {
                    value.pop();
                    state.modal = TuiModal::InputPrompt {
                        title,
                        hint,
                        value,
                        masked,
                        purpose,
                    };
                    return None;
                }
                KeyEvent::Char(c) => {
                    value.push(c);
                    state.modal = TuiModal::InputPrompt {
                        title,
                        hint,
                        value,
                        masked,
                        purpose,
                    };
                    return None;
                }
                KeyEvent::Enter => {
                    let cur_name = state
                        .current_case()
                        .map(|c| c.name.clone())
                        .unwrap_or_default();
                    return match purpose {
                        PromptPurpose::SealEncryptPassphrase => Some(PendingCommand::Captured {
                            title: format!("Seal & Encrypt {}", cur_name),
                            args: vec!["seal".to_string(), cur_name, "--encrypt".to_string()],
                            passphrase: Some(value),
                            show_modal_on_success: true,
                        }),
                        PromptPurpose::UnsealPassphrase => Some(PendingCommand::Captured {
                            title: format!("Unseal {}", cur_name),
                            args: vec!["unseal".to_string(), cur_name],
                            passphrase: Some(value),
                            show_modal_on_success: true,
                        }),
                        PromptPurpose::VerifyDecryptPassphrase => Some(PendingCommand::Captured {
                            title: format!("Verify (Decrypt) {}", cur_name),
                            args: vec!["verify".to_string(), cur_name, "--decrypt".to_string()],
                            passphrase: Some(value),
                            show_modal_on_success: true,
                        }),
                        PromptPurpose::EnvSetPair => {
                            if value.contains('=') {
                                Some(PendingCommand::Captured {
                                    title: format!("Set Env in {}", cur_name),
                                    args: vec!["env".to_string(), cur_name, "--set".to_string(), value],
                                    passphrase: None,
                                    show_modal_on_success: true,
                                })
                            } else {
                                state.status_msg = "Expected KEY=VALUE format".to_string();
                                None
                            }
                        }
                        PromptPurpose::EnvUnsetKey => Some(PendingCommand::Captured {
                            title: format!("Unset Env in {}", cur_name),
                            args: vec!["env".to_string(), cur_name, "--unset".to_string(), value],
                            passphrase: None,
                            show_modal_on_success: true,
                        }),
                        PromptPurpose::SnapshotCreateTag => Some(PendingCommand::Captured {
                            title: format!("Create VM Snapshot '{}'", value),
                            args: vec![
                                "snapshot".to_string(),
                                "create".to_string(),
                                "--case".to_string(),
                                cur_name,
                                value,
                            ],
                            passphrase: None,
                            show_modal_on_success: true,
                        }),
                        PromptPurpose::SnapshotRestoreTag => Some(PendingCommand::Captured {
                            title: format!("Restore VM Snapshot '{}'", value),
                            args: vec![
                                "snapshot".to_string(),
                                "restore".to_string(),
                                "--case".to_string(),
                                cur_name,
                                value,
                            ],
                            passphrase: None,
                            show_modal_on_success: true,
                        }),
                        PromptPurpose::SwitchStartName => {
                            Some(PendingCommand::Interactive(vec![
                                "switch".to_string(),
                                "start".to_string(),
                                value,
                            ]))
                        }
                        PromptPurpose::SwitchCreateBridge => Some(PendingCommand::Captured {
                            title: format!("Create Linux Bridge {}", value),
                            args: vec!["switch".to_string(), "create".to_string(), value],
                            passphrase: None,
                            show_modal_on_success: true,
                        }),
                        PromptPurpose::SwitchStopName => Some(PendingCommand::Captured {
                            title: format!("Stop Virtual Switch {}", value),
                            args: vec!["switch".to_string(), "stop".to_string(), value],
                            passphrase: None,
                            show_modal_on_success: true,
                        }),
                        PromptPurpose::VerifyExternalBundle => Some(PendingCommand::Captured {
                            title: format!("Verify {}", value),
                            args: vec!["verify".to_string(), value],
                            passphrase: None,
                            show_modal_on_success: true,
                        }),
                    };
                }
                _ => {
                    state.modal = TuiModal::InputPrompt {
                        title,
                        hint,
                        value,
                        masked,
                        purpose,
                    };
                    return None;
                }
            }
        }
        TuiModal::SelectDiffBaseline {
            candidates,
            mut selected,
        } => {
            match key {
                KeyEvent::Esc => {}
                KeyEvent::Up | KeyEvent::Char('k') => {
                    selected = selected.saturating_sub(1);
                    state.modal = TuiModal::SelectDiffBaseline {
                        candidates,
                        selected,
                    };
                }
                KeyEvent::Down | KeyEvent::Char('j') => {
                    if selected + 1 < candidates.len() {
                        selected += 1;
                    }
                    state.modal = TuiModal::SelectDiffBaseline {
                        candidates,
                        selected,
                    };
                }
                KeyEvent::Enter => {
                    if let (Some(base), Some(cur)) = (candidates.get(selected), state.current_case()) {
                        return Some(PendingCommand::Captured {
                            title: format!("Diff: {} -> {}", base, cur.name),
                            args: vec!["diff".to_string(), base.clone(), cur.name.clone()],
                            passphrase: None,
                            show_modal_on_success: true,
                        });
                    }
                }
                _ => {
                    state.modal = TuiModal::SelectDiffBaseline {
                        candidates,
                        selected,
                    };
                }
            }
            return None;
        }
        TuiModal::SwitchMenu {
            mut selected,
            switches,
        } => {
            match key {
                KeyEvent::Esc => {}
                KeyEvent::Up | KeyEvent::Char('k') => {
                    selected = selected.saturating_sub(1);
                    state.modal = TuiModal::SwitchMenu { selected, switches };
                }
                KeyEvent::Down | KeyEvent::Char('j') => {
                    if selected + 1 < 4 {
                        selected += 1;
                    }
                    state.modal = TuiModal::SwitchMenu { selected, switches };
                }
                KeyEvent::Enter => {
                    match selected {
                        0 => {
                            return Some(PendingCommand::Captured {
                                title: "Switch & Bridge Status".to_string(),
                                args: vec!["switch".to_string(), "list".to_string()],
                                passphrase: None,
                                show_modal_on_success: true,
                            });
                        }
                        1 => {
                            state.modal = TuiModal::InputPrompt {
                                title: "Start Foreground Virtual Switch".to_string(),
                                hint: "Switch name (e.g. lab0)".to_string(),
                                value: "lab0".to_string(),
                                masked: false,
                                purpose: PromptPurpose::SwitchStartName,
                            };
                        }
                        2 => {
                            state.modal = TuiModal::InputPrompt {
                                title: "Stop Virtual Switch Daemon".to_string(),
                                hint: "Switch name to stop".to_string(),
                                value: "lab0".to_string(),
                                masked: false,
                                purpose: PromptPurpose::SwitchStopName,
                            };
                        }
                        3 => {
                            state.modal = TuiModal::InputPrompt {
                                title: "Create Isolated Linux Bridge".to_string(),
                                hint: "Bridge interface name (e.g. br0)".to_string(),
                                value: "volt-br0".to_string(),
                                masked: false,
                                purpose: PromptPurpose::SwitchCreateBridge,
                            };
                        }
                        _ => {}
                    }
                }
                _ => {
                    state.modal = TuiModal::SwitchMenu { selected, switches };
                }
            }
            return None;
        }
        TuiModal::CreateCase(mut form) => {
            match key {
                KeyEvent::Esc => {
                    state.status_msg = "Case creation cancelled".to_string();
                }
                KeyEvent::Up | KeyEvent::BackTab => {
                    form.focused_field = form.focused_field.saturating_sub(1);
                    state.modal = TuiModal::CreateCase(form);
                }
                KeyEvent::Down | KeyEvent::Tab => {
                    if form.focused_field + 1 < CreateCaseForm::field_count() {
                        form.focused_field += 1;
                    }
                    state.modal = TuiModal::CreateCase(form);
                }
                KeyEvent::Left | KeyEvent::Right => {
                    let fwd = key == KeyEvent::Right;
                    match form.focused_field {
                        2 => form.backend_idx = cycle_idx(form.backend_idx, CreateCaseForm::backends().len(), fwd),
                        3 => form.mode_idx = cycle_idx(form.mode_idx, CreateCaseForm::modes().len(), fwd),
                        4 => form.profile_idx = cycle_idx(form.profile_idx, CreateCaseForm::profiles().len(), fwd),
                        8 => form.headless = !form.headless,
                        9 => form.ephemeral = !form.ephemeral,
                        10 => form.encrypt = !form.encrypt,
                        _ => {}
                    }
                    state.modal = TuiModal::CreateCase(form);
                }
                KeyEvent::Backspace => {
                    match form.focused_field {
                        0 => { form.case_name.pop(); }
                        1 => { form.investigator.pop(); }
                        5 => { form.proxy.pop(); }
                        6 => { form.image.pop(); }
                        7 => { form.vm_net.pop(); }
                        _ => {}
                    }
                    state.modal = TuiModal::CreateCase(form);
                }
                KeyEvent::Char(' ') if matches!(form.focused_field, 2 | 3 | 4 | 8 | 9 | 10) => {
                    match form.focused_field {
                        2 => form.backend_idx = cycle_idx(form.backend_idx, CreateCaseForm::backends().len(), true),
                        3 => form.mode_idx = cycle_idx(form.mode_idx, CreateCaseForm::modes().len(), true),
                        4 => form.profile_idx = cycle_idx(form.profile_idx, CreateCaseForm::profiles().len(), true),
                        8 => form.headless = !form.headless,
                        9 => form.ephemeral = !form.ephemeral,
                        10 => form.encrypt = !form.encrypt,
                        _ => {}
                    }
                    state.modal = TuiModal::CreateCase(form);
                }
                KeyEvent::Char(c) => {
                    match form.focused_field {
                        0 => form.case_name.push(c),
                        1 => form.investigator.push(c),
                        5 => form.proxy.push(c),
                        6 => form.image.push(c),
                        7 => form.vm_net.push(c),
                        _ => {}
                    }
                    state.modal = TuiModal::CreateCase(form);
                }
                KeyEvent::Enter => {
                    let name = form.case_name.trim().to_string();
                    if name.is_empty() {
                        state.status_msg = "Case ID cannot be empty".to_string();
                        state.modal = TuiModal::CreateCase(form);
                        return None;
                    }
                    let backend = CreateCaseForm::backends()[form.backend_idx];
                    let mode = CreateCaseForm::modes()[form.mode_idx];
                    let profile = CreateCaseForm::profiles()[form.profile_idx];

                    let mut args = vec![
                        "init".to_string(),
                        name.clone(),
                        "--investigator".to_string(),
                        form.investigator.trim().to_string(),
                        "--backend".to_string(),
                        backend.to_string(),
                        "--mode".to_string(),
                        mode.to_string(),
                        "--profile".to_string(),
                        profile.to_string(),
                    ];
                    if !form.proxy.trim().is_empty() && form.proxy.trim() != "none" {
                        args.push("--proxy".to_string());
                        args.push(form.proxy.trim().to_string());
                    }
                    if !form.image.trim().is_empty() {
                        args.push("--image".to_string());
                        args.push(form.image.trim().to_string());
                    }
                    if backend == "kvm" && !form.vm_net.trim().is_empty() {
                        args.push("--vm-net".to_string());
                        args.push(form.vm_net.trim().to_string());
                    }
                    if form.headless {
                        args.push("--headless".to_string());
                    }
                    if form.ephemeral {
                        args.push("--ephemeral".to_string());
                    }
                    if form.encrypt {
                        args.push("--encrypt".to_string());
                    }
                    state.pending_select_case = Some(name.clone());
                    return Some(PendingCommand::Captured {
                        title: format!("Create Case {}", name),
                        args,
                        passphrase: None,
                        show_modal_on_success: true,
                    });
                }
                _ => {
                    state.modal = TuiModal::CreateCase(form);
                }
            }
            return None;
        }
        TuiModal::Detonate(mut form) => {
            match key {
                KeyEvent::Esc => {
                    state.status_msg = "Detonate cancelled".to_string();
                }
                KeyEvent::Up | KeyEvent::BackTab => {
                    form.focused_field = form.focused_field.saturating_sub(1);
                    state.modal = TuiModal::Detonate(form);
                }
                KeyEvent::Down | KeyEvent::Tab => {
                    if form.focused_field + 1 < DetonateForm::field_count() {
                        form.focused_field += 1;
                    }
                    state.modal = TuiModal::Detonate(form);
                }
                KeyEvent::Left | KeyEvent::Right => {
                    let fwd = key == KeyEvent::Right;
                    match form.focused_field {
                        2 => form.backend_idx = cycle_idx(form.backend_idx, CreateCaseForm::backends().len(), fwd),
                        6 => form.trace = !form.trace,
                        7 => form.encrypt = !form.encrypt,
                        _ => {}
                    }
                    state.modal = TuiModal::Detonate(form);
                }
                KeyEvent::Backspace => {
                    match form.focused_field {
                        0 => { form.sample_path.pop(); }
                        1 => { form.case_name.pop(); }
                        3 => { form.image.pop(); }
                        4 => { form.timeout_secs.pop(); }
                        5 => { form.yara_path.pop(); }
                        _ => {}
                    }
                    state.modal = TuiModal::Detonate(form);
                }
                KeyEvent::Char(' ') if matches!(form.focused_field, 2 | 6 | 7) => {
                    match form.focused_field {
                        2 => form.backend_idx = cycle_idx(form.backend_idx, CreateCaseForm::backends().len(), true),
                        6 => form.trace = !form.trace,
                        7 => form.encrypt = !form.encrypt,
                        _ => {}
                    }
                    state.modal = TuiModal::Detonate(form);
                }
                KeyEvent::Char(c) => {
                    match form.focused_field {
                        0 => form.sample_path.push(c),
                        1 => form.case_name.push(c),
                        3 => form.image.push(c),
                        4 => form.timeout_secs.push(c),
                        5 => form.yara_path.push(c),
                        _ => {}
                    }
                    state.modal = TuiModal::Detonate(form);
                }
                KeyEvent::Enter => {
                    let sp = form.sample_path.trim().to_string();
                    if sp.is_empty() {
                        state.status_msg = "Sample path is required".to_string();
                        state.modal = TuiModal::Detonate(form);
                        return None;
                    }
                    let backend = CreateCaseForm::backends()[form.backend_idx];
                    let mut args = vec![
                        "detonate".to_string(),
                        sp,
                        "--backend".to_string(),
                        backend.to_string(),
                        "--timeout".to_string(),
                        form.timeout_secs.trim().to_string(),
                    ];
                    if !form.case_name.trim().is_empty() {
                        args.push("--case".to_string());
                        args.push(form.case_name.trim().to_string());
                    }
                    if !form.image.trim().is_empty() {
                        args.push("--image".to_string());
                        args.push(form.image.trim().to_string());
                    }
                    if !form.yara_path.trim().is_empty() {
                        args.push("--yara".to_string());
                        args.push(form.yara_path.trim().to_string());
                    }
                    if form.trace {
                        args.push("--trace".to_string());
                    }
                    if form.encrypt {
                        args.push("--encrypt".to_string());
                    }
                    return Some(PendingCommand::Captured {
                        title: "Automated Detonation".to_string(),
                        args,
                        passphrase: None,
                        show_modal_on_success: true,
                    });
                }
                _ => {
                    state.modal = TuiModal::Detonate(form);
                }
            }
            return None;
        }
    }

    // Main Workspace Controls (No modal open)
    match key {
        KeyEvent::Char('q') | KeyEvent::Char('Q') => {
            state.should_quit = true;
        }
        KeyEvent::Tab | KeyEvent::BackTab => {
            state.focus = match state.focus {
                FocusPane::CaseList => FocusPane::Detail,
                FocusPane::Detail => FocusPane::CaseList,
            };
        }
        KeyEvent::Char('/') => {
            state.filter_mode = true;
        }
        KeyEvent::Char('r') => {
            state.refresh();
            state.doctor_lines = collect_doctor_lines();
            state.status_msg = format!("Refreshed {} case(s)", state.cases.len());
        }
        KeyEvent::Char('1') => { state.detail_tab = 0; state.detail_scroll = 0; state.focus = FocusPane::Detail; }
        KeyEvent::Char('2') => { state.detail_tab = 1; state.detail_scroll = 0; state.focus = FocusPane::Detail; }
        KeyEvent::Char('3') => { state.detail_tab = 2; state.detail_scroll = 0; state.focus = FocusPane::Detail; }
        KeyEvent::Char('4') => { state.detail_tab = 3; state.detail_scroll = 0; state.focus = FocusPane::Detail; }
        KeyEvent::Char('5') => { state.detail_tab = 4; state.detail_scroll = 0; state.focus = FocusPane::Detail; }
        KeyEvent::Left => {
            if state.detail_tab > 0 {
                state.detail_tab -= 1;
                state.detail_scroll = 0;
            } else {
                state.focus = FocusPane::CaseList;
            }
        }
        KeyEvent::Right => {
            if state.focus == FocusPane::CaseList {
                state.focus = FocusPane::Detail;
            } else if state.detail_tab < 4 {
                state.detail_tab += 1;
                state.detail_scroll = 0;
            }
        }
        KeyEvent::Up | KeyEvent::Char('k') => {
            if state.focus == FocusPane::CaseList {
                state.move_case_selection(-1);
            } else if state.detail_tab == 0 {
                state.selected_action = state.selected_action.saturating_sub(1);
            } else {
                state.detail_scroll = state.detail_scroll.saturating_sub(1);
            }
        }
        KeyEvent::Down | KeyEvent::Char('j') => {
            if state.focus == FocusPane::CaseList {
                state.move_case_selection(1);
            } else if state.detail_tab == 0 {
                if state.selected_action + 1 < ActionId::all().len() {
                    state.selected_action += 1;
                }
            } else {
                state.detail_scroll += 1;
            }
        }
        KeyEvent::PageUp => {
            if state.focus == FocusPane::CaseList {
                state.move_case_selection(-5);
            } else {
                state.detail_scroll = state.detail_scroll.saturating_sub(10);
            }
        }
        KeyEvent::PageDown => {
            if state.focus == FocusPane::CaseList {
                state.move_case_selection(5);
            } else {
                state.detail_scroll += 10;
            }
        }
        KeyEvent::Enter => {
            if state.focus == FocusPane::CaseList {
                state.focus = FocusPane::Detail;
                state.detail_tab = 0;
            } else if state.detail_tab == 0 {
                let action = ActionId::all()[state.selected_action];
                return trigger_action(state, action);
            }
        }
        // Fast global operator shortcuts
        KeyEvent::Char('c') => return trigger_action(state, ActionId::CreateCase),
        KeyEvent::Char('d') => return trigger_action(state, ActionId::DetonateSample),
        KeyEvent::Char('s') => return trigger_action(state, ActionId::StartSession),
        KeyEvent::Char('a') => return trigger_action(state, ActionId::JoinSession),
        KeyEvent::Char('t') => return trigger_action(state, ActionId::RunTriage),
        KeyEvent::Char('v') => return trigger_action(state, ActionId::VerifyIntegrity),
        KeyEvent::Char('e') => return trigger_action(state, ActionId::ManageEnv),
        KeyEvent::Char('x') => return trigger_action(state, ActionId::ShredCase),
        KeyEvent::Char('w') => {
            state.modal = TuiModal::SwitchMenu {
                selected: 0,
                switches: state.switches_summary.clone(),
            };
        }
        KeyEvent::Char('b') => {
            state.modal = TuiModal::InputPrompt {
                title: "Verify External .volt Archive".to_string(),
                hint: "Path to .volt or .tar.gz bundle".to_string(),
                value: String::new(),
                masked: false,
                purpose: PromptPurpose::VerifyExternalBundle,
            };
        }
        KeyEvent::Char('g') | KeyEvent::Char('?') => {
            return Some(PendingCommand::Captured {
                title: "VOLT Help & Quick Guide".to_string(),
                args: vec!["guide".to_string()],
                passphrase: None,
                show_modal_on_success: true,
            });
        }
        KeyEvent::Char('D') => {
            return Some(PendingCommand::Captured {
                title: "VOLT System Doctor".to_string(),
                args: vec!["doctor".to_string()],
                passphrase: None,
                show_modal_on_success: true,
            });
        }
        _ => {}
    }
    None
}

fn cycle_idx(cur: usize, len: usize, forward: bool) -> usize {
    if len == 0 {
        0
    } else if forward {
        (cur + 1) % len
    } else {
        (cur + len - 1) % len
    }
}

fn trigger_action(state: &mut TuiState, action: ActionId) -> Option<PendingCommand> {
    match action {
        ActionId::CreateCase => {
            state.modal = TuiModal::CreateCase(CreateCaseForm::new());
            return None;
        }
        ActionId::DetonateSample => {
            state.modal = TuiModal::Detonate(DetonateForm::new());
            return None;
        }
        _ => {}
    }

    let Some(cur) = state.current_case().cloned() else {
        state.status_msg = "No case selected — press [c] to create a new case first".to_string();
        return None;
    };

    match action {
        ActionId::StartSession => Some(PendingCommand::Interactive(vec![
            "start".to_string(),
            cur.name,
        ])),
        ActionId::JoinSession => Some(PendingCommand::Interactive(vec![
            "join".to_string(),
            cur.name,
        ])),
        ActionId::StopSession => Some(PendingCommand::Captured {
            title: format!("Stop {}", cur.name),
            args: vec!["stop".to_string(), cur.name],
            passphrase: None,
            show_modal_on_success: true,
        }),
        ActionId::RunTriage => Some(PendingCommand::Captured {
            title: format!("Triage {}", cur.name),
            args: vec!["triage".to_string(), cur.name],
            passphrase: None,
            show_modal_on_success: true,
        }),
        ActionId::GenerateReport => Some(PendingCommand::CapturedBatch {
            title: format!("Audit Reports ({})", cur.name),
            batches: vec![
                vec!["report".to_string(), cur.name.clone(), "--format".to_string(), "markdown".to_string()],
                vec!["report".to_string(), cur.name, "--format".to_string(), "html".to_string()],
            ],
        }),
        ActionId::DiffCase => {
            let candidates: Vec<String> = state
                .cases
                .iter()
                .filter(|c| c.name != cur.name)
                .map(|c| c.name.clone())
                .collect();
            if candidates.is_empty() {
                state.status_msg = "Need at least 2 cases to run 'volt diff'".to_string();
            } else {
                state.modal = TuiModal::SelectDiffBaseline {
                    candidates,
                    selected: 0,
                };
            }
            None
        }
        ActionId::ReplayStream => Some(PendingCommand::Interactive(vec![
            "replay".to_string(),
            cur.name,
        ])),
        ActionId::TakeScreenshot => Some(PendingCommand::Captured {
            title: format!("Screenshot {}", cur.name),
            args: vec!["screenshot".to_string(), cur.name],
            passphrase: None,
            show_modal_on_success: true,
        }),
        ActionId::CaptureMemdump => Some(PendingCommand::Captured {
            title: format!("QMP Memdump {}", cur.name),
            args: vec!["memdump".to_string(), cur.name],
            passphrase: None,
            show_modal_on_success: true,
        }),
        ActionId::ManageSnapshot => Some(PendingCommand::Captured {
            title: format!("VM Snapshots ({})", cur.name),
            args: vec!["snapshot".to_string(), "list".to_string(), "--case".to_string(), cur.name],
            passphrase: None,
            show_modal_on_success: true,
        }),
        ActionId::ManageEnv => {
            state.modal = TuiModal::InputPrompt {
                title: format!("Set Shared Env in {}", cur.name),
                hint: "Enter KEY=VALUE (or ESC to view/cancel)".to_string(),
                value: String::new(),
                masked: false,
                purpose: PromptPurpose::EnvSetPair,
            };
            None
        }
        ActionId::SealVault => Some(PendingCommand::Captured {
            title: format!("Seal {}", cur.name),
            args: vec!["seal".to_string(), cur.name],
            passphrase: None,
            show_modal_on_success: true,
        }),
        ActionId::SealEncryptVault => {
            state.modal = TuiModal::InputPrompt {
                title: format!("Encrypt Vault ({})", cur.name),
                hint: "Enter GPG Passphrase (stored in VOLT_PASSPHRASE for seal)".to_string(),
                value: String::new(),
                masked: true,
                purpose: PromptPurpose::SealEncryptPassphrase,
            };
            None
        }
        ActionId::UnsealVault => {
            state.modal = TuiModal::InputPrompt {
                title: format!("Unseal Encrypted Vault ({})", cur.name),
                hint: "Enter GPG Passphrase to decrypt vault".to_string(),
                value: String::new(),
                masked: true,
                purpose: PromptPurpose::UnsealPassphrase,
            };
            None
        }
        ActionId::VerifyIntegrity => {
            if cur.is_encrypted {
                state.modal = TuiModal::InputPrompt {
                    title: format!("Verify Encrypted Vault ({})", cur.name),
                    hint: "Enter GPG Passphrase for --decrypt verification".to_string(),
                    value: String::new(),
                    masked: true,
                    purpose: PromptPurpose::VerifyDecryptPassphrase,
                };
                None
            } else {
                Some(PendingCommand::Captured {
                    title: format!("Verify {}", cur.name),
                    args: vec!["verify".to_string(), cur.dir.to_string_lossy().to_string()],
                    passphrase: None,
                    show_modal_on_success: true,
                })
            }
        }
        ActionId::ExportBundle => {
            let out = cur.dir.parent().unwrap_or(Path::new(".")).join(format!("{}.volt", cur.name));
            Some(PendingCommand::Captured {
                title: format!("Export {}", out.display()),
                args: vec![
                    "export".to_string(),
                    cur.name,
                    "--output".to_string(),
                    out.to_string_lossy().to_string(),
                ],
                passphrase: None,
                show_modal_on_success: true,
            })
        }
        ActionId::ShredCase => {
            state.modal = TuiModal::ConfirmShred {
                case_name: cur.name,
                typed: String::new(),
            };
            None
        }
        ActionId::CreateCase | ActionId::DetonateSample => unreachable!(),
    }
}

// ---------------------------------------------------------------------------
// Screen Renderer (Pure String Rendering — Unit-Testable)
// ---------------------------------------------------------------------------

fn pad_clip(s: &str, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    let clean: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let chars: Vec<char> = clean.chars().collect();
    if chars.len() > width {
        if width >= 3 {
            let mut out: String = chars[..width - 2].iter().collect();
            out.push_str("..");
            out
        } else {
            chars[..width].iter().collect()
        }
    } else {
        let mut out = clean;
        for _ in 0..(width - chars.len()) {
            out.push(' ');
        }
        out
    }
}

pub fn render_frame_to_string(state: &TuiState, cols: usize, rows: usize) -> String {
    let cols = cols.max(60);
    let rows = rows.max(16);
    let mut out = String::with_capacity(cols * rows * 2);
    out.push_str("\x1b[H\x1b[0m");

    // 1. Header bar
    let header_left = format!(
        " VOLT TUI v{} | Cases: {} | Filter: {}",
        env!("CARGO_PKG_VERSION"),
        state.cases.len(),
        if state.filter_mode {
            format!("[{}_]", state.filter_query)
        } else if state.filter_query.is_empty() {
            "all".to_string()
        } else {
            state.filter_query.clone()
        }
    );
    out.push_str("\x1b[1;37;44m");
    out.push_str(&pad_clip(&header_left, cols));
    out.push_str("\x1b[0m\r\n");

    // 2. Main Split Body Height
    let body_rows = rows.saturating_sub(4); // header + hotkey bar + status bar + bottom padding
    let left_w = (cols * 32 / 100).clamp(24, 42);
    let right_w = cols.saturating_sub(left_w + 3); // 3 borders: │ ... │ ... │

    let left_lines = build_left_pane_lines(state, left_w, body_rows);
    let right_lines = build_right_pane_lines(state, right_w, body_rows);

    let focus_left = state.focus == FocusPane::CaseList;
    let border_l = if focus_left { "\x1b[1;36m" } else { "\x1b[2;37m" };
    let border_r = if !focus_left { "\x1b[1;36m" } else { "\x1b[2;37m" };

    // Top border
    out.push_str(border_l);
    out.push('┌');
    out.push_str(&"─".repeat(left_w));
    out.push_str(border_r);
    out.push('┬');
    out.push_str(&"─".repeat(right_w));
    out.push_str("┐\x1b[0m\r\n");

    let inner_rows = body_rows.saturating_sub(2);
    for r in 0..inner_rows {
        let ll = left_lines.get(r).map(|s| s.as_str()).unwrap_or("");
        let rl = right_lines.get(r).map(|s| s.as_str()).unwrap_or("");
        out.push_str(border_l);
        out.push('│');
        out.push_str("\x1b[0m");
        out.push_str(&pad_clip_with_ansi(ll, left_w));
        out.push_str(border_r);
        out.push('│');
        out.push_str("\x1b[0m");
        out.push_str(&pad_clip_with_ansi(rl, right_w));
        out.push_str(border_r);
        out.push_str("│\x1b[0m\r\n");
    }

    // Bottom border
    out.push_str(border_l);
    out.push('└');
    out.push_str(&"─".repeat(left_w));
    out.push_str(border_r);
    out.push('┴');
    out.push_str(&"─".repeat(right_w));
    out.push_str("┘\x1b[0m\r\n");

    // 3. Hotkey bar + Status line
    let hotkeys = " [↑/↓]Move [Tab]Pane [1-5]Tabs [c]New [s]Start [d]Detonate [t]Triage [v]Verify [x]Del [w]Net [D]Doctor [?]Help [q]Quit";
    out.push_str("\x1b[30;47m");
    out.push_str(&pad_clip(hotkeys, cols));
    out.push_str("\x1b[0m\r\n");

    let status = format!(" > {}", state.status_msg);
    out.push_str("\x1b[1;33;40m");
    out.push_str(&pad_clip(&status, cols));
    out.push_str("\x1b[0m\x1b[K");

    // Overlay Modal if active
    render_modal_overlay(&mut out, &state.modal, cols, rows);

    out
}

fn pad_clip_with_ansi(s: &str, visible_width: usize) -> String {
    let mut out = String::new();
    let mut vis = 0usize;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            out.push(c);
            if matches!(chars.peek(), Some('[')) {
                out.push(chars.next().unwrap());
                while let Some(&nc) = chars.peek() {
                    out.push(chars.next().unwrap());
                    if ('@'..='~').contains(&nc) {
                        break;
                    }
                }
            }
        } else if !c.is_control() {
            if vis < visible_width {
                out.push(c);
                vis += 1;
            }
        }
    }
    if vis < visible_width {
        out.push_str("\x1b[0m");
        out.push_str(&" ".repeat(visible_width - vis));
    } else {
        out.push_str("\x1b[0m");
    }
    out
}

fn build_left_pane_lines(state: &TuiState, width: usize, max_rows: usize) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push(format!("\x1b[1;36m{}\x1b[0m", pad_clip(" CASES & BOXES (Enter: Open)", width)));
    let filtered = state.filtered_indices();
    if filtered.is_empty() {
        lines.push(" (No cases yet)".to_string());
        lines.push(" Press [c] to create one,".to_string());
        lines.push(" or [d] to detonate sample.".to_string());
        return lines;
    }

    let visible_slots = max_rows.saturating_sub(4);
    let scroll = if state.selected_case >= visible_slots {
        state.selected_case - visible_slots + 1
    } else {
        0
    };

    for (pos, &idx) in filtered.iter().enumerate().skip(scroll).take(visible_slots) {
        let c = &state.cases[idx];
        let badge = match c.status_label.as_str() {
            "ACTIVE" => "\x1b[1;32m*\x1b[0m",
            "SEALED" => "\x1b[1;34m#\x1b[0m",
            "ENCRYPTED" => "\x1b[1;35mE\x1b[0m",
            _ => "\x1b[2mo\x1b[0m",
        };
        let bk = match c.backend.as_str() {
            "kvm" => "KVM",
            "podman" => "POD",
            _ => "SBX",
        };
        let score_tag = c
            .triage
            .as_ref()
            .map(|t| format!(" {}", t.risk_score))
            .unwrap_or_default();
        let line_txt = format!(" {} [{}]{} {}", badge, bk, score_tag, c.name);
        if pos == state.selected_case {
            lines.push(format!("\x1b[7;1m{}\x1b[0m", pad_clip(&strip_ansi_simple(&line_txt), width)));
        } else {
            lines.push(line_txt);
        }
    }
    lines
}

fn build_right_pane_lines(state: &TuiState, width: usize, _max_rows: usize) -> Vec<String> {
    let mut lines = Vec::new();

    // Tab Header
    let tab_names = ["1:Overview/Act", "2:Triage/MITRE", "3:Audit Logs", "4:Report/Term", "5:Switches/Doctor"];
    let mut tab_bar = String::from(" ");
    for (idx, t) in tab_names.iter().enumerate() {
        if idx == state.detail_tab {
            tab_bar.push_str(&format!("\x1b[1;30;46m {} \x1b[0m ", t));
        } else {
            tab_bar.push_str(&format!("\x1b[2m[{}]\x1b[0m ", t));
        }
    }
    lines.push(tab_bar);
    lines.push(format!("\x1b[2m{}\x1b[0m", "─".repeat(width)));

    if state.detail_tab == 4 {
        lines.push("\x1b[1;33m [Active Virtual L2 Switches]\x1b[0m".to_string());
        for sw in &state.switches_summary {
            lines.push(format!("  • {}", sw));
        }
        lines.push(String::new());
        lines.push("\x1b[1;33m [Host Backend Readiness (`volt doctor`)]\x1b[0m".to_string());
        for dl in &state.doctor_lines {
            lines.push(format!("  {}", dl));
        }
        lines.push("  (Press [w] for Switch Manager, [D] for full Doctor report)".to_string());
        return slice_scrolled(lines, state.detail_scroll);
    }

    let Some(c) = state.current_case() else {
        lines.push(" Select or create a case on the left ([c] Create, [d] Detonate).".to_string());
        return lines;
    };

    match state.detail_tab {
        0 => {
            lines.push(format!(
                " \x1b[1mCase:\x1b[0m {}   \x1b[1mStatus:\x1b[0m {}   \x1b[1mBackend:\x1b[0m {}   \x1b[1mMode:\x1b[0m {}",
                c.name, c.status_label, c.backend.to_uppercase(), c.mode.to_uppercase()
            ));
            lines.push(format!(
                " \x1b[1mProfile:\x1b[0m {}   \x1b[1mProxy:\x1b[0m {}   \x1b[1mInvestigator:\x1b[0m {}",
                c.profile, c.proxy, c.investigator
            ));
            if let Some(ref img) = c.image {
                lines.push(format!(" \x1b[1mImage:\x1b[0m {}", img));
            }
            lines.push(format!(" \x1b[1mDir:\x1b[0m   {}", c.dir.display()));
            lines.push(format!("\x1b[1;36m {}\x1b[0m", "─".repeat(width.saturating_sub(2))));
            lines.push(" \x1b[1;33mSelect Action (↑/↓ + Enter):\x1b[0m".to_string());

            let actions = ActionId::all();
            let act_scroll = if state.selected_action >= 12 {
                state.selected_action - 11
            } else {
                0
            };
            for (idx, act) in actions.iter().enumerate().skip(act_scroll) {
                let prefix = if idx == state.selected_action { ">" } else { " " };
                let row = format!(" {} {}", prefix, act.label());
                if idx == state.selected_action && state.focus == FocusPane::Detail {
                    lines.push(format!("\x1b[7;1m{}\x1b[0m", pad_clip(&row, width)));
                } else {
                    lines.push(row);
                }
            }
            lines
        }
        1 => {
            if let Some(ref tr) = c.triage {
                lines.push(format!(
                    " \x1b[1mVerdict:\x1b[0m {} ({}/100) | Files: {} | Packed: {} | YARA: {}",
                    tr.verdict, tr.risk_score, tr.artifacts.len(), tr.high_entropy_alerts, tr.yara_matches
                ));
                lines.push(format!(
                    " \x1b[1mIOCs:\x1b[0m {} IPs, {} Domains, {} URLs | MITRE IDs: {}",
                    tr.extracted_ips.len(), tr.extracted_domains.len(), tr.extracted_urls.len(), tr.mitre_techniques.len()
                ));
                if let Some(ref pc) = tr.pcap_summary {
                    lines.push(format!(
                        " \x1b[1mPCAP:\x1b[0m {} pkts, {} flows, {} TLS/JA3, {} beacons",
                        pc.total_packets, pc.unique_flows.len(), pc.tls_ja3_fingerprints.len(), pc.beacon_suspects.len()
                    ));
                }
                lines.push("\x1b[1;33m MITRE ATT&CK:\x1b[0m".to_string());
                for m in &tr.mitre_techniques {
                    lines.push(format!("  • {} ({}) — {} [{}]", m.id, m.tactic, m.name, m.evidence));
                }
                lines.push("\x1b[1;33m Extracted Domains & URLs:\x1b[0m".to_string());
                for d in tr.extracted_domains.iter().take(10) {
                    lines.push(format!("  • domain: {}", d));
                }
                for u in tr.extracted_urls.iter().take(10) {
                    lines.push(format!("  • url:    {}", u));
                }
                lines.push("\x1b[1;33m Findings:\x1b[0m".to_string());
                for f in tr.behavioral_findings.iter().take(15) {
                    lines.push(format!("  • {}", f));
                }
            } else {
                lines.push(" (No triage results yet — press [t] to run automated triage)".to_string());
            }
            slice_scrolled(lines, state.detail_scroll)
        }
        2 => {
            lines.push(format!(
                "\x1b[1;33m [Hash Chain] ({} recent blocks)\x1b[0m",
                c.chain_preview.len()
            ));
            for l in c.chain_preview.iter().take(10) {
                lines.push(format!("  {}", l));
            }
            lines.push(format!(
                "\x1b[1;33m [FakeNet Requests] ({})\x1b[0m",
                c.fakenet_preview.len()
            ));
            for l in c.fakenet_preview.iter().take(8) {
                lines.push(format!("  {}", l));
            }
            lines.push(format!(
                "\x1b[1;33m [Proxy / DNS Audit] ({})\x1b[0m",
                c.proxy_preview.len()
            ));
            for l in c.proxy_preview.iter().take(8) {
                lines.push(format!("  {}", l));
            }
            lines.push(format!(
                "\x1b[1;33m [File Changes] ({})\x1b[0m",
                c.filediff_preview.len()
            ));
            for l in c.filediff_preview.iter().take(8) {
                lines.push(format!("  {}", l));
            }
            slice_scrolled(lines, state.detail_scroll)
        }
        3 => {
            lines.push("\x1b[1;33m [Audit Report Preview]\x1b[0m".to_string());
            for l in &c.report_lines {
                lines.push(format!("  {}", l));
            }
            lines.push(String::new());
            lines.push("\x1b[1;33m [Terminal Stream Preview]\x1b[0m".to_string());
            for l in &c.terminal_lines {
                lines.push(format!("  {}", l));
            }
            slice_scrolled(lines, state.detail_scroll)
        }
        _ => lines,
    }
}

fn slice_scrolled(mut lines: Vec<String>, scroll: usize) -> Vec<String> {
    if lines.len() <= 2 {
        return lines;
    }
    let header: Vec<String> = lines.drain(0..2).collect();
    let skip = scroll.min(lines.len().saturating_sub(1));
    let mut res = header;
    res.extend(lines.into_iter().skip(skip));
    res
}

fn render_modal_overlay(out: &mut String, modal: &TuiModal, cols: usize, rows: usize) {
    let (title, body_lines): (String, Vec<String>) = match modal {
        TuiModal::None => return,
        TuiModal::CreateCase(f) => {
            let fields = [
                format!("Case ID:          {}", f.case_name),
                format!("Investigator:     {}", f.investigator),
                format!("Backend (←/→):    < {} >", CreateCaseForm::backends()[f.backend_idx]),
                format!("Mode (←/→):       < {} >", CreateCaseForm::modes()[f.mode_idx]),
                format!("Profile (←/→):    < {} >", CreateCaseForm::profiles()[f.profile_idx]),
                format!("Proxy URL:        {}", f.proxy),
                format!("Image / Disk:     {}", f.image),
                format!("KVM --vm-net:     {}", f.vm_net),
                format!("Headless (←/→):   [{}]", if f.headless { "YES" } else { "NO" }),
                format!("Ephemeral/Snap:   [{}]", if f.ephemeral { "YES" } else { "NO" }),
                format!("GPG Encrypt:      [{}]", if f.encrypt { "YES" } else { "NO" }),
            ];
            let mut body = Vec::new();
            for (i, line) in fields.into_iter().enumerate() {
                if i == f.focused_field {
                    body.push(format!("\x1b[7;1m > {} \x1b[0m", line));
                } else {
                    body.push(format!("   {} ", line));
                }
            }
            body.push(String::new());
            body.push(" [↑/↓] Field  [←/→] Cycle  [Enter] Create  [Esc] Cancel".to_string());
            ("Create New Case / Security Box".to_string(), body)
        }
        TuiModal::Detonate(f) => {
            let fields = [
                format!("Sample Path:      {}", f.sample_path),
                format!("Case ID (opt):    {}", f.case_name),
                format!("Backend (←/→):    < {} >", CreateCaseForm::backends()[f.backend_idx]),
                format!("VM/Podman Image:  {}", f.image),
                format!("Timeout (secs):   {}", f.timeout_secs),
                format!("YARA Rules (opt): {}", f.yara_path),
                format!("Syscall Trace:    [{}]", if f.trace { "YES" } else { "NO" }),
                format!("GPG Encrypt:      [{}]", if f.encrypt { "YES" } else { "NO" }),
            ];
            let mut body = Vec::new();
            for (i, line) in fields.into_iter().enumerate() {
                if i == f.focused_field {
                    body.push(format!("\x1b[7;1m > {} \x1b[0m", line));
                } else {
                    body.push(format!("   {} ", line));
                }
            }
            body.push(String::new());
            body.push(" [↑/↓] Field  [←/→] Toggle  [Enter] Detonate  [Esc] Cancel".to_string());
            ("Automated Detonation Pipeline".to_string(), body)
        }
        TuiModal::ConfirmShred { case_name, typed } => {
            let body = vec![
                format!("DANGER: Permanently shred & delete '{}'", case_name),
                "All logs, overlays, PCAPs, and evidence will be wiped.".to_string(),
                String::new(),
                format!("Type '{}' or YES: {}_", case_name, typed),
                String::new(),
                " [Enter] Confirm Shred   [Esc] Cancel".to_string(),
            ];
            ("Confirm Destructive Case Deletion".to_string(), body)
        }
        TuiModal::InputPrompt {
            title,
            hint,
            value,
            masked,
            ..
        } => {
            let shown = if *masked {
                "*".repeat(value.chars().count())
            } else {
                value.clone()
            };
            let body = vec![
                hint.clone(),
                String::new(),
                format!("> {}_", shown),
                String::new(),
                " [Enter] Submit   [Esc] Cancel".to_string(),
            ];
            (title.clone(), body)
        }
        TuiModal::SelectDiffBaseline {
            candidates,
            selected,
        } => {
            let mut body = vec!["Choose baseline case to diff against:".to_string(), String::new()];
            for (i, c) in candidates.iter().enumerate().take(12) {
                if i == *selected {
                    body.push(format!("\x1b[7;1m > {} \x1b[0m", c));
                } else {
                    body.push(format!("   {}", c));
                }
            }
            body.push(String::new());
            body.push(" [↑/↓] Select   [Enter] Run Diff   [Esc] Cancel".to_string());
            ("Select Baseline Case for Diff".to_string(), body)
        }
        TuiModal::SwitchMenu { selected, switches } => {
            let items = [
                "List Active Virtual Switches & Host Bridges",
                "Start Foreground Virtual Switch (switch:<name>)...",
                "Stop Detached Virtual Switch Daemon...",
                "Create Isolated Host Linux Bridge (sudo)...",
            ];
            let mut body = Vec::new();
            for (i, item) in items.iter().enumerate() {
                if i == *selected {
                    body.push(format!("\x1b[7;1m > {} \x1b[0m", item));
                } else {
                    body.push(format!("   {}", item));
                }
            }
            body.push(String::new());
            for s in switches.iter().take(4) {
                body.push(format!(" Active: {}", s));
            }
            body.push(" [↑/↓] Select   [Enter] Run   [Esc] Close".to_string());
            ("Virtual L2 Switch & Linux Bridge Manager".to_string(), body)
        }
        TuiModal::OutputViewer {
            title,
            lines,
            scroll,
        } => {
            let max_vis = rows.saturating_sub(8).max(5);
            let mut body: Vec<String> = lines
                .iter()
                .skip(*scroll)
                .take(max_vis)
                .cloned()
                .collect();
            body.push(String::new());
            body.push(format!(
                " [↑/↓ PgUp/PgDn] Scroll (line {}/{})   [Enter/Esc] Close",
                scroll + 1,
                lines.len().max(1)
            ));
            (title.clone(), body)
        }
    };

    let mw = (cols - 6).min(78).max(48);
    let max_body = (rows - 4).min(body_lines.len());
    let mh = max_body + 2;
    let top = (rows.saturating_sub(mh)) / 2 + 1;
    let left = (cols.saturating_sub(mw)) / 2 + 1;

    let title_pad = format!(" {} ", title);
    let title_clip: String = title_pad.chars().take(mw.saturating_sub(2)).collect();
    let dashes = mw.saturating_sub(title_clip.chars().count() + 1);
    out.push_str(&format!(
        "\x1b[{};{}H\x1b[1;37;44m┌─{}{}┐\x1b[0m",
        top,
        left,
        title_clip,
        "─".repeat(dashes)
    ));
    for (i, line) in body_lines.iter().take(max_body).enumerate() {
        out.push_str(&format!(
            "\x1b[{};{}H\x1b[0;37;40m│{}│\x1b[0m",
            top + 1 + i,
            left,
            pad_clip_with_ansi(line, mw)
        ));
    }
    out.push_str(&format!(
        "\x1b[{};{}H\x1b[1;34;40m└{}┘\x1b[0m",
        top + 1 + max_body,
        left,
        "─".repeat(mw)
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::case::Case;

    #[test]
    fn test_parse_key_sequences() {
        assert_eq!(parse_key_sequence(b"\x1b[A"), Some(KeyEvent::Up));
        assert_eq!(parse_key_sequence(b"\x1b[B"), Some(KeyEvent::Down));
        assert_eq!(parse_key_sequence(b"\x1b[C"), Some(KeyEvent::Right));
        assert_eq!(parse_key_sequence(b"\x1b[D"), Some(KeyEvent::Left));
        assert_eq!(parse_key_sequence(b"\x1b[5~"), Some(KeyEvent::PageUp));
        assert_eq!(parse_key_sequence(b"\x1b[6~"), Some(KeyEvent::PageDown));
        assert_eq!(parse_key_sequence(b"\r"), Some(KeyEvent::Enter));
        assert_eq!(parse_key_sequence(b"\x1b"), Some(KeyEvent::Esc));
        assert_eq!(parse_key_sequence(b"q"), Some(KeyEvent::Char('q')));
        assert_eq!(
            parse_key_events(b"\x7f\x7fAB\r"),
            vec![
                KeyEvent::Backspace,
                KeyEvent::Backspace,
                KeyEvent::Char('A'),
                KeyEvent::Char('B'),
                KeyEvent::Enter,
            ]
        );
    }

    #[test]
    fn test_tui_state_create_detonate_and_render() {
        let tmp = std::env::temp_dir().join(format!("volt_tui_unit_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let mut cfg = VoltConfig::default();
        cfg.cases_dir = tmp.clone();
        let _ = Case::init(&tmp, "TUI-UNIT-01", "Alice", "laptop-dell", "forensics", None, None, None, Some("none".into())).unwrap();

        let mut st = TuiState::new(cfg, None);
        assert!(st.cases.iter().any(|c| c.name == "TUI-UNIT-01"));

        // Render main screen cleanly
        let frame = render_frame_to_string(&st, 100, 32);
        assert!(frame.contains("TUI-UNIT-01"));
        assert!(frame.contains("VOLT TUI"));

        // Open CreateCase modal and cycle backend from sandbox -> kvm
        handle_key_event(&mut st, KeyEvent::Char('c'));
        assert!(matches!(st.modal, TuiModal::CreateCase(_)));
        handle_key_event(&mut st, KeyEvent::Down); // investigator
        handle_key_event(&mut st, KeyEvent::Down); // backend
        handle_key_event(&mut st, KeyEvent::Right); // podman
        handle_key_event(&mut st, KeyEvent::Right); // kvm
        let modal_frame = render_frame_to_string(&st, 100, 32);
        assert!(modal_frame.contains("Create New Case"));
        assert!(modal_frame.contains("< kvm >"));

        let pending = handle_key_event(&mut st, KeyEvent::Enter);
        match pending {
            Some(PendingCommand::Captured { args, .. }) => {
                assert_eq!(args[0], "init");
                assert!(args.windows(2).any(|w| w == ["--backend", "kvm"]));
            }
            other => panic!("Expected init PendingCommand, got {:?}", other),
        }

        // Test shred confirmation safety guard
        handle_key_event(&mut st, KeyEvent::Char('x'));
        assert!(matches!(st.modal, TuiModal::ConfirmShred { .. }));
        assert!(handle_key_event(&mut st, KeyEvent::Enter).is_none(), "Empty confirmation must not shred");
        for ch in "YES".chars() {
            handle_key_event(&mut st, KeyEvent::Char(ch));
        }
        match handle_key_event(&mut st, KeyEvent::Enter) {
            Some(PendingCommand::Captured { args, .. }) => {
                assert_eq!(args, vec!["shred", "TUI-UNIT-01", "--yes"]);
            }
            other => panic!("Expected shred PendingCommand, got {:?}", other),
        }

        let _ = fs::remove_dir_all(&tmp);
    }
}
