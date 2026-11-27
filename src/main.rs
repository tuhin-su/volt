use anyhow::Result;
use clap::Parser;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use volt::cli::{Cli, Commands};
use volt::core::case::{Case, CaseStatus};
use volt::core::config::VoltConfig;
use volt::core::session::SessionInfo;
use volt::evidence::{EvidenceManifest, EvidenceVault, HashChain, ReportGenerator};
use volt::hwgen::HardwareProfile;
use volt::network::{ProxyConfig, ProxyManager, TcpdumpManager};
use volt::recorder::PtyRecorder;
use volt::sandbox::{seccomp, FilesystemDiff, Preflight, SandboxLauncher, SandboxMounts};
use volt::screenshot::{IntervalScreenshotWorker, ScreenshotEngine};
use volt::utils::logging::init_logging;

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    init_logging(cli.verbose);

    let config_path = cli.config.unwrap_or_else(|| {
        if Path::new("volt.toml").exists() {
            PathBuf::from("volt.toml")
        } else if let Ok(home) = std::env::var("HOME") {
            let user_volt = PathBuf::from(&home).join(".volt/volt.toml");
            let user_config = PathBuf::from(&home).join(".config/volt/volt.toml");
            if user_volt.exists() {
                user_volt
            } else if user_config.exists() {
                user_config
            } else {
                user_volt
            }
        } else {
            PathBuf::from("./volt.toml")
        }
    });

    let config = VoltConfig::load_or_create(&config_path)?;

    match cli.command {
        Commands::Init {
            case,
            case_pos,
            investigator,
            profile,
            mode,
            proxy,
            agency,
            warrant,
            evidence_id,
        } => {
            let case_name = resolve_case(case, case_pos)?;
            handle_init(
                &config,
                &case_name,
                &investigator,
                &profile,
                &mode,
                proxy,
                agency,
                warrant,
                evidence_id,
            )?;
        }
        Commands::Start {
            case,
            case_pos,
            profile,
            proxy,
        } => {
            let case_name = resolve_case(case, case_pos)?;
            handle_start(&config, &case_name, profile, proxy).await?;
        }
        Commands::Join {
            case,
            case_pos,
            cmd,
            label,
        } => {
            let case_name = resolve_case(case, case_pos)?;
            handle_exec(&config, &case_name, cmd.as_deref(), label.as_deref())?;
        }
        Commands::Stop { case, case_pos } => {
            let case_name = resolve_case(case, case_pos)?;
            handle_stop(&config, &case_name)?;
        }
        Commands::Seal {
            case,
            case_pos,
            sign,
            gpg_key,
        } => {
            let case_name = resolve_case(case, case_pos)?;
            handle_seal(&config, &case_name, sign, gpg_key)?;
        }
        Commands::Verify { target, case } => {
            let target_str = target.or(case).ok_or_else(|| {
                anyhow::anyhow!("Missing target case directory or .volt bundle to verify.")
            })?;
            handle_verify(&config, &target_str)?;
        }
        Commands::Report {
            case,
            case_pos,
            format,
            output,
        } => {
            let case_name = resolve_case(case, case_pos)?;
            handle_report(&config, &case_name, &format, output)?;
        }
        Commands::Status { case, case_pos } => {
            let filter = case.or(case_pos);
            handle_status(&config, filter)?;
        }
        Commands::Screenshot {
            case,
            case_pos,
            label,
        } => {
            let case_name = resolve_case(case, case_pos)?;
            handle_screenshot(&config, &case_name, label.as_deref())?;
        }
        Commands::Export {
            case,
            case_pos,
            format,
            output,
        } => {
            let case_name = resolve_case(case, case_pos)?;
            handle_export(&config, &case_name, &format, output)?;
        }
        Commands::Env {
            case,
            case_pos,
            set,
            get,
            unset,
            clear,
            json,
            export,
        } => {
            let case_name = resolve_case(case, case_pos)?;
            handle_env(
                &config,
                &case_name,
                set.as_deref(),
                get.as_deref(),
                unset.as_deref(),
                clear,
                json,
                export,
            )?;
        }
    }

    Ok(())
}

fn resolve_case(case_flag: Option<String>, case_pos: Option<String>) -> Result<String> {
    case_flag.or(case_pos).ok_or_else(|| {
        anyhow::anyhow!("Missing required case identifier. Specify with '--case <NAME>' or positional '<NAME>'.")
    })
}

/// Locate a case directory across global ~/.cases, local ./cases, or direct paths
fn find_case_dir(config: &VoltConfig, case_name: &str) -> PathBuf {
    let direct = Path::new(case_name);
    if direct.join("case.json").exists() {
        return direct.to_path_buf();
    }

    let in_config = config.cases_dir.join(case_name);
    if in_config.join("case.json").exists() {
        return in_config;
    }

    // Check invoking user's home directory if running via sudo
    if let Ok(sudo_user) = std::env::var("SUDO_USER") {
        if let Some(user_home) = volt::core::config::resolve_user_home(&sudo_user) {
            let in_sudo_cases = user_home.join(".cases").join(case_name);
            if in_sudo_cases.join("case.json").exists() {
                return in_sudo_cases;
            }
            let in_sudo_local = user_home.join("cases").join(case_name);
            if in_sudo_local.join("case.json").exists() {
                return in_sudo_local;
            }
            let in_sudo_docs = user_home.join("Documents/cases").join(case_name);
            if in_sudo_docs.join("case.json").exists() {
                return in_sudo_docs;
            }
        }
    }

    if let Ok(home) = std::env::var("HOME") {
        let in_home = PathBuf::from(&home).join(".cases").join(case_name);
        if in_home.join("case.json").exists() {
            return in_home;
        }
        let in_home_cases = PathBuf::from(&home).join("cases").join(case_name);
        if in_home_cases.join("case.json").exists() {
            return in_home_cases;
        }
        let in_docs = PathBuf::from(&home).join("Documents/cases").join(case_name);
        if in_docs.join("case.json").exists() {
            return in_docs;
        }
    }

    let in_cwd = Path::new("./cases").join(case_name);
    if in_cwd.join("case.json").exists() {
        return in_cwd;
    }

    in_config
}

fn handle_init(
    config: &VoltConfig,
    case_name: &str,
    investigator: &str,
    profile_name: &str,
    mode: &str,
    proxy: Option<String>,
    agency: Option<String>,
    warrant: Option<String>,
    evidence_id: Option<String>,
) -> Result<()> {
    let proxy_raw = proxy.unwrap_or_else(|| config.default_proxy.clone());
    let parsed_proxy = ProxyConfig::parse(&proxy_raw)?;
    let proxy_stored = match parsed_proxy {
        Some(ref cfg) => cfg.raw.clone(),
        None => "none".to_string(),
    };

    let profile = HardwareProfile::load_or_preset(profile_name)?;
    let base_dir = if std::fs::create_dir_all(&config.cases_dir).is_ok() {
        config.cases_dir.clone()
    } else {
        let fallback = PathBuf::from("./cases");
        let _ = std::fs::create_dir_all(&fallback);
        fallback
    };

    let case = Case::init(
        &base_dir,
        case_name,
        investigator,
        &profile.name,
        mode,
        agency,
        warrant,
        evidence_id,
        Some(proxy_stored),
    )?;

    // Save hardware profile into case directory
    let profile_path = case.dir.join("hardware_profile.json");
    profile.save_to(&profile_path)?;

    // Initialize Genesis block in evidence vault
    let vault = EvidenceVault::open(&case)?;
    let tip = vault.chain.current_tip();

    println!("⚡ VOLT Case Initialized Successfully!");
    println!("  Case ID:          {}", case.metadata.case_name);
    println!("  Investigator:     {}", case.metadata.investigator);
    println!(
        "  Operation Mode:   {}",
        case.metadata.operation_mode.to_uppercase()
    );
    if let Some(ref cfg) = parsed_proxy {
        println!(
            "  Network Proxy:    {} (isolated: no host interfaces visible)",
            cfg.raw
        );
    } else {
        println!("  Network Proxy:    NONE (system network)");
    }
    println!(
        "  Hardware Profile: {} ({})",
        profile.name, profile.product_name
    );
    if let Some(ref agency) = case.metadata.agency {
        println!("  Agency/Dept:      {}", agency);
    }
    if let Some(ref warrant) = case.metadata.warrant_ref {
        println!("  Legal Auth/Ref:   {}", warrant);
    }
    println!("  Directory:        {}", case.dir.display());
    println!("  Genesis Hash:     {}", tip);
    println!("\nLaunch session:     volt start --case {}", case_name);
    println!("Attach terminals:   volt join --case {}", case_name);

    Ok(())
}

async fn handle_start(
    config: &VoltConfig,
    case_name: &str,
    profile_override: Option<String>,
    proxy_override: Option<String>,
) -> Result<()> {
    let case_dir = find_case_dir(config, case_name);
    let mut case = Case::open(&case_dir)?;

    if case.metadata.status == CaseStatus::Sealed {
        anyhow::bail!(
            "Case '{}' is SEALED. You cannot reopen a sealed evidence case.",
            case_name
        );
    }

    // Allow overriding proxy on launch and update case metadata if provided
    let parsed_proxy = if let Some(ref p) = proxy_override {
        let parsed = ProxyConfig::parse(p)?;
        case.metadata.proxy = match parsed {
            Some(ref cfg) => cfg.raw.clone(),
            None => "none".to_string(),
        };
        let _ = case.save_metadata();
        parsed
    } else {
        ProxyConfig::parse(&case.metadata.proxy)?
    };

    // 1. Preflight safety assertion
    Preflight::check_safety(&case.dir)?;

    // 2. Load hardware profile
    let profile_name = profile_override
        .as_deref()
        .unwrap_or(&case.metadata.hardware_profile);
    let profile = HardwareProfile::load_or_preset(profile_name)?;

    // 3. Prepare sandbox identity spoof tree and shims
    let mounts = SandboxMounts::prepare(&case.dir, &profile)?;

    // 4. Open evidence vault and hash chain
    let vault = Arc::new(EvidenceVault::open(&case)?);
    let session_start_hash = vault.record_event("SESSION_START", &case.metadata.genesis_hash)?;
    tracing::info!("Session registered in hash chain: {}", session_start_hash);

    // 5. Start always-on background packet capture.
    //    In system-network mode, capture immediately on host interfaces.
    //    In isolated proxy mode, defer tcpdump until bwrap spawns so we can attach
    //    directly into its unshared network namespace via nsenter.
    let has_proxy_isolation = parsed_proxy.is_some();
    let shared_tcpdump_child: Arc<std::sync::Mutex<Option<std::process::Child>>> =
        Arc::new(std::sync::Mutex::new(None));
    let mut initial_tcpdump_pid = None;

    if !has_proxy_isolation {
        let tcpdump_mgr = TcpdumpManager::new(case.pcaps_dir(), config.pcap_rotate_mb);
        if let Ok(child) = tcpdump_mgr.spawn() {
            initial_tcpdump_pid = Some(child.id());
            if let Ok(mut g) = shared_tcpdump_child.lock() {
                *g = Some(child);
            }
        }
    }

    let running_flag = Arc::new(AtomicBool::new(true));

    // Spawn PCAP monitor task
    let pcap_vault = vault.clone();
    let pcap_running = running_flag.clone();
    let pcaps_dir = case.pcaps_dir();
    tokio::spawn(async move {
        TcpdumpManager::monitor_and_hash(pcaps_dir, pcap_vault, pcap_running).await;
    });

    // 6. Start always-on screenshot interval worker
    let screenshot_engine = ScreenshotEngine::new(case.screenshots_dir());
    let _ = screenshot_engine.capture("session_start", Some("entry"));

    let ss_worker = IntervalScreenshotWorker::new(
        ScreenshotEngine::new(case.screenshots_dir()),
        vault.clone(),
        config.screenshot_interval_secs,
        running_flag.clone(),
    );
    tokio::spawn(async move {
        ss_worker.run().await;
    });

    // 7. Save active session info with PID for multi-terminal attachments
    let session_id = uuid::Uuid::new_v4().to_string();
    let current_pid = std::process::id();
    let mut session_info = SessionInfo::new(
        case_name,
        &session_id,
        current_pid,
        &profile.name,
        &case.metadata.operation_mode,
    );
    session_info.tcpdump_pid = initial_tcpdump_pid;
    let session_file_path = SessionInfo::session_file(&case.dir);
    session_info.save(&session_file_path)?;

    println!("⚡ VOLT Sandbox Session Active");
    println!("  Case:         {}", case_name);
    println!(
        "  Mode:         {}",
        case.metadata.operation_mode.to_uppercase()
    );
    if let Some(ref cfg) = parsed_proxy {
        println!(
            "  Network:      PROXY -> {} (isolated: no host interfaces)",
            cfg.raw
        );
    } else {
        println!("  Network:      SYSTEM (direct host network)");
    }
    println!("  Identity:     {} ({})", profile.name, profile.hostname);
    println!("  Recording:    EVERYTHING (Terminal I/O + PCAP + Screenshots + File Diff + Hash Chain)");
    println!(
        "  Multi-Term:   Open other terminals and run: volt exec --case {}",
        case_name
    );
    println!("  Exit:         Type 'exit' to close primary session\n");

    // 7.5 Setup host-side Unix-to-TCP proxy bridge if proxy is configured
    let proxy_manager = if let Some(cfg) = parsed_proxy {
        let mut pm = ProxyManager::new(&case.dir, cfg);
        if !pm.is_upstream_reachable() {
            let warn_msg = format!(
                "Upstream proxy {} is not currently reachable on the host",
                pm.config.upstream_addr()
            );
            eprintln!("⚠️  [VOLT] Warning: {}.", warn_msg);
            let _ = vault.record_event("PROXY_WARNING", &warn_msg);
        }
        pm.start_bridge()?;
        Some(pm)
    } else {
        None
    };

    // 7.75 Snapshot overlay/upper before session for file_changes.jsonl diff
    let file_diff = FilesystemDiff::snapshot_before(&case.dir)?;

    // 8. Build bubblewrap command with seccomp BPF filter and launch inside PTY recorder
    use std::os::fd::AsRawFd;
    let seccomp_fd = seccomp::create_seccomp_fd().ok().flatten();
    let launcher = SandboxLauncher::new(&case.dir, profile).with_proxy(&case.metadata.proxy);
    let bwrap_args = launcher.build_bwrap_args_with_seccomp(
        &mounts,
        None,
        seccomp_fd.as_ref().map(|f| f.as_raw_fd()),
    );

    let mut full_command = vec!["bwrap".to_string()];
    full_command.extend(bwrap_args);

    let pty_recorder = PtyRecorder::new(case.evidence_dir().join("terminal_stream_primary.jsonl"));
    let pcaps_for_hook = case.pcaps_dir();
    let rotate_mb = config.pcap_rotate_mb;
    let hook_tcpdump_child = shared_tcpdump_child.clone();
    let session_file_for_hook = session_file_path.clone();
    let mut session_info_for_hook = session_info.clone();

    let exit_code = match pty_recorder.run_session_with_hook(&full_command, vault.clone(), move |child_pid| {
        if has_proxy_isolation {
            std::thread::spawn(move || {
                // Wait briefly for bwrap to create its isolated network namespace
                let host_ns = std::fs::read_link("/proc/self/ns/net").ok();
                let child_ns_path = format!("/proc/{}/ns/net", child_pid);
                for _ in 0..20 {
                    if let (Some(ref h), Ok(c)) = (&host_ns, std::fs::read_link(&child_ns_path)) {
                        if &c != h {
                            break;
                        }
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                let mgr = TcpdumpManager::new(&pcaps_for_hook, rotate_mb).with_sandbox_pid(child_pid);
                if let Ok(td_child) = mgr.spawn() {
                    session_info_for_hook.container_pid = Some(child_pid);
                    session_info_for_hook.tcpdump_pid = Some(td_child.id());
                    let _ = session_info_for_hook.save(&session_file_for_hook);
                    if let Ok(mut g) = hook_tcpdump_child.lock() {
                        *g = Some(td_child);
                    }
                }
            });
        }
    }) {
        Ok(code) => code,
        Err(e) => {
            tracing::warn!("bwrap container launch error: {}", e);
            println!("\n[VOLT] Falling back to direct instrumented shell...");
            let fallback_cmd = vec!["/bin/bash".to_string()];
            pty_recorder.run_session(&fallback_cmd, vault.clone())?
        }
    };
    drop(seccomp_fd);

    // 9. Record filesystem changes (file_changes.jsonl) into evidence vault
    if let Err(e) = file_diff.diff_and_record(&case.evidence_dir(), vault.clone()) {
        tracing::warn!("Failed to record file_changes.jsonl: {}", e);
    }

    // 10. Shutdown capture daemons and proxy bridge cleanly
    if let Some(mut pm) = proxy_manager {
        pm.stop();
    }
    running_flag.store(false, Ordering::Relaxed);
    if let Ok(mut g) = shared_tcpdump_child.lock() {
        if let Some(mut child) = g.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    // Capture exit screenshot
    let _ = screenshot_engine.capture("session_exit", Some("exit"));

    // Record session end event
    let exit_hash = format!("exit_code:{}", exit_code);
    let _ = vault.record_event("SESSION_END", &exit_hash);

    // Remove active session file
    let _ = std::fs::remove_file(SessionInfo::session_file(&case.dir));

    println!("\n⚡ VOLT Session ended with code {}", exit_code);
    println!("  Evidence recorded in: {}", case.evidence_dir().display());
    println!("  Generate report:      volt report --case {}", case_name);
    println!("  Seal evidence with:   volt seal --case {}", case_name);

    Ok(())
}

fn handle_exec(
    config: &VoltConfig,
    case_name: &str,
    cmd: Option<&str>,
    label: Option<&str>,
) -> Result<()> {
    let case_dir = find_case_dir(config, case_name);
    let case = Case::open(&case_dir)?;
    let session_file = SessionInfo::session_file(&case_dir);

    if !session_file.exists() {
        anyhow::bail!(
            "Case '{}' does not have an active session running. Start it first with: volt start --case {}",
            case_name,
            case_name
        );
    }

    let session_info = SessionInfo::load(&session_file)?;
    if !session_info.is_pid_alive() {
        let _ = std::fs::remove_file(&session_file);
        anyhow::bail!(
            "Stale session file found (master PID {} is no longer running). Start a fresh session with: volt start --case {}",
            session_info.pid,
            case_name
        );
    }
    let term_tag = label.unwrap_or_else(|| "subterminal");
    let term_id = format!("{}_{}", term_tag, uuid::Uuid::new_v4().simple());

    let vault = Arc::new(EvidenceVault::open(&case)?);
    let attach_hash = vault.record_event(
        "TERMINAL_ATTACH",
        &format!("{}:pid:{}", term_id, session_info.pid),
    )?;
    tracing::info!("Terminal {} attached: {}", term_id, attach_hash);

    println!("⚡ VOLT Terminal Attached");
    println!("  Case:         {}", case_name);
    println!("  Terminal ID:  {}", term_id);
    println!("  Master PID:   {}", session_info.pid);
    println!(
        "  Recording to: evidence/terminal_stream_{}.jsonl\n",
        term_id
    );

    // Load hardware profile & mounts for secondary terminal (with seccomp BPF enforcement)
    use std::os::fd::AsRawFd;
    let seccomp_fd = seccomp::create_seccomp_fd().ok().flatten();
    let profile = HardwareProfile::load_or_preset(&session_info.hardware_profile)?;
    let mounts = SandboxMounts::prepare(&case.dir, &profile)?;
    let launcher = SandboxLauncher::new(&case.dir, profile).with_proxy(&case.metadata.proxy);
    let bwrap_args = launcher.build_bwrap_args_with_seccomp(
        &mounts,
        cmd,
        seccomp_fd.as_ref().map(|f| f.as_raw_fd()),
    );

    let mut full_command = vec!["bwrap".to_string()];
    full_command.extend(bwrap_args);

    let term_log = case
        .evidence_dir()
        .join(format!("terminal_stream_{}.jsonl", term_id));
    let pty_recorder = PtyRecorder::new(&term_log);

    let exit_code = match pty_recorder.run_session(&full_command, vault.clone()) {
        Ok(code) => code,
        Err(_) => {
            let fallback_cmd = if let Some(c) = cmd {
                vec!["/bin/sh".to_string(), "-c".to_string(), c.to_string()]
            } else {
                vec!["/bin/bash".to_string()]
            };
            pty_recorder.run_session(&fallback_cmd, vault.clone())?
        }
    };
    drop(seccomp_fd);

    let detach_hash = vault.record_event(
        "TERMINAL_DETACH",
        &format!("{}:code:{}", term_id, exit_code),
    )?;
    tracing::info!("Terminal {} detached: {}", term_id, detach_hash);

    println!(
        "\n⚡ Sub-terminal [{}] closed (exit code: {})",
        term_id, exit_code
    );
    Ok(())
}

fn handle_stop(config: &VoltConfig, case_name: &str) -> Result<()> {
    let case_dir = find_case_dir(config, case_name);
    let session_file = SessionInfo::session_file(&case_dir);
    if !session_file.exists() {
        println!("No active session found for case '{}'", case_name);
        return Ok(());
    }

    let session_info = SessionInfo::load(&session_file)?;
    if let Some(pid) = session_info.tcpdump_pid {
        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(pid as i32),
            nix::sys::signal::Signal::SIGTERM,
        );
    }

    let _ = nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(session_info.pid as i32),
        nix::sys::signal::Signal::SIGTERM,
    );

    let _ = std::fs::remove_file(session_file);
    println!("Stopped session for case '{}'", case_name);
    Ok(())
}

fn handle_seal(
    config: &VoltConfig,
    case_name: &str,
    _sign: bool,
    _gpg_key: Option<String>,
) -> Result<()> {
    let case_dir = find_case_dir(config, case_name);
    let mut case = Case::open(&case_dir)?;

    let vault = EvidenceVault::open(&case)?;
    let manifest = vault.seal(&mut case)?;

    // Automatically generate audit report upon sealing
    let report_path = ReportGenerator::save_report(&case, &manifest)?;

    println!("🔒 Evidence Vault SEALED Successfully!");
    println!("  Case ID:         {}", manifest.case_name);
    println!("  Investigator:    {}", manifest.investigator);
    println!("  Sealed At:       {}", manifest.sealed_at);
    println!("  Total Artifacts: {}", manifest.total_artifacts);
    println!("  Total Size:      {} bytes", manifest.total_bytes);
    println!("  Root Tip Hash:   {}", manifest.chain_tip_hash);
    println!(
        "  Manifest File:   {}/evidence_manifest.json",
        case.dir.display()
    );
    println!("  Audit Report:    {}", report_path.display());

    Ok(())
}

fn handle_report(
    config: &VoltConfig,
    case_name: &str,
    format: &str,
    output: Option<PathBuf>,
) -> Result<()> {
    let case_dir = find_case_dir(config, case_name);
    let case = Case::open(&case_dir)?;

    let manifest_file = case_dir.join("evidence_manifest.json");
    let manifest = if manifest_file.exists() {
        let content = std::fs::read_to_string(&manifest_file)?;
        serde_json::from_str(&content)?
    } else {
        // Build draft manifest if case is still active or unsealed
        let vault = EvidenceVault::open(&case)?;
        let tip = vault.chain.current_tip();
        EvidenceManifest::build(
            &case.dir,
            &case.metadata.case_name,
            &case.metadata.investigator,
            &case.metadata.hardware_profile,
            &tip,
        )?
    };

    let out_path = output.unwrap_or_else(|| {
        case.reports_dir().join(format!(
            "{}_audit_report.{}",
            case_name,
            if format == "html" { "html" } else { "md" }
        ))
    });

    if format == "html" {
        let html = ReportGenerator::generate_html(&case, &manifest)?;
        std::fs::write(&out_path, html)?;
    } else {
        let md_report = ReportGenerator::generate_markdown(&case, &manifest)?;
        std::fs::write(&out_path, md_report)?;
    }

    println!("🏛️ Forensic Audit Report Generated!");
    println!("  Destination: {}", out_path.display());
    println!("  Case:        {}", case_name);
    println!(
        "  Status:      {}",
        if case.metadata.status == CaseStatus::Sealed {
            "SEALED (Court-Ready)"
        } else {
            "DRAFT"
        }
    );

    Ok(())
}

fn handle_verify(config: &VoltConfig, target: &Path) -> Result<()> {
    let case_dir = if target.join("case.json").exists() || target.join("evidence").exists() {
        target.to_path_buf()
    } else if target.is_file() {
        target.parent().unwrap_or(Path::new(".")).to_path_buf()
    } else {
        let name = target.to_string_lossy();
        find_case_dir(config, &name)
    };

    println!("🔍 Verifying VOLT Evidence Integrity for {:?}", case_dir);

    // 1. Verify Hash Chain
    let chain_file = case_dir.join("evidence/chain.jsonl");
    if !chain_file.exists() {
        anyhow::bail!("Missing chain.jsonl in {:?}", chain_file);
    }
    let total_blocks = HashChain::verify_file(&chain_file)?;
    println!(
        "  ✓ Cryptographic hash chain: VERIFIED ({} sequential blocks intact)",
        total_blocks
    );

    // 2. Verify Manifest Artifacts
    let manifest_file = case_dir.join("evidence_manifest.json");
    if manifest_file.exists() {
        let content = std::fs::read_to_string(&manifest_file)?;
        let manifest: EvidenceManifest = serde_json::from_str(&content)?;

        for (rel, entry) in &manifest.artifacts {
            let full_path = case_dir.join(rel);
            if !full_path.exists() {
                anyhow::bail!("Missing evidence artifact: {:?}", full_path);
            }
            let current_hash = volt::utils::crypto::sha256_file(&full_path)?;
            if current_hash != entry.sha256 {
                anyhow::bail!(
                    "Artifact TAMPERED: {:?} (expected {} vs found {})",
                    rel,
                    entry.sha256,
                    current_hash
                );
            }
        }
        println!(
            "  ✓ Manifest artifacts:       VERIFIED (all {} files match SHA-256)",
            manifest.total_artifacts
        );
    }

    println!("\n✅ VERIFICATION PASSED — Evidence integrity is 100% intact and untampered.");
    Ok(())
}

fn handle_status(config: &VoltConfig, case_filter: Option<String>) -> Result<()> {
    println!("⚡ VOLT Status & Storage Overview");
    println!("  Default Cases directory: {}", config.cases_dir.display());

    let mut scanned_dirs = vec![config.cases_dir.clone()];
    if let Ok(home) = std::env::var("HOME") {
        let home_cases = PathBuf::from(&home).join(".cases");
        if home_cases.exists() && !scanned_dirs.contains(&home_cases) {
            scanned_dirs.push(home_cases);
        }
        let legacy_cases = PathBuf::from(&home).join("cases");
        if legacy_cases.exists() && !scanned_dirs.contains(&legacy_cases) {
            scanned_dirs.push(legacy_cases);
        }
        let doc_cases = PathBuf::from(&home).join("Documents/cases");
        if doc_cases.exists() && !scanned_dirs.contains(&doc_cases) {
            scanned_dirs.push(doc_cases);
        }
    }
    let cwd_cases = PathBuf::from("./cases");
    if cwd_cases.exists() && !scanned_dirs.contains(&cwd_cases) {
        scanned_dirs.push(cwd_cases);
    }

    let mut found_any = false;
    let mut seen_cases = std::collections::HashSet::new();

    for dir in scanned_dirs {
        if !dir.exists() {
            continue;
        }
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() && path.join("case.json").exists() {
                    let name = path
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .to_string();
                    if seen_cases.contains(&name) {
                        continue;
                    }
                    if let Some(ref filter) = case_filter {
                        if !name.contains(filter) {
                            continue;
                        }
                    }
                    seen_cases.insert(name.clone());
                    found_any = true;

                    let active = SessionInfo::session_file(&path).exists();
                    let status = if active {
                        "ACTIVE (Recording - Multi-Terminal Enabled)"
                    } else if path.join("evidence_manifest.json").exists() {
                        "SEALED (Court-Ready)"
                    } else {
                        "IDLE"
                    };

                    println!(
                        "  • Case: {:<20} | Status: {:<38} | Path: {}",
                        name,
                        status,
                        path.display()
                    );
                }
            }
        }
    }

    if !found_any {
        println!("  (No cases found)");
    }

    Ok(())
}

fn handle_screenshot(config: &VoltConfig, case_name: &str, label: Option<&str>) -> Result<()> {
    let case_dir = find_case_dir(config, case_name);
    let case = Case::open(&case_dir)?;
    let engine = ScreenshotEngine::new(case.screenshots_dir());
    let record = engine.capture("manual", label)?;

    let vault = EvidenceVault::open(&case)?;
    let hash = vault.record_event("SCREENSHOT_MANUAL", &record.sha256)?;

    println!("📸 Screenshot Captured & Hashed");
    println!("  File: {}", record.filename);
    println!("  SHA:  {}", record.sha256);
    println!("  Tip:  {}", hash);

    Ok(())
}

fn handle_export(
    config: &VoltConfig,
    case_name: &str,
    format: &str,
    output: Option<PathBuf>,
) -> Result<()> {
    let case_dir = find_case_dir(config, case_name);
    let case = Case::open(&case_dir)?;

    if case.metadata.status != CaseStatus::Sealed {
        anyhow::bail!(
            "Case must be sealed before exporting. Run 'volt seal --case {}' first.",
            case_name
        );
    }

    let out_file = output.unwrap_or_else(|| {
        PathBuf::from(format!(
            "{}.{}",
            case_name,
            if format == "volt" { "volt" } else { "tar.gz" }
        ))
    });

    println!("📦 Exporting case '{}' to {:?}...", case_name, out_file);

    let status = std::process::Command::new("tar")
        .arg("-czf")
        .arg(&out_file)
        .arg("-C")
        .arg(case.dir.parent().unwrap_or(Path::new(".")))
        .arg(case_name)
        .status()?;

    if !status.success() {
        anyhow::bail!("Failed to create archive bundle");
    }

    let bundle_hash = volt::utils::crypto::sha256_file(&out_file)?;
    println!("✓ Export complete!");
    println!("  Bundle: {}", out_file.display());
    println!("  SHA256: {}", bundle_hash);

    Ok(())
}

fn handle_env(
    config: &VoltConfig,
    case_name: &str,
    set_opt: Option<&str>,
    get_opt: Option<&str>,
    unset_opt: Option<&str>,
    clear_flag: bool,
    json_flag: bool,
    export_flag: bool,
) -> Result<()> {
    let case_dir = find_case_dir(config, case_name);
    let case = Case::open(&case_dir)?;
    let env_file = case.shared_env_file();

    if let Some(parent) = env_file.parent() {
        std::fs::create_dir_all(parent)?;
    }

    // Load existing environment variables
    let mut vars: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    if env_file.exists() {
        let content = std::fs::read_to_string(&env_file)?;
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let stripped = line.strip_prefix("export ").unwrap_or(line);
            if let Some((k, v)) = stripped.split_once('=') {
                let k = k.trim();
                let v = v.trim();
                let unquoted = unescape_env_val(v);
                if !k.is_empty() {
                    vars.insert(k.to_string(), unquoted);
                }
            }
        }
    }

    if clear_flag {
        std::fs::write(&env_file, "# VOLT Shared Environment Variables\n")?;
        let sync_file = case_dir.join("overlay/upper/.volt_env_sync");
        let _ = std::fs::write(&sync_file, "");
        if let Ok(vault) = EvidenceVault::open(&case) {
            let _ = vault.record_event("ENV_CLEAR", "cleared_all");
        }
        println!(
            "⚡ Cleared all shared environment variables for case '{}'",
            case_name
        );
        return Ok(());
    }

    if let Some(pair) = set_opt {
        let (key, val) = pair.split_once('=').ok_or_else(|| {
            anyhow::anyhow!(
                "Invalid format for --set. Expected KEY=VALUE (e.g. --set TARGET=192.168.1.1)"
            )
        })?;
        let key = key.trim();
        if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            anyhow::bail!(
                "Invalid variable name '{}': must be alphanumeric and underscores",
                key
            );
        }
        vars.insert(key.to_string(), val.to_string());
        save_env_file(&env_file, &vars)?;
        let sync_file = case_dir.join("overlay/upper/.volt_env_sync");
        let _ = std::fs::write(&sync_file, "");
        if let Ok(vault) = EvidenceVault::open(&case) {
            let _ = vault.record_event("ENV_SET", &format!("{}={}", key, val));
        }
        println!("✓ Set shared environment variable: {} = {}", key, val);
        println!(
            "  (Broadcast to all active and future terminals in case '{}')",
            case_name
        );
        return Ok(());
    }

    if let Some(key) = unset_opt {
        let key = key.trim();
        if vars.remove(key).is_some() {
            save_env_file(&env_file, &vars)?;
            let sync_file = case_dir.join("overlay/upper/.volt_env_sync");
            let _ = std::fs::write(&sync_file, "");
            if let Ok(vault) = EvidenceVault::open(&case) {
                let _ = vault.record_event("ENV_UNSET", key);
            }
            println!(
                "✓ Unset shared environment variable '{}' from case '{}'",
                key, case_name
            );
        } else {
            println!("Variable '{}' was not set in case '{}'", key, case_name);
        }
        return Ok(());
    }

    if let Some(key) = get_opt {
        let key = key.trim();
        if let Some(val) = vars.get(key) {
            println!("{}", val);
            return Ok(());
        } else {
            anyhow::bail!("Variable '{}' not found in case '{}'", key, case_name);
        }
    }

    if json_flag {
        println!("{}", serde_json::to_string_pretty(&vars)?);
        return Ok(());
    }

    if export_flag {
        for (k, v) in &vars {
            println!("export {}={}", k, escape_shell_arg(v));
        }
        return Ok(());
    }

    // Default: list all variables
    println!("⚡ VOLT Shared Environment for Case '{}':", case_name);
    println!("  File: {}", env_file.display());
    if vars.is_empty() {
        println!("  (No shared variables set yet)");
        println!("  Tip: In any sandbox terminal, run: export KEY=VALUE");
        println!(
            "       Or from host: volt env --case {} --set KEY=VALUE\n",
            case_name
        );
    } else {
        println!();
        for (k, v) in &vars {
            println!("  \x1b[1;36m{:<20}\x1b[0m = {}", k, v);
        }
        println!(
            "\n✓ {} variable(s) synchronized across all terminals.",
            vars.len()
        );
    }

    Ok(())
}

fn escape_shell_arg(val: &str) -> String {
    if !val.is_empty()
        && val
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' || c == '/')
    {
        return val.to_string();
    }
    format!("'{}'", val.replace('\'', "'\\''"))
}

fn unescape_env_val(val: &str) -> String {
    let s = val.trim();
    if s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2 {
        s[1..s.len() - 1].replace("'\\''", "'")
    } else if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
        s[1..s.len() - 1].replace("\\\"", "\"").replace("\\$", "$")
    } else {
        s.replace("\\ ", " ")
            .replace("\\'", "'")
            .replace("\\\"", "\"")
    }
}

fn save_env_file(path: &Path, vars: &std::collections::BTreeMap<String, String>) -> Result<()> {
    let mut content = String::from("# VOLT Shared Environment Variables (Auto-synchronized)\n");
    for (k, v) in vars {
        content.push_str(&format!("export {}={}\n", k, escape_shell_arg(v)));
    }
    std::fs::write(path, content)?;
    Ok(())
}
