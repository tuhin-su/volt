use anyhow::{bail, Result};
use clap::Parser;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use volt::backend::kvm::{manage_vm_snapshot, KvmLauncher, KvmOptions, VmNetSpec};
use volt::backend::podman::{
    ensure_podman_image, validate_cdi_devices, PodmanLauncher, PodmanOptions,
};
use volt::backend::BackendKind;
use volt::cli::{Cli, Commands, SwitchAction};
use volt::core::case::{Case, CaseStatus, SandboxOptions};
use volt::core::config::VoltConfig;
use volt::core::session::SessionInfo;
use volt::evidence::replay::replay_terminal_stream;
use volt::evidence::{crypto_ext, EvidenceManifest, EvidenceVault, HashChain, ReportGenerator, TriageReport};
use volt::hwgen::HardwareProfile;
use volt::network::switch::{
    create_isolated_linux_bridge, default_switch_dir, interface_exists, spawn_detached_switch,
    stop_switch_daemon, switch_socket_path,
};
use volt::network::{
    FakeNetServer, GatewayMode, ProxyConfig, ProxyManager, TcpdumpManager, VirtualSwitch,
    VoltVmGateway,
};
use volt::recorder::PtyRecorder;
use volt::sandbox::cgroups::ResourceLimits;
use volt::sandbox::{seccomp, FilesystemDiff, Preflight, SandboxLauncher, SandboxMounts};
use volt::screenshot::{IntervalScreenshotWorker, ScreenshotEngine};
use volt::utils::logging::init_logging;

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    init_logging(cli.verbose);

    let explicit_config = cli.config.clone();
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
            backend,
            image,
            cdi_devices,
            cdi_dirs,
            headless,
            ephemeral,
            max_ram,
            max_cpu,
            max_pids,
            timeout,
            vcpus,
            ram,
            disk_size,
            vm_display,
            vm_net,
            kernel,
            initrd,
            append,
            snapshot,
            kvm,
            no_kvm,
            arch,
            cloud_init,
            ssh_port,
            encrypt,
            agency,
            warrant,
            evidence_id,
        } => {
            let case_name = resolve_case(case, case_pos)?;
            let backend_kind = BackendKind::parse(
                backend.as_deref().unwrap_or(&config.default_backend),
            )?;

            // Validate VM network specs up front
            for spec in &vm_net {
                VmNetSpec::parse(spec)?;
            }

            let limits = ResourceLimits {
                max_ram: max_ram.clone(),
                max_cpu: max_cpu.clone(),
                max_pids,
                timeout_secs: timeout,
            };

            let sandbox_opts = if backend_kind == BackendKind::Sandbox {
                Some(SandboxOptions {
                    headless,
                    ephemeral,
                    limits: limits.clone(),
                })
            } else {
                None
            };

            let podman_opts = if backend_kind == BackendKind::Podman {
                if image.is_none() {
                    bail!("--backend podman requires --image <registry/tag | file.tar.xz | rootfs.xz>");
                }
                Some(PodmanOptions {
                    cdi_devices,
                    cdi_dirs,
                    headless,
                    ephemeral,
                    memory: max_ram,
                    cpus: max_cpu,
                    pids_limit: max_pids,
                    timeout_secs: timeout,
                })
            } else {
                None
            };

            let kvm_opts = if backend_kind == BackendKind::Kvm {
                if image.is_none() && kernel.is_none() {
                    bail!("--backend kvm requires --image <qcow2/img/iso/qcow2.xz> (or --kernel)");
                }
                let accel = if kvm {
                    Some("kvm".to_string())
                } else if no_kvm {
                    Some("tcg".to_string())
                } else {
                    None
                };
                let mut opts = KvmOptions {
                    vcpus: vcpus.unwrap_or(2),
                    ram: ram.unwrap_or_else(|| "2048M".to_string()),
                    disk_size,
                    display: vm_display.unwrap_or_else(|| "none".to_string()),
                    kernel,
                    initrd,
                    append,
                    snapshot: snapshot || ephemeral,
                    net_specs: vm_net,
                    cloud_init,
                    ssh_port,
                    accel,
                    arch: arch.unwrap_or_else(|| "x86_64".to_string()),
                    timeout_secs: timeout,
                };
                if opts.net_specs.is_empty() && proxy.as_deref() == Some("none") {
                    opts.net_specs = vec!["user".to_string()];
                }
                Some(opts)
            } else {
                None
            };

            handle_init(
                &config,
                &case_name,
                &investigator,
                &profile,
                &mode,
                proxy,
                backend_kind,
                image,
                sandbox_opts,
                podman_opts,
                kvm_opts,
                encrypt,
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
            backend,
            image,
            cdi_devices,
            headless,
            ephemeral,
            timeout,
            vm_net,
            vm_display,
            snapshot,
            trace,
            mcp,
            mcp_port,
            mcp_token,
        } => {
            let case_name = resolve_case(case, case_pos)?;
            handle_start(
                &config,
                &case_name,
                profile,
                proxy,
                backend,
                image,
                cdi_devices,
                headless,
                ephemeral,
                timeout,
                vm_net,
                vm_display,
                snapshot,
                trace,
                None,
                mcp,
                mcp_port,
                mcp_token,
            )
            .await?;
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
        Commands::Switch { action } => {
            handle_switch(action).await?;
        }
        Commands::Snapshot { action, case, tag } => {
            let case_name = resolve_case(case, None)?;
            handle_snapshot(&config, &case_name, &action, tag.as_deref())?;
        }
        Commands::Triage { case, case_pos, yara } => {
            let case_name = resolve_case(case, case_pos)?;
            handle_triage(&config, &case_name, yara.as_deref())?;
        }
        Commands::Memdump { case, case_pos, label } => {
            let case_name = resolve_case(case, case_pos)?;
            handle_memdump(&config, &case_name, label.as_deref())?;
        }
        Commands::Replay {
            case,
            case_pos,
            stream,
            speed,
        } => {
            let case_name = resolve_case(case, case_pos)?;
            handle_replay(&config, &case_name, &stream, speed)?;
        }
        Commands::Seal {
            case,
            case_pos,
            sign,
            encrypt,
            gpg_key,
        } => {
            let case_name = resolve_case(case, case_pos)?;
            handle_seal(&config, &case_name, sign || encrypt, gpg_key)?;
        }
        Commands::Unseal { case, case_pos } => {
            let case_name = resolve_case(case, case_pos)?;
            handle_unseal(&config, &case_name)?;
        }
        Commands::Shred {
            case,
            case_pos,
            yes,
        } => {
            let case_name = resolve_case(case, case_pos)?;
            handle_shred(&config, &case_name, yes)?;
        }
        Commands::Verify {
            target,
            case,
            decrypt,
        } => {
            let target_str = target.or(case).ok_or_else(|| {
                anyhow::anyhow!("Missing target case directory or .volt bundle to verify.")
            })?;
            handle_verify(&config, &target_str, decrypt)?;
        }
        Commands::Report {
            case,
            case_pos,
            format,
            output,
            decrypt,
        } => {
            let case_name = resolve_case(case, case_pos)?;
            handle_report(&config, &case_name, &format, output, decrypt)?;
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
        Commands::Detonate {
            sample,
            case,
            backend,
            image,
            profile,
            proxy,
            timeout,
            yara,
            cmd,
            trace,
            encrypt,
        } => {
            handle_detonate(
                &config,
                &sample,
                case,
                &backend,
                image,
                &profile,
                proxy,
                timeout,
                yara.as_deref(),
                cmd,
                trace,
                encrypt,
            )
            .await?;
        }
        Commands::Diff {
            case_a,
            case_b,
            json,
        } => {
            handle_diff(&config, &case_a, &case_b, json)?;
        }
        Commands::Guide { topic } => {
            handle_guide(&topic)?;
        }
        Commands::Doctor => {
            handle_doctor();
        }
        Commands::Tui => {
            volt::tui::run_tui(&config, explicit_config.as_deref())?;
        }
        Commands::McpBridge { case, case_pos } => {
            let case_name = resolve_case(case, case_pos)?;
            let case_dir = find_case_dir(&config, &case_name);
            volt::mcp::run_stdio_bridge(&case_dir)?;
        }
    }

    Ok(())
}

fn resolve_case(case_flag: Option<String>, case_pos: Option<String>) -> Result<String> {
    case_flag.or(case_pos).ok_or_else(|| {
        anyhow::anyhow!("Missing required case identifier. Specify with '--case <NAME>' or positional '<NAME>'.")
    })
}

fn case_exists_at(dir: &Path) -> bool {
    dir.join("case.json").exists() || dir.join("case.json.gpg").exists()
}

/// Locate a case directory across global ~/.cases, local ./cases, or direct paths
fn find_case_dir(config: &VoltConfig, case_name: &str) -> PathBuf {
    let direct = Path::new(case_name);
    if case_exists_at(direct) {
        return direct.to_path_buf();
    }

    let in_config = config.cases_dir.join(case_name);
    if case_exists_at(&in_config) {
        return in_config;
    }

    if let Ok(sudo_user) = std::env::var("SUDO_USER") {
        if let Some(user_home) = volt::core::config::resolve_user_home(&sudo_user) {
            for sub in &[".cases", "cases", "Documents/cases"] {
                let p = user_home.join(sub).join(case_name);
                if case_exists_at(&p) {
                    return p;
                }
            }
        }
    }

    if let Ok(home) = std::env::var("HOME") {
        for sub in &[".cases", "cases", "Documents/cases"] {
            let p = PathBuf::from(&home).join(sub).join(case_name);
            if case_exists_at(&p) {
                return p;
            }
        }
    }

    let in_cwd = Path::new("./cases").join(case_name);
    if case_exists_at(&in_cwd) {
        return in_cwd;
    }

    in_config
}

#[allow(clippy::too_many_arguments)]
fn handle_init(
    config: &VoltConfig,
    case_name: &str,
    investigator: &str,
    profile_name: &str,
    mode: &str,
    proxy: Option<String>,
    backend_kind: BackendKind,
    image: Option<String>,
    sandbox_opts: Option<SandboxOptions>,
    podman_opts: Option<PodmanOptions>,
    kvm_opts: Option<KvmOptions>,
    encrypt: bool,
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

    let mut case = Case::init(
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

    case.metadata.backend = backend_kind.as_str().to_string();
    case.metadata.image = image.clone();
    case.metadata.sandbox = sandbox_opts;
    case.metadata.podman = podman_opts;
    case.metadata.kvm = kvm_opts;
    case.metadata.encrypted = encrypt;
    case.save_metadata()?;

    let profile_path = case.dir.join("hardware_profile.json");
    profile.save_to(&profile_path)?;

    let vault = EvidenceVault::open(&case)?;
    let tip = vault.chain.current_tip();

    println!("⚡ VOLT Case Initialized Successfully!");
    println!("  Case ID:          {}", case.metadata.case_name);
    println!("  Backend:          {}", case.metadata.backend.to_uppercase());
    if let Some(ref img) = case.metadata.image {
        println!("  Image/Disk:       {}", img);
    }
    println!("  Investigator:     {}", case.metadata.investigator);
    println!("  Operation Mode:   {}", case.metadata.operation_mode.to_uppercase());
    if let Some(ref cfg) = parsed_proxy {
        println!("  Network Proxy:    {} (isolated)", cfg.raw);
    } else {
        println!("  Network Proxy:    NONE (direct/default)");
    }
    if encrypt {
        println!("  At-Rest Crypto:   ENABLED (GPG encryption on seal)");
    }
    println!("  Hardware Profile: {} ({})", profile.name, profile.product_name);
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

#[allow(clippy::too_many_arguments)]
async fn handle_start(
    config: &VoltConfig,
    case_name: &str,
    profile_override: Option<String>,
    proxy_override: Option<String>,
    backend_override: Option<String>,
    image_override: Option<String>,
    cdi_override: Vec<String>,
    headless_flag: bool,
    ephemeral_flag: bool,
    timeout_override: Option<u64>,
    vm_net_override: Vec<String>,
    vm_display_override: Option<String>,
    snapshot_override: bool,
    trace_syscalls: bool,
    user_command: Option<&str>,
    mcp_mode: bool,
    mcp_port: Option<u16>,
    mcp_token: Option<String>,
) -> Result<()> {
    let case_dir = find_case_dir(config, case_name);
    let mut case = Case::open(&case_dir)?;

    if case.metadata.status == CaseStatus::Sealed {
        bail!("Case '{}' is SEALED. You cannot reopen a sealed evidence case.", case_name);
    }

    // Apply runtime metadata overrides if provided
    let mut dirty = false;
    if let Some(ref b) = backend_override {
        case.metadata.backend = BackendKind::parse(b)?.as_str().to_string();
        dirty = true;
    }
    if let Some(img) = image_override {
        case.metadata.image = Some(img);
        dirty = true;
    }
    let parsed_proxy = if let Some(ref p) = proxy_override {
        let parsed = ProxyConfig::parse(p)?;
        case.metadata.proxy = match parsed {
            Some(ref cfg) => cfg.raw.clone(),
            None => "none".to_string(),
        };
        dirty = true;
        parsed
    } else {
        ProxyConfig::parse(&case.metadata.proxy)?
    };
    if dirty {
        let _ = case.save_metadata();
    }

    let backend_kind = BackendKind::parse(&case.metadata.backend)?;

    // 1. Backend-specific preflight safety assertion
    Preflight::check_safety_for_backend(&case.dir, &backend_kind)?;

    // 2. Load hardware profile & prepare identity spoof tree + shims
    let profile_name = profile_override
        .as_deref()
        .unwrap_or(&case.metadata.hardware_profile);
    let profile = HardwareProfile::load_or_preset(profile_name)?;
    let mounts = SandboxMounts::prepare(&case.dir, &profile)?;

    // 3. Open evidence vault and record SESSION_START
    let vault = Arc::new(EvidenceVault::open(&case)?);
    let session_start_hash = vault.record_event("SESSION_START", &case.metadata.genesis_hash)?;
    tracing::info!("Session registered in hash chain: {}", session_start_hash);

    let running_flag = Arc::new(AtomicBool::new(true));
    let shared_tcpdump_child: Arc<std::sync::Mutex<Option<std::process::Child>>> =
        Arc::new(std::sync::Mutex::new(None));
    let mut initial_tcpdump_pid = None;
    let has_proxy_isolation = parsed_proxy.is_some();

    // Host tcpdump in sandbox system-network mode (KVM uses native filter-dump; proxy mode uses netns nsenter)
    if backend_kind == BackendKind::Sandbox && !has_proxy_isolation {
        let tcpdump_mgr = TcpdumpManager::new(case.pcaps_dir(), config.pcap_rotate_mb);
        if let Ok(child) = tcpdump_mgr.spawn() {
            initial_tcpdump_pid = Some(child.id());
            if let Ok(mut g) = shared_tcpdump_child.lock() {
                *g = Some(child);
            }
        }
    }

    // Spawn PCAP monitor task
    let pcap_vault = vault.clone();
    let pcap_running = running_flag.clone();
    let pcaps_dir = case.pcaps_dir();
    tokio::spawn(async move {
        TcpdumpManager::monitor_and_hash(pcaps_dir, pcap_vault, pcap_running).await;
    });

    // 4. Screenshot worker (host display or KVM QMP screendump)
    let screenshot_engine = ScreenshotEngine::new(case.screenshots_dir());
    let _ = screenshot_engine.capture("session_start", Some("entry"));
    let mut ss_worker = IntervalScreenshotWorker::new(
        ScreenshotEngine::new(case.screenshots_dir()),
        vault.clone(),
        config.screenshot_interval_secs,
        running_flag.clone(),
    );
    if backend_kind == BackendKind::Kvm {
        ss_worker = ss_worker.with_qmp_case_dir(case.dir.clone());
    }
    tokio::spawn(async move {
        ss_worker.run().await;
    });

    // 5. Save active session info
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

    // 6. Proxy bridge if configured
    let proxy_manager = if let Some(ref cfg) = parsed_proxy {
        let mut pm = ProxyManager::new(&case.dir, cfg.clone());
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

    // 7. Snapshot filesystem before session for file_changes.jsonl
    let file_diff = FilesystemDiff::snapshot_before(&case.dir)?;
    let pty_recorder = PtyRecorder::new(case.evidence_dir().join("terminal_stream_primary.jsonl"));

    let mut fakenet_server: Option<FakeNetServer> = None;
    let mut vm_gateways: Vec<VoltVmGateway> = Vec::new();
    let mut seccomp_fd_guard = None;

    println!("⚡ VOLT Session Active");
    println!("  Case:         {}", case_name);
    println!("  Backend:      {}", backend_kind.as_str().to_uppercase());
    println!("  Mode:         {}", case.metadata.operation_mode.to_uppercase());
    if let Some(ref cfg) = parsed_proxy {
        println!("  Network:      PROXY -> {} (isolated)", cfg.raw);
    } else {
        println!("  Network:      DEFAULT (system/VM-configured)");
    }
    println!("  Identity:     {} ({})", profile.name, profile.hostname);
    println!("  Recording:    Terminal I/O + PCAP + Screenshots + File Diff + Hash Chain");
    println!("  Multi-Term:   volt join --case {}", case_name);
    if mcp_mode {
        println!("  Mode Flags:   MCP SERVER (AI strict in-box execution; read-only observer here)\n");
    } else {
        println!("  Exit:         Type 'exit' or power off to close session\n");
    }

    let exit_code = match backend_kind {
        BackendKind::Sandbox => {
            use std::os::fd::AsRawFd;
            let sb_opts = case.metadata.sandbox.clone().unwrap_or_default();
            let headless = headless_flag || sb_opts.headless;
            let ephemeral = ephemeral_flag || sb_opts.ephemeral;
            let mut limits = sb_opts.limits;
            if let Some(t) = timeout_override {
                limits.timeout_secs = Some(t);
            }

            if mcp_mode {
                let keepalive_cmd = "trap 'exit 0' TERM INT; while :; do sleep 1; done";
                let seccomp_fd = seccomp::create_seccomp_fd().ok().flatten();
                let launcher = SandboxLauncher::new(&case.dir, profile.clone())
                    .with_proxy(&case.metadata.proxy)
                    .with_headless(headless)
                    .with_ephemeral(ephemeral);
                let bwrap_args = launcher.build_bwrap_args_with_seccomp(
                    &mounts,
                    Some(keepalive_cmd),
                    seccomp_fd.as_ref().map(|f| f.as_raw_fd()),
                );
                let mut child = std::process::Command::new("bwrap")
                    .args(&bwrap_args)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                    .map_err(|e| anyhow::anyhow!("Failed to launch bwrap MCP sandbox: {}", e))?;
                std::thread::sleep(std::time::Duration::from_millis(180));
                if let Ok(Some(st)) = child.try_wait() {
                    let mut err_buf = String::new();
                    if let Some(mut er) = child.stderr.take() {
                        use std::io::Read;
                        let _ = er.read_to_string(&mut err_buf);
                    }
                    bail!(
                        "Aborted '--mcp': Sandbox 'bwrap' exited immediately ({:?}): {} (AI cannot run outside sandbox; try '--backend kvm' or '--backend podman')",
                        st.code(),
                        err_buf.trim()
                    );
                }
                let child_pid = child.id();
                session_info.container_pid = Some(child_pid);
                let _ = session_info.save(&session_file_path);

                let use_nsenter = volt::mcp::probe_nsenter_sandbox(child_pid, has_proxy_isolation);
                if has_proxy_isolation {
                    let mgr = TcpdumpManager::new(&case.pcaps_dir(), config.pcap_rotate_mb)
                        .with_sandbox_pid(child_pid);
                    if let Ok(td_child) = mgr.spawn() {
                        session_info.tcpdump_pid = Some(td_child.id());
                        let _ = session_info.save(&session_file_path);
                        if let Ok(mut g) = shared_tcpdump_child.lock() {
                            *g = Some(td_child);
                        }
                    }
                }

                let runner = volt::mcp::McpIsolationRunner::Sandbox {
                    case_dir: case.dir.clone(),
                    profile: profile.clone(),
                    proxy: case.metadata.proxy.clone(),
                    headless,
                    ephemeral,
                    keepalive_pid: Some(child_pid),
                    use_nsenter,
                };
                let keepalive = Arc::new(std::sync::Mutex::new(Some(child)));
                let rc = run_mcp_mode_loop(
                    &case,
                    BackendKind::Sandbox,
                    runner,
                    vault.clone(),
                    Some(keepalive.clone()),
                    limits.timeout_secs,
                    mcp_port,
                    mcp_token.clone(),
                )
                .await?;
                if let Ok(mut g) = keepalive.lock() {
                    if let Some(mut c) = g.take() {
                        let _ = c.kill();
                        let _ = c.wait();
                    }
                }
                drop(seccomp_fd);
                rc
            } else {
                let seccomp_fd = seccomp::create_seccomp_fd().ok().flatten();
                let launcher = SandboxLauncher::new(&case.dir, profile)
                    .with_proxy(&case.metadata.proxy)
                    .with_headless(headless)
                    .with_ephemeral(ephemeral);
                let bwrap_args = launcher.build_bwrap_args_with_seccomp(
                    &mounts,
                    user_command,
                    seccomp_fd.as_ref().map(|f| f.as_raw_fd()),
                );
                seccomp_fd_guard = seccomp_fd;

                let mut raw_cmd = Vec::new();
                if trace_syscalls {
                    let trace_out = case.dir.join("logs/syscalls.trace");
                    let _ = std::fs::create_dir_all(case.dir.join("logs"));
                    raw_cmd.extend([
                        "strace".to_string(),
                        "-f".to_string(),
                        "-e".to_string(),
                        "trace=process,network,file".to_string(),
                        "-o".to_string(),
                        trace_out.to_string_lossy().to_string(),
                        "--".to_string(),
                    ]);
                }
                raw_cmd.push("bwrap".to_string());
                raw_cmd.extend(bwrap_args);
                let full_command = limits.wrap_with_systemd_scope(raw_cmd);

                let pcaps_for_hook = case.pcaps_dir();
                let rotate_mb = config.pcap_rotate_mb;
                let hook_tcpdump_child = shared_tcpdump_child.clone();
                let session_file_for_hook = session_file_path.clone();
                let mut session_info_for_hook = session_info.clone();

                match pty_recorder.run_session_controlled(
                    &full_command,
                    vault.clone(),
                    Some(&limits),
                    move |child_pid| {
                        if has_proxy_isolation {
                            std::thread::spawn(move || {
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
                    },
                ) {
                    Ok(code) => code,
                    Err(e) => {
                        if user_command.is_some() {
                            bail!("Aborted scripted execution because sandbox namespace isolation failed: {}", e);
                        }
                        tracing::warn!("bwrap container launch error: {}", e);
                        println!("\n[VOLT] Falling back to direct instrumented shell...");
                        pty_recorder.run_session(&["/bin/bash".to_string()], vault.clone())?
                    }
                }
            }
        }

        BackendKind::Podman => {
            let img_spec = case
                .metadata
                .image
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("Podman backend requires --image"))?;
            let resolved_image = ensure_podman_image(case_name, img_spec)?;

            let mut pm_opts = case.metadata.podman.clone().unwrap_or_default();
            if headless_flag {
                pm_opts.headless = true;
            }
            if ephemeral_flag {
                pm_opts.ephemeral = true;
            }
            for dev in cdi_override {
                if !pm_opts.cdi_devices.contains(&dev) {
                    pm_opts.cdi_devices.push(dev);
                }
            }
            if !pm_opts.cdi_devices.is_empty() {
                validate_cdi_devices(&pm_opts.cdi_devices, &pm_opts.cdi_dirs)?;
            }

            let limits = ResourceLimits {
                max_ram: pm_opts.memory.clone(),
                max_cpu: pm_opts.cpus.clone(),
                max_pids: pm_opts.pids_limit,
                timeout_secs: timeout_override.or(pm_opts.timeout_secs),
            };

            let launcher = PodmanLauncher::new(
                case_name,
                &case.dir,
                profile,
                resolved_image,
                pm_opts.clone(),
            )
            .with_proxy(&case.metadata.proxy);
            let is_ephemeral = pm_opts.ephemeral;

            if mcp_mode {
                let keepalive_cmd = "trap 'exit 0' TERM INT; while :; do sleep 1; done";
                let mut run_args = launcher.build_run_args(&mounts, Some(keepalive_cmd));
                run_args.retain(|a| a != "-it");
                let child = std::process::Command::new(&run_args[0])
                    .args(&run_args[1..])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                    .map_err(|e| anyhow::anyhow!("Failed to start Podman MCP container: {}", e))?;

                // Wait for container to register PID
                for _ in 0..40 {
                    if let Some(pid) = PodmanLauncher::container_pid(case_name) {
                        session_info.container_pid = Some(pid);
                        let mgr = TcpdumpManager::new(&case.pcaps_dir(), config.pcap_rotate_mb)
                            .with_sandbox_pid(pid);
                        if let Ok(td_child) = mgr.spawn() {
                            session_info.tcpdump_pid = Some(td_child.id());
                            if let Ok(mut g) = shared_tcpdump_child.lock() {
                                *g = Some(td_child);
                            }
                        }
                        let _ = session_info.save(&session_file_path);
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }

                let runner = volt::mcp::McpIsolationRunner::Podman {
                    case_name: case_name.to_string(),
                };
                let keepalive = Arc::new(std::sync::Mutex::new(Some(child)));
                let rc = run_mcp_mode_loop(
                    &case,
                    BackendKind::Podman,
                    runner,
                    vault.clone(),
                    Some(keepalive.clone()),
                    limits.timeout_secs,
                    mcp_port,
                    mcp_token.clone(),
                )
                .await?;

                if !is_ephemeral {
                    let _ = PodmanLauncher::record_container_diff(
                        case_name,
                        &case.evidence_dir().join("file_changes.jsonl"),
                    );
                }
                PodmanLauncher::stop_container(case_name);
                if let Ok(mut g) = keepalive.lock() {
                    if let Some(mut c) = g.take() {
                        let _ = c.kill();
                        let _ = c.wait();
                    }
                }
                rc
            } else {
                let run_args = launcher.build_run_args(&mounts, user_command);
                let cname_for_hook = case_name.to_string();
                let pcaps_for_hook = case.pcaps_dir();
                let rotate_mb = config.pcap_rotate_mb;
                let hook_tcpdump_child = shared_tcpdump_child.clone();

                let code = pty_recorder.run_session_controlled(
                    &run_args,
                    vault.clone(),
                    Some(&limits),
                    move |_| {
                        std::thread::spawn(move || {
                            for _ in 0..30 {
                                if let Some(pid) = PodmanLauncher::container_pid(&cname_for_hook) {
                                    let mgr = TcpdumpManager::new(&pcaps_for_hook, rotate_mb)
                                        .with_sandbox_pid(pid);
                                    if let Ok(td_child) = mgr.spawn() {
                                        if let Ok(mut g) = hook_tcpdump_child.lock() {
                                            *g = Some(td_child);
                                        }
                                    }
                                    break;
                                }
                                std::thread::sleep(std::time::Duration::from_millis(100));
                            }
                        });
                    },
                )?;

                if !is_ephemeral {
                    let _ = PodmanLauncher::record_container_diff(
                        case_name,
                        &case.evidence_dir().join("file_changes.jsonl"),
                    );
                    PodmanLauncher::stop_container(case_name);
                }
                code
            }
        }

        BackendKind::Kvm => {
            let mut kvm_opts = case.metadata.kvm.clone().unwrap_or_default();
            if !vm_net_override.is_empty() {
                kvm_opts.net_specs = vm_net_override;
            }
            if let Some(disp) = vm_display_override {
                kvm_opts.display = disp;
            }
            if snapshot_override || ephemeral_flag {
                kvm_opts.snapshot = true;
            }

            let kvm_timeout = timeout_override.or(kvm_opts.timeout_secs);
            let launcher = KvmLauncher::new(
                case_name,
                &case.dir,
                profile,
                case.metadata.image.as_ref().map(PathBuf::from),
                kvm_opts,
            )
            .with_proxy(&case.metadata.proxy);

            std::fs::create_dir_all(case.dir.join("vm"))?;
            let ssh_p = launcher.options.ssh_port;

            for (idx, spec) in launcher.resolved_net_specs()?.iter().enumerate() {
                let net_id = format!("net{}", idx);
                match spec {
                    VmNetSpec::Switch(sw_name) => {
                        let sock = switch_socket_path(sw_name)?;
                        if !VirtualSwitch::is_active(&sock) {
                            let pcap = case.pcaps_dir().join(format!("switch_{}.pcap", sw_name));
                            spawn_detached_switch(sw_name, Some(&pcap))?;
                        }
                    }
                    VmNetSpec::Proxy => {
                        let gw_sock = launcher.gateway_socket_path(&net_id);
                        let mut gw = VoltVmGateway::new(
                            &case.dir,
                            gw_sock,
                            GatewayMode::TransparentProxy,
                            if idx == 0 { ssh_p } else { None },
                        );
                        gw.start()?;
                        vm_gateways.push(gw);
                    }
                    VmNetSpec::Sink => {
                        if fakenet_server.is_none() {
                            let mut fn_srv = FakeNetServer::new(&case.dir);
                            fn_srv.start()?;
                            fakenet_server = Some(fn_srv);
                        }
                        let gw_sock = launcher.gateway_socket_path(&net_id);
                        let mut gw = VoltVmGateway::new(
                            &case.dir,
                            gw_sock,
                            GatewayMode::FakeNetSink,
                            if idx == 0 { ssh_p } else { None },
                        );
                        gw.start()?;
                        vm_gateways.push(gw);
                    }
                    _ => {}
                }
            }

            let (disk_path, cdrom_iso, seed_iso) = launcher.prepare_disk_and_cloud_init()?;
            let qemu_args = launcher.build_qemu_args(
                disk_path.as_deref(),
                cdrom_iso.as_deref(),
                seed_iso.as_deref(),
            )?;

            let limits = ResourceLimits {
                timeout_secs: kvm_timeout,
                ..Default::default()
            };

            if mcp_mode {
                let qemu_log = case.dir.join("logs/qemu_mcp.log");
                let _ = std::fs::create_dir_all(case.dir.join("logs"));
                let log_f = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&qemu_log)?;
                let child = std::process::Command::new(&qemu_args[0])
                    .args(&qemu_args[1..])
                    .stdin(std::process::Stdio::null())
                    .stdout(log_f.try_clone()?)
                    .stderr(log_f)
                    .spawn()
                    .map_err(|e| anyhow::anyhow!("Failed to spawn QEMU for --mcp: {}", e))?;

                let runner = volt::mcp::McpIsolationRunner::Kvm {
                    case_dir: case.dir.clone(),
                    ssh_port: ssh_p,
                };
                let keepalive = Arc::new(std::sync::Mutex::new(Some(child)));
                let rc = run_mcp_mode_loop(
                    &case,
                    BackendKind::Kvm,
                    runner,
                    vault.clone(),
                    Some(keepalive.clone()),
                    limits.timeout_secs,
                    mcp_port,
                    mcp_token.clone(),
                )
                .await?;
                if let Ok(mut g) = keepalive.lock() {
                    if let Some(mut c) = g.take() {
                        let _ = KvmLauncher::qmp_powerdown(&case.dir);
                        std::thread::sleep(std::time::Duration::from_millis(500));
                        let _ = c.kill();
                        let _ = c.wait();
                    }
                }
                rc
            } else {
                pty_recorder.run_session_controlled(&qemu_args, vault.clone(), Some(&limits), |_| {})?
            }
        }
    };
    drop(seccomp_fd_guard);

    let mcp_audit = case.evidence_dir().join("mcp_audit.jsonl");
    if mcp_audit.exists() {
        let _ = vault.record_file(&mcp_audit, "MCP_AUDIT_LOG");
    }

    // 8. Record overlay/upper file_changes.jsonl
    if let Err(e) = file_diff.diff_and_record(&case.evidence_dir(), vault.clone()) {
        tracing::warn!("Failed to record file_changes.jsonl: {}", e);
    }

    // Record trace file hash if syscall tracing ran
    let trace_path = case.dir.join("logs/syscalls.trace");
    if trace_path.exists() {
        let _ = vault.record_file(&trace_path, "SYSCALL_TRACE");
    }

    // 9. Shutdown VM gateways, FakeNet sink, proxy bridge, and capture daemons cleanly
    //    (Note: detached L2 switches stay alive for peer VMs until `volt switch stop <name>`)
    for mut gw in vm_gateways {
        gw.stop();
    }
    if let Some(mut fn_srv) = fakenet_server {
        fn_srv.stop();
    }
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

    let _ = screenshot_engine.capture("session_exit", Some("exit"));
    let _ = vault.record_event("SESSION_END", &format!("exit_code:{}", exit_code));
    let _ = std::fs::remove_file(session_file_path);

    println!("\n⚡ VOLT Session ended with code {}", exit_code);
    println!("  Evidence recorded in: {}", case.evidence_dir().display());
    println!("  Run IOC triage:       volt triage --case {}", case_name);
    println!("  Generate report:      volt report --case {}", case_name);
    println!("  Seal evidence with:   volt seal --case {}", case_name);

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_mcp_mode_loop(
    case: &Case,
    backend: BackendKind,
    runner: volt::mcp::McpIsolationRunner,
    vault: Arc<EvidenceVault>,
    keepalive: Option<Arc<std::sync::Mutex<Option<std::process::Child>>>>,
    timeout_secs: Option<u64>,
    mcp_port: Option<u16>,
    mcp_token: Option<String>,
) -> Result<i32> {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let rt = Arc::new(volt::mcp::McpRuntime::new(
        case.clone(),
        backend,
        runner,
        vault.clone(),
        tx,
        mcp_token,
    ));
    let handle = volt::mcp::start_mcp_server(rt, mcp_port).await?;
    let _ = vault.record_event("MCP_SERVER_START", &handle.http_url);

    println!("🤖 VOLT MCP Server Running (Strict In-Box Execution — Zero Host Escape)");
    println!("  MCP HTTP URL:     {}", handle.http_url);
    println!("  MCP Stdio Bridge: volt mcp-bridge {}", case.metadata.case_name);
    println!("  MCP Unix Socket:  {}", handle.unix_socket.display());
    println!("  Client Config:    {}", handle.config_path.display());
    if let Some(ref tok) = handle.bearer_token {
        println!("  Auth Header:      Authorization: Bearer {}", tok);
    }
    println!("  Observer Console: READ-ONLY (watching AI commands live; terminal input disabled here)");
    println!("  Manual Step-In:   Open another terminal and run:  volt join {}", case.metadata.case_name);
    println!("  Stop MCP Box:     Press 'q' or Ctrl+C\n");

    let rc = volt::mcp::run_mcp_observer_loop(
        &case.metadata.case_name,
        rx,
        &handle,
        keepalive,
        timeout_secs,
    )
    .await;

    handle.stop();
    let _ = vault.record_event("MCP_SERVER_STOP", &format!("exit_code:{}", rc));
    Ok(rc)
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
        bail!(
            "Case '{}' does not have an active session running. Start it first with: volt start --case {}",
            case_name,
            case_name
        );
    }

    let session_info = SessionInfo::load(&session_file)?;
    if !session_info.is_pid_alive() {
        let _ = std::fs::remove_file(&session_file);
        bail!(
            "Stale session file found (master PID {} is no longer running). Start a fresh session with: volt start --case {}",
            session_info.pid,
            case_name
        );
    }

    let term_tag = label.unwrap_or("subterminal");
    let term_id = format!("{}_{}", term_tag, uuid::Uuid::new_v4().simple());

    let vault = Arc::new(EvidenceVault::open(&case)?);
    let attach_hash = vault.record_event(
        "TERMINAL_ATTACH",
        &format!("{}:pid:{}", term_id, session_info.pid),
    )?;
    tracing::info!("Terminal {} attached: {}", term_id, attach_hash);

    println!("⚡ VOLT Terminal Attached");
    println!("  Case:         {}", case_name);
    println!("  Backend:      {}", case.metadata.backend);
    println!("  Terminal ID:  {}", term_id);
    println!("  Master PID:   {}", session_info.pid);
    println!("  Recording to: evidence/terminal_stream_{}.jsonl\n", term_id);

    let term_log = case
        .evidence_dir()
        .join(format!("terminal_stream_{}.jsonl", term_id));
    let pty_recorder = PtyRecorder::new(&term_log);

    let exit_code = match BackendKind::parse(&case.metadata.backend)? {
        BackendKind::Sandbox => {
            use std::os::fd::AsRawFd;
            let sb_opts = case.metadata.sandbox.clone().unwrap_or_default();
            let seccomp_fd = seccomp::create_seccomp_fd().ok().flatten();
            let profile = HardwareProfile::load_or_preset(&session_info.hardware_profile)?;
            let mounts = SandboxMounts::prepare(&case.dir, &profile)?;
            let launcher = SandboxLauncher::new(&case.dir, profile)
                .with_proxy(&case.metadata.proxy)
                .with_headless(sb_opts.headless)
                .with_ephemeral(sb_opts.ephemeral);
            let bwrap_args = launcher.build_bwrap_args_with_seccomp(
                &mounts,
                cmd,
                seccomp_fd.as_ref().map(|f| f.as_raw_fd()),
            );
            let mut full_command = vec!["bwrap".to_string()];
            full_command.extend(bwrap_args);

            let rc = match pty_recorder.run_session(&full_command, vault.clone()) {
                Ok(c) => c,
                Err(_) => {
                    let fallback = if let Some(c) = cmd {
                        vec!["/bin/sh".to_string(), "-c".to_string(), c.to_string()]
                    } else {
                        vec!["/bin/bash".to_string()]
                    };
                    pty_recorder.run_session(&fallback, vault.clone())?
                }
            };
            drop(seccomp_fd);
            rc
        }
        BackendKind::Podman => {
            let args = PodmanLauncher::build_join_args(&case.metadata.case_name, cmd);
            pty_recorder.run_session(&args, vault.clone())?
        }
        BackendKind::Kvm => {
            let ssh_port = case
                .metadata
                .kvm
                .as_ref()
                .and_then(|k| k.ssh_port)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "KVM multi-terminal join requires '--ssh-port <PORT>' on init (e.g. '--ssh-port 2222 --cloud-init')."
                    )
                })?;
            let mut ssh_cmd = vec![
                "ssh".to_string(),
                "-o".to_string(),
                "StrictHostKeyChecking=no".to_string(),
                "-o".to_string(),
                "UserKnownHostsFile=/dev/null".to_string(),
                "-p".to_string(),
                ssh_port.to_string(),
                "root@127.0.0.1".to_string(),
            ];
            if let Some(c) = cmd {
                ssh_cmd.push(c.to_string());
            }
            pty_recorder.run_session(&ssh_cmd, vault.clone())?
        }
    };

    let detach_hash = vault.record_event(
        "TERMINAL_DETACH",
        &format!("{}:code:{}", term_id, exit_code),
    )?;
    tracing::info!("Terminal {} detached: {}", term_id, detach_hash);

    println!("\n⚡ Sub-terminal [{}] closed (exit code: {})", term_id, exit_code);
    Ok(())
}

fn handle_stop(config: &VoltConfig, case_name: &str) -> Result<()> {
    let case_dir = find_case_dir(config, case_name);
    if let Ok(case) = Case::open(&case_dir) {
        match case.metadata.backend.as_str() {
            "podman" => PodmanLauncher::stop_container(case_name),
            "kvm" => {
                let _ = KvmLauncher::qmp_powerdown(&case_dir);
            }
            _ => {}
        }
    }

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

async fn handle_switch(action: SwitchAction) -> Result<()> {
    match action {
        SwitchAction::Start { name, pcap } => {
            let mut sw = VirtualSwitch::new(&name)?;
            let sock = sw.start(pcap)?;
            println!("⚡ VOLT L2 VM-Only Virtual Switch Running");
            println!("  Name:   {}", name);
            println!("  Socket: {}", sock.display());
            println!("  Usage:  volt start --case <VM> --backend kvm --vm-net switch:{}", name);
            println!("  Press Ctrl-C to stop.");
            tokio::signal::ctrl_c().await?;
            sw.stop();
        }
        SwitchAction::Create { bridge_name } => {
            create_isolated_linux_bridge(&bridge_name)?;
            println!("⚡ Isolated Host Linux Bridge Created: {}", bridge_name);
            println!("  Note: Ensure 'allow {}' is present in /etc/qemu/bridge.conf for rootless QEMU.", bridge_name);
            println!("  Attach VMs with: volt start --case <VM> --backend kvm --vm-net br:{}", bridge_name);
        }
        SwitchAction::List => {
            let sw_dir = default_switch_dir();
            println!("⚡ VOLT Virtual L2 Switches ({}):", sw_dir.display());
            let mut found = false;
            if let Ok(entries) = std::fs::read_dir(&sw_dir) {
                for e in entries.flatten() {
                    let p = e.path();
                    if p.extension().and_then(|s| s.to_str()) == Some("sock") {
                        let active = VirtualSwitch::is_active(&p);
                        let name = p.file_stem().and_then(|s| s.to_str()).unwrap_or("?");
                        println!(
                            "  • switch:{:<16} | Status: {} | {}",
                            name,
                            if active { "ACTIVE" } else { "STALE" },
                            p.display()
                        );
                        found = true;
                    }
                }
            }
            if !found {
                println!("  (No virtual switches found)");
            }
            for br in &["br0", "volt-br0", "volt-lab0", "virbr0"] {
                if interface_exists(br) {
                    println!("  • Host bridge present: br:{}", br);
                }
            }
        }
        SwitchAction::Stop { name } => {
            if stop_switch_daemon(&name)? {
                println!("Stopped switch daemon '{}'", name);
            } else {
                println!("Switch '{}' not found", name);
            }
        }
    }
    Ok(())
}

fn handle_snapshot(config: &VoltConfig, case_name: &str, action: &str, tag: Option<&str>) -> Result<()> {
    let case_dir = find_case_dir(config, case_name);
    let _case = Case::open(&case_dir)?;
    let out = manage_vm_snapshot(&case_dir, action, tag)?;
    println!("⚡ VM Snapshot ({}) for case '{}':", action, case_name);
    if !out.trim().is_empty() {
        println!("{}", out);
    } else {
        println!("  Done.");
    }
    Ok(())
}

fn handle_triage(config: &VoltConfig, case_name: &str, yara: Option<&Path>) -> Result<()> {
    let case_dir = find_case_dir(config, case_name);
    let case = Case::open(&case_dir)?;
    let mut report = TriageReport::analyze_case_with_yara(&case, yara)?;
    let out_path = report.save(&case)?;

    if let Ok(vault) = EvidenceVault::open(&case) {
        let _ = vault.record_file(&out_path, "TRIAGE_REPORT");
        if let Some(ref stix_p) = report.stix_bundle_path {
            let sp = Path::new(stix_p);
            if sp.exists() {
                let _ = vault.record_file(sp, "STIX2_BUNDLE");
            }
        }
    }

    println!("🔬 VOLT Artifact & Behavioral Triage Complete");
    println!("  Case:                {}", case_name);
    println!("  Behavioral Verdict:  {} (Risk Score: {}/100)", report.verdict, report.risk_score);
    println!("  Dropped/Analyzed:    {} files", report.artifacts.len());
    println!("  High-Entropy Alerts: {}", report.high_entropy_alerts);
    println!("  YARA Signature Hits: {}", report.yara_matches);
    println!("  Extracted IPs:       {}", report.extracted_ips.len());
    println!("  Extracted URLs:      {}", report.extracted_urls.len());
    println!("  Extracted Domains:   {}", report.extracted_domains.len());
    println!("  Executed Binaries:   {}", report.executed_commands.len());
    println!("  MITRE ATT&CK IDs:    {}", report.mitre_techniques.len());
    println!("  Output JSON:         {}", out_path.display());
    if let Some(ref stix) = report.stix_bundle_path {
        println!("  STIX 2.1 Bundle:     {}", stix);
    }
    if let Some(ref pcap) = report.pcap_summary {
        println!(
            "  PCAP Analysis:       {} packets, {} flows, {} TLS/JA3, {} beacon suspects",
            pcap.total_packets,
            pcap.unique_flows.len(),
            pcap.tls_ja3_fingerprints.len(),
            pcap.beacon_suspects.len()
        );
    }

    for m in &report.mitre_techniques {
        println!("  🎯 MITRE {} ({}): {} — {}", m.id, m.tactic, m.name, m.evidence);
    }
    for f in &report.behavioral_findings {
        println!("  • Finding: {}", f);
    }

    for a in &report.artifacts {
        if a.packed_or_encrypted_suspect || !a.packed_sections.is_empty() {
            println!("  ⚠️  HIGH ENTROPY ({:.2}): {} [{}]", a.shannon_entropy, a.path, a.file_type);
        }
        if !a.suspicious_imports.is_empty() {
            println!("  🧬 Suspicious APIs ({}): {}", a.path, a.suspicious_imports.join(", "));
        }
        if !a.decoded_obfuscated_iocs.is_empty() {
            println!("  🔓 Decoded XOR/B64 ({}): {}", a.path, a.decoded_obfuscated_iocs.join("; "));
        }
        for hit in &a.yara_hits {
            println!("  🚨 YARA HIT ({}): {}", hit, a.path);
        }
    }
    Ok(())
}

fn handle_memdump(config: &VoltConfig, case_name: &str, label: Option<&str>) -> Result<()> {
    let case_dir = find_case_dir(config, case_name);
    let case = Case::open(&case_dir)?;
    if case.metadata.backend != "kvm" {
        bail!("'volt memdump' requires a running '--backend kvm' VM session.");
    }
    let dump_path = KvmLauncher::qmp_memdump(&case_dir, label)?;
    let sha = volt::utils::crypto::sha256_file(&dump_path)?;
    let vault = EvidenceVault::open(&case)?;
    let tip = vault.record_event("MEMDUMP_QMP", &sha)?;

    println!("🧠 Guest Physical RAM ELF Core Dumped via QMP");
    println!("  File: {}", dump_path.display());
    println!("  SHA:  {}", sha);
    println!("  Tip:  {}", tip);
    println!("  Next: volatility3 -f {} linux.pslist", dump_path.display());
    Ok(())
}

fn handle_replay(
    config: &VoltConfig,
    case_name: &str,
    stream: &str,
    speed: f64,
) -> Result<()> {
    let case_dir = find_case_dir(config, case_name);
    let filename = if stream == "primary" {
        "terminal_stream_primary.jsonl".to_string()
    } else if stream.ends_with(".jsonl") {
        stream.to_string()
    } else {
        format!("terminal_stream_{}.jsonl", stream)
    };
    let path = case_dir.join("evidence").join(filename);
    replay_terminal_stream(&path, speed)
}

fn handle_unseal(config: &VoltConfig, case_name: &str) -> Result<()> {
    let case_dir = find_case_dir(config, case_name);
    if !crypto_ext::is_case_encrypted(&case_dir) {
        println!("Case '{}' is not GPG-encrypted.", case_name);
        return Ok(());
    }
    let pass = std::env::var("VOLT_PASSPHRASE").ok();
    let count = crypto_ext::decrypt_case_in_place(&case_dir, pass.as_deref())?;
    println!("🔓 Decrypted {} file(s) in case '{}'.", count, case_name);
    Ok(())
}

fn handle_seal(
    config: &VoltConfig,
    case_name: &str,
    encrypt: bool,
    gpg_key: Option<String>,
) -> Result<()> {
    let case_dir = find_case_dir(config, case_name);
    let mut case = Case::open(&case_dir)?;

    let vault = EvidenceVault::open(&case)?;
    let manifest = vault.seal(&mut case)?;
    let report_path = ReportGenerator::save_report(&case, &manifest)?;

    let encrypted = encrypt || case.metadata.encrypted;
    if encrypted {
        let pass = std::env::var("VOLT_PASSPHRASE").ok();
        let rec = gpg_key.as_deref().or(case.metadata.gpg_recipient.as_deref());
        let count = crypto_ext::encrypt_case_at_rest(&case.dir, rec, pass.as_deref())?;
        println!("🔐 Encrypted {} vault artifact(s) at rest with GPG.", count);
    }

    println!("🔒 Evidence Vault SEALED Successfully!");
    println!("  Case ID:         {}", manifest.case_name);
    println!("  Investigator:    {}", manifest.investigator);
    println!("  Sealed At:       {}", manifest.sealed_at);
    println!("  Total Artifacts: {}", manifest.total_artifacts);
    println!("  Total Size:      {} bytes", manifest.total_bytes);
    println!("  Root Tip Hash:   {}", manifest.chain_tip_hash);
    if encrypted {
        println!("  Manifest File:   {}/evidence_manifest.json.gpg", case.dir.display());
        println!("  Audit Report:    {}.gpg", report_path.display());
        println!("  Verify Later:    volt verify {} --decrypt", case.dir.display());
    } else {
        println!("  Manifest File:   {}/evidence_manifest.json", case.dir.display());
        println!("  Audit Report:    {}", report_path.display());
    }

    Ok(())
}

fn handle_shred(config: &VoltConfig, case_name: &str, confirmed: bool) -> Result<()> {
    let case_dir = find_case_dir(config, case_name);
    if !case_dir.exists() {
        bail!("Case directory not found: {}", case_dir.display());
    }
    if !confirmed {
        bail!(
            "Refusing to destructively wipe '{}' without '--yes'. Re-run with: volt shred --case {} --yes",
            case_dir.display(),
            case_name
        );
    }
    let count = crypto_ext::shred_directory(&case_dir)?;
    println!("🔥 Shredded & wiped {} files from case '{}' ({}).", count, case_name, case_dir.display());
    Ok(())
}

fn handle_report(
    config: &VoltConfig,
    case_name: &str,
    format: &str,
    output: Option<PathBuf>,
    decrypt: bool,
) -> Result<()> {
    let orig_case_dir = find_case_dir(config, case_name);
    let mut temp_decrypted: Option<PathBuf> = None;
    let working_dir = if decrypt || crypto_ext::is_case_encrypted(&orig_case_dir) {
        let pass = std::env::var("VOLT_PASSPHRASE").ok();
        let td = crypto_ext::decrypt_case_to_temp(&orig_case_dir, pass.as_deref())?;
        temp_decrypted = Some(td.clone());
        td
    } else {
        orig_case_dir.clone()
    };

    let res = (|| -> Result<()> {
        let case = Case::open(&working_dir)?;
        let manifest_file = working_dir.join("evidence_manifest.json");
        let manifest = if manifest_file.exists() {
            let content = std::fs::read_to_string(&manifest_file)?;
            serde_json::from_str(&content)?
        } else {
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
            orig_case_dir.join("reports").join(format!(
                "{}_audit_report.{}",
                case_name,
                if format == "html" { "html" } else { "md" }
            ))
        });
        if let Some(p) = out_path.parent() {
            std::fs::create_dir_all(p)?;
        }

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
    })();

    if let Some(td) = temp_decrypted {
        let _ = crypto_ext::shred_directory(&td);
    }
    res
}

fn handle_verify(config: &VoltConfig, target: &Path, decrypt: bool) -> Result<()> {
    let mut temp_extracted: Option<PathBuf> = None;
    let orig_dir = if target.is_file() {
        let lower = target.to_string_lossy().to_lowercase();
        if lower.ends_with(".volt") || lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
            let ext_dir = std::env::temp_dir().join(format!(
                "volt-bundle-verify-{}-{}",
                std::process::id(),
                uuid::Uuid::new_v4().simple()
            ));
            std::fs::create_dir_all(&ext_dir)?;
            let st = std::process::Command::new("tar")
                .arg("-xzf")
                .arg(target)
                .arg("-C")
                .arg(&ext_dir)
                .status()?;
            if !st.success() {
                let _ = std::fs::remove_dir_all(&ext_dir);
                bail!("Failed to extract archive bundle {:?}", target);
            }
            temp_extracted = Some(ext_dir.clone());
            // Locate extracted case directory (root or first child directory containing case.json / case.json.gpg)
            if case_exists_at(&ext_dir) || ext_dir.join("evidence").exists() {
                ext_dir
            } else {
                let mut found = None;
                if let Ok(entries) = std::fs::read_dir(&ext_dir) {
                    for e in entries.flatten() {
                        let p = e.path();
                        if p.is_dir() && (case_exists_at(&p) || p.join("evidence").exists()) {
                            found = Some(p);
                            break;
                        }
                    }
                }
                found.ok_or_else(|| anyhow::anyhow!("No VOLT case directory found inside bundle {:?}", target))?
            }
        } else {
            target.parent().unwrap_or(Path::new(".")).to_path_buf()
        }
    } else if case_exists_at(target) || target.join("evidence").exists() {
        target.to_path_buf()
    } else {
        let name = target.to_string_lossy();
        find_case_dir(config, &name)
    };

    let mut temp_decrypted: Option<PathBuf> = None;
    let case_dir = if decrypt || crypto_ext::is_case_encrypted(&orig_dir) {
        let pass = std::env::var("VOLT_PASSPHRASE").ok();
        let td = crypto_ext::decrypt_case_to_temp(&orig_dir, pass.as_deref())?;
        temp_decrypted = Some(td.clone());
        println!("🔓 Temporarily decrypted vault for cryptographic verification...");
        td
    } else {
        orig_dir.clone()
    };

    let res = (|| -> Result<()> {
        println!("🔍 Verifying VOLT Evidence Integrity for {:?}", orig_dir);

        let chain_file = case_dir.join("evidence/chain.jsonl");
        if !chain_file.exists() {
            bail!("Missing chain.jsonl in {:?}", chain_file);
        }
        let total_blocks = HashChain::verify_file(&chain_file)?;
        println!(
            "  ✓ Cryptographic hash chain: VERIFIED ({} sequential blocks intact)",
            total_blocks
        );

        let manifest_file = case_dir.join("evidence_manifest.json");
        if manifest_file.exists() {
            let content = std::fs::read_to_string(&manifest_file)?;
            let manifest: EvidenceManifest = serde_json::from_str(&content)?;

            for (rel, entry) in &manifest.artifacts {
                let full_path = case_dir.join(rel);
                if !full_path.exists() {
                    bail!("Missing evidence artifact: {:?}", full_path);
                }
                let current_hash = volt::utils::crypto::sha256_file(&full_path)?;
                if current_hash != entry.sha256 {
                    bail!(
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
    })();

    if let Some(td) = temp_decrypted {
        let _ = crypto_ext::shred_directory(&td);
    }
    if let Some(te) = temp_extracted {
        let _ = crypto_ext::shred_directory(&te);
    }
    res
}

fn handle_status(config: &VoltConfig, case_filter: Option<String>) -> Result<()> {
    println!("⚡ VOLT Status & Storage Overview");
    println!("  Default Cases directory: {}", config.cases_dir.display());

    let mut scanned_dirs = vec![config.cases_dir.clone()];
    if let Ok(home) = std::env::var("HOME") {
        for sub in &[".cases", "cases", "Documents/cases"] {
            let p = PathBuf::from(&home).join(sub);
            if p.exists() && !scanned_dirs.contains(&p) {
                scanned_dirs.push(p);
            }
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
                if path.is_dir() && case_exists_at(&path) {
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
                    } else if crypto_ext::is_case_encrypted(&path) {
                        "SEALED (GPG Encrypted at Rest)"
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

    if case.metadata.backend == "kvm" && case_dir.join("vm/qmp.sock").exists() {
        let ppm_path = KvmLauncher::qmp_screendump(&case_dir, label)?;
        let sha = volt::utils::crypto::sha256_file(&ppm_path)?;
        let vault = EvidenceVault::open(&case)?;
        let tip = vault.record_event("SCREENSHOT_QMP", &sha)?;
        println!("📸 Guest VM Screenshot Captured via QMP & Hashed");
        println!("  File: {}", ppm_path.display());
        println!("  SHA:  {}", sha);
        println!("  Tip:  {}", tip);
        return Ok(());
    }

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
    let is_enc = crypto_ext::is_case_encrypted(&case_dir);
    let parent_dir = if !is_enc {
        let case = Case::open(&case_dir)?;
        if case.metadata.status != CaseStatus::Sealed {
            bail!("Case must be sealed before exporting. Run 'volt seal --case {}' first.", case_name);
        }
        case.dir.parent().unwrap_or(Path::new(".")).to_path_buf()
    } else {
        if !case_dir.join("evidence_manifest.json.gpg").exists() && !case_dir.join("evidence_manifest.json").exists() {
            bail!("Encrypted case '{}' must be sealed before exporting.", case_name);
        }
        case_dir.parent().unwrap_or(Path::new(".")).to_path_buf()
    };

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
        .arg(&parent_dir)
        .arg(case_name)
        .status()?;

    if !status.success() {
        bail!("Failed to create archive bundle");
    }

    let bundle_hash = volt::utils::crypto::sha256_file(&out_file)?;
    println!("✓ Export complete!");
    println!("  Bundle: {}", out_file.display());
    println!("  SHA256: {}", bundle_hash);

    Ok(())
}

#[allow(clippy::too_many_arguments)]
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
        println!("⚡ Cleared all shared environment variables for case '{}'", case_name);
        return Ok(());
    }

    if let Some(pair) = set_opt {
        let (key, val) = pair.split_once('=').ok_or_else(|| {
            anyhow::anyhow!("Invalid format for --set. Expected KEY=VALUE")
        })?;
        let key = key.trim();
        if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            bail!("Invalid variable name '{}': must be alphanumeric and underscores", key);
        }
        vars.insert(key.to_string(), val.to_string());
        save_env_file(&env_file, &vars)?;
        let sync_file = case_dir.join("overlay/upper/.volt_env_sync");
        let _ = std::fs::write(&sync_file, "");
        if let Ok(vault) = EvidenceVault::open(&case) {
            let _ = vault.record_event("ENV_SET", &format!("{}={}", key, val));
        }
        println!("✓ Set shared environment variable: {} = {}", key, val);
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
            println!("✓ Unset shared environment variable '{}' from case '{}'", key, case_name);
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
            bail!("Variable '{}' not found in case '{}'", key, case_name);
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

    println!("⚡ VOLT Shared Environment for Case '{}':", case_name);
    println!("  File: {}", env_file.display());
    if vars.is_empty() {
        println!("  (No shared variables set yet)");
    } else {
        println!();
        for (k, v) in &vars {
            println!("  \x1b[1;36m{:<20}\x1b[0m = {}", k, v);
        }
        println!("\n✓ {} variable(s) synchronized across all terminals.", vars.len());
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

#[allow(clippy::too_many_arguments)]
async fn handle_detonate(
    config: &VoltConfig,
    sample: &Path,
    custom_case: Option<String>,
    backend_str: &str,
    image: Option<String>,
    profile_name: &str,
    proxy: Option<String>,
    timeout_secs: u64,
    yara: Option<&Path>,
    cmd_override: Option<String>,
    trace_syscalls: bool,
    encrypt: bool,
) -> Result<()> {
    if !sample.exists() {
        bail!("Sample file '{}' does not exist", sample.display());
    }
    let backend_kind = BackendKind::parse(backend_str)?;
    let stem = sample
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("sample")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
        .collect::<String>();
    let case_name = custom_case.unwrap_or_else(|| {
        format!(
            "DETONATE-{}-{}",
            stem,
            chrono::Utc::now().format("%Y%m%d_%H%M%S")
        )
    });

    let limits = ResourceLimits {
        max_ram: Some("2G".to_string()),
        max_cpu: Some("2".to_string()),
        max_pids: Some(256),
        timeout_secs: Some(timeout_secs),
    };

    let sandbox_opts = if backend_kind == BackendKind::Sandbox {
        Some(SandboxOptions {
            headless: true,
            ephemeral: false,
            limits: limits.clone(),
        })
    } else {
        None
    };

    let podman_opts = if backend_kind == BackendKind::Podman {
        if image.is_none() {
            bail!("'volt detonate --backend podman' requires --image <image>");
        }
        Some(PodmanOptions {
            cdi_devices: Vec::new(),
            cdi_dirs: Vec::new(),
            headless: true,
            ephemeral: false,
            memory: Some("2G".to_string()),
            cpus: Some("2".to_string()),
            pids_limit: Some(256),
            timeout_secs: Some(timeout_secs),
        })
    } else {
        None
    };

    let vm_net_specs = if backend_kind == BackendKind::Kvm {
        if proxy.is_some() {
            vec!["proxy".to_string()]
        } else {
            vec!["sink".to_string()]
        }
    } else {
        Vec::new()
    };

    let kvm_opts = if backend_kind == BackendKind::Kvm {
        if image.is_none() {
            bail!("'volt detonate --backend kvm' requires --image <qcow2/img/iso>");
        }
        Some(KvmOptions {
            vcpus: 2,
            ram: "2048M".to_string(),
            disk_size: None,
            display: "none".to_string(),
            kernel: None,
            initrd: None,
            append: None,
            snapshot: true,
            net_specs: vm_net_specs.clone(),
            cloud_init: false,
            ssh_port: None,
            accel: None,
            arch: "x86_64".to_string(),
            timeout_secs: Some(timeout_secs),
        })
    } else {
        None
    };

    println!("🧨 VOLT Automated Detonation Pipeline Starting");
    println!("  Sample:  {}", sample.display());
    println!("  Case:    {}", case_name);
    println!("  Backend: {}", backend_kind.as_str().to_uppercase());

    handle_init(
        config,
        &case_name,
        "AutoDetonate",
        profile_name,
        "malware",
        proxy.clone(),
        backend_kind.clone(),
        image,
        sandbox_opts,
        podman_opts,
        kvm_opts,
        encrypt,
        None,
        None,
        None,
    )?;

    let case_dir = find_case_dir(config, &case_name);
    let fname = sample
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("sample.bin");

    // Stage sample in transfer/ and overlay/upper/ (chmod 0755)
    let transfer_dst = case_dir.join("transfer").join(fname);
    std::fs::create_dir_all(case_dir.join("transfer"))?;
    std::fs::copy(sample, &transfer_dst)?;

    let staged_root = case_dir.join("overlay/upper").join(fname);
    std::fs::copy(sample, &staged_root)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&staged_root, std::fs::Permissions::from_mode(0o755));
    }

    let exec_cmd = cmd_override.unwrap_or_else(|| format!("/root/{}", fname));
    let start_res = handle_start(
        config,
        &case_name,
        None,
        None,
        None,
        None,
        Vec::new(),
        true,
        false,
        Some(timeout_secs),
        vm_net_specs,
        Some("none".to_string()),
        true,
        trace_syscalls,
        Some(&exec_cmd),
        false,
        None,
        None,
    )
    .await;

    if let Err(e) = start_res {
        tracing::warn!("Detonation runtime ended early ({}); continuing post-run triage", e);
        println!("⚠️  Runtime notice: {} — continuing automated forensic triage...", e);
    }

    handle_triage(config, &case_name, yara)?;
    handle_report(config, &case_name, "markdown", None, false)?;
    handle_report(config, &case_name, "html", None, false)?;
    handle_seal(config, &case_name, encrypt, None)?;

    println!("\n🏁 Automated Detonation Complete for '{}'", case_name);
    Ok(())
}

fn load_or_analyze_triage(config: &VoltConfig, target: &str) -> Result<TriageReport> {
    let p = PathBuf::from(target);
    let case_dir = if p.is_dir() && p.join("case.json").exists() {
        p
    } else {
        find_case_dir(config, target)
    };
    let case = Case::open(&case_dir)?;
    let cached = case
        .reports_dir()
        .join(format!("{}_triage.json", case.metadata.case_name));
    if cached.exists() {
        if let Ok(content) = std::fs::read_to_string(&cached) {
            if let Ok(rep) = serde_json::from_str::<TriageReport>(&content) {
                return Ok(rep);
            }
        }
    }
    TriageReport::analyze_case(&case)
}

fn handle_diff(config: &VoltConfig, case_a: &str, case_b: &str, json_out: bool) -> Result<()> {
    let rep_a = load_or_analyze_triage(config, case_a)?;
    let rep_b = load_or_analyze_triage(config, case_b)?;

    let a_files: std::collections::BTreeMap<&str, &str> = rep_a
        .artifacts
        .iter()
        .map(|a| (a.path.as_str(), a.sha256.as_str()))
        .collect();
    let b_files: std::collections::BTreeMap<&str, &str> = rep_b
        .artifacts
        .iter()
        .map(|a| (a.path.as_str(), a.sha256.as_str()))
        .collect();

    let mut new_artifacts = Vec::new();
    let mut modified_artifacts = Vec::new();
    for (path, sha) in &b_files {
        match a_files.get(path) {
            None => new_artifacts.push(path.to_string()),
            Some(old_sha) if old_sha != sha => modified_artifacts.push(path.to_string()),
            _ => {}
        }
    }

    let diff_vec = |a: &[String], b: &[String]| -> Vec<String> {
        let set_a: std::collections::BTreeSet<&str> = a.iter().map(|s| s.as_str()).collect();
        b.iter()
            .filter(|s| !set_a.contains(s.as_str()))
            .cloned()
            .collect()
    };

    let new_ips = diff_vec(&rep_a.extracted_ips, &rep_b.extracted_ips);
    let new_domains = diff_vec(&rep_a.extracted_domains, &rep_b.extracted_domains);
    let new_urls = diff_vec(&rep_a.extracted_urls, &rep_b.extracted_urls);
    let new_cmds = diff_vec(&rep_a.executed_commands, &rep_b.executed_commands);

    let mitre_a: std::collections::BTreeSet<&str> =
        rep_a.mitre_techniques.iter().map(|m| m.id.as_str()).collect();
    let new_mitre: Vec<String> = rep_b
        .mitre_techniques
        .iter()
        .filter(|m| !mitre_a.contains(m.id.as_str()))
        .map(|m| format!("{} ({})", m.id, m.name))
        .collect();

    let score_delta = (rep_b.risk_score as i16) - (rep_a.risk_score as i16);

    if json_out {
        let out = serde_json::json!({
            "baseline_case": rep_a.case_name,
            "target_case": rep_b.case_name,
            "baseline_verdict": rep_a.verdict,
            "target_verdict": rep_b.verdict,
            "baseline_risk_score": rep_a.risk_score,
            "target_risk_score": rep_b.risk_score,
            "risk_score_delta": score_delta,
            "new_artifacts": new_artifacts,
            "modified_artifacts": modified_artifacts,
            "new_ips": new_ips,
            "new_domains": new_domains,
            "new_urls": new_urls,
            "new_executed_commands": new_cmds,
            "new_mitre_techniques": new_mitre,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    println!("⚖️  VOLT Case Behavioral & Artifact Diff");
    println!(
        "  Baseline ({}): {} (score {}/100)",
        rep_a.case_name, rep_a.verdict, rep_a.risk_score
    );
    println!(
        "  Target   ({}): {} (score {}/100, delta {:+})",
        rep_b.case_name, rep_b.verdict, rep_b.risk_score, score_delta
    );
    println!("  New Dropped Files:     {}", new_artifacts.len());
    for f in &new_artifacts {
        println!("    + {}", f);
    }
    println!("  Modified Files:        {}", modified_artifacts.len());
    for f in &modified_artifacts {
        println!("    ~ {}", f);
    }
    println!("  New Contacted IPs:     {:?}", new_ips);
    println!("  New Contacted Domains: {:?}", new_domains);
    println!("  New Contacted URLs:    {:?}", new_urls);
    println!("  New Executed Binaries: {:?}", new_cmds);
    println!("  New MITRE ATT&CK IDs:  {:?}", new_mitre);
    Ok(())
}

fn find_in_path(bin: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn check_cmd_version(bin: &str, flag: &str) -> (bool, String) {
    match std::process::Command::new(bin).arg(flag).output() {
        Ok(out) if out.status.success() => {
            let first = String::from_utf8_lossy(&out.stdout)
                .lines()
                .chain(String::from_utf8_lossy(&out.stderr).lines())
                .find(|l| !l.trim().is_empty())
                .unwrap_or("installed")
                .trim()
                .to_string();
            (true, first)
        }
        Ok(out) => (
            true,
            format!("present (exit {:?})", out.status.code().unwrap_or(-1)),
        ),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied || e.raw_os_error() == Some(1) => {
            let loc = find_in_path(bin)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| bin.to_string());
            (true, format!("installed at {} (exec restricted in sandbox)", loc))
        }
        Err(_) => (false, "not found in PATH".to_string()),
    }
}

fn handle_doctor() {
    println!("🩺 VOLT System Build & Runtime Readiness Check\n");

    let build_tools = [
        ("rustc", "--version", "Rust compiler (needed to build from source)"),
        ("cargo", "--version", "Cargo package builder"),
        ("setcap", "-h", "Optional POSIX capability grant for rootless PCAP"),
    ];
    println!("[Build & Install Tools]");
    for (bin, flag, desc) in &build_tools {
        let (ok, info) = check_cmd_version(bin, flag);
        let icon = if ok { "✓" } else { "⚠" };
        println!("  {} {:<18} {} — {}", icon, bin, if ok { &info } else { "MISSING" }, desc);
    }

    let runtime_tools = [
        ("bwrap", "--version", "Required for --backend sandbox"),
        ("tcpdump", "--version", "Required for sandbox/podman packet capture"),
        ("podman", "--version", "Required for --backend podman"),
        ("xz", "--version", "Needed for .tar.xz / .qcow2.xz image import"),
        ("qemu-system-x86_64", "--version", "Required for --backend kvm"),
        ("qemu-img", "--version", "Required for KVM QCOW2 overlays & snapshots"),
        ("openssl", "version", "Needed for FakeNet HTTPS/TLS 443 cert generation"),
        ("python3", "--version", "Needed for FakeNet TLS 443 sidecar"),
        ("gpg", "--version", "Needed for --encrypt / --decrypt / unseal"),
        ("yara", "--version", "Optional external YARA rules in volt triage"),
        ("volatility3", "-h", "Optional Volatility3 plugins on KVM ELF cores"),
        ("strace", "--version", "Optional --trace syscall capture"),
    ];
    println!("\n[Backend & Analysis Dependencies]");
    let mut has_bwrap = false;
    let mut has_podman = false;
    let mut has_qemu = false;
    let mut has_tls = true;
    let mut has_gpg = false;
    for (bin, flag, desc) in &runtime_tools {
        let (ok, info) = check_cmd_version(bin, flag);
        match *bin {
            "bwrap" => has_bwrap = ok,
            "podman" => has_podman = ok,
            "qemu-system-x86_64" => has_qemu = ok && check_cmd_version("qemu-img", "--version").0,
            "openssl" | "python3" => has_tls = has_tls && ok,
            "gpg" => has_gpg = ok,
            _ => {}
        }
        let icon = if ok { "✓" } else { "✗" };
        let short_info: String = info.chars().take(48).collect();
        println!("  {} {:<18} {:<48} ({})", icon, bin, if ok { short_info } else { "missing".to_string() }, desc);
    }

    println!("\n[Kernel & Hardware Capabilities]");
    let kvm_path = Path::new("/dev/kvm");
    let kvm_rw = std::fs::OpenOptions::new().read(true).write(true).open(kvm_path).is_ok();
    println!(
        "  {} /dev/kvm           {}",
        if kvm_rw { "✓" } else { "⚠" },
        if kvm_rw {
            "Read/Write accessible (hardware KVM acceleration ready)"
        } else if kvm_path.exists() {
            "Exists, but not R/W for current user (add user to 'kvm' group or use --no-kvm)"
        } else {
            "Not present (QEMU will use TCG emulation with --no-kvm)"
        }
    );

    if let Ok(v) = std::fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone") {
        let trimmed = v.trim();
        println!(
            "  {} userns_clone       {} {}",
            if trimmed == "1" { "✓" } else { "⚠" },
            trimmed,
            if trimmed == "1" { "(rootless bwrap supported)" } else { "(set sysctl kernel.unprivileged_userns_clone=1 for rootless bwrap)" }
        );
    }

    println!("\n[Readiness Summary]");
    println!("  • SANDBOX backend:     {}", if has_bwrap { "READY" } else { "MISSING 'bwrap' (install bubblewrap)" });
    println!("  • PODMAN backend:      {}", if has_podman { "READY" } else { "MISSING 'podman'" });
    println!("  • KVM/QEMU backend:    {}", if has_qemu { "READY" } else { "MISSING 'qemu-system-x86_64' / 'qemu-img'" });
    println!("  • FakeNet TLS (443+):  {}", if has_tls { "READY" } else { "PARTIAL (needs openssl + python3)" });
    println!("  • Vault GPG Crypto:    {}", if has_gpg { "READY" } else { "MISSING 'gpg'" });
    println!("\nRun 'volt guide' for step-by-step build & usage instructions, or see docs/USER_MANUAL.md.");
}

fn handle_guide(topic: &str) -> Result<()> {
    let t = topic.to_ascii_lowercase();
    let show = |key: &str| t == "all" || t == key;

    if !matches!(
        t.as_str(),
        "all" | "build" | "sandbox" | "podman" | "kvm" | "network" | "forensics" | "detonate" | "mcp"
    ) {
        bail!(
            "Unknown guide topic '{}'. Choose one of: all | build | sandbox | podman | kvm | network | forensics | detonate | mcp",
            topic
        );
    }

    println!("⚡ VOLT Operator Guide & Help Menu (topic: {})\n", t);
    if t == "all" {
        println!("TIP: Launch the full interactive terminal UI anytime with:  volt tui\n");
    }

    if show("build") {
        println!(
            "=== 1. BUILD, INSTALL & SYSTEM CHECK ===
  System packages (Debian/Ubuntu):
    sudo apt install bubblewrap tcpdump podman xz-utils qemu-system-x86 qemu-utils openssl python3 gnupg
  System packages (Arch Linux):
    sudo pacman -S bubblewrap tcpdump podman xz qemu-full openssl python gnupg

  Compile & Install:
    cargo build --release                # Binary at target/release/volt
    ./install.sh                         # Install to /usr/local/bin + profiles + setcap CAP_NET_RAW
    PREFIX=$HOME/.local ./install.sh     # Non-root user install to ~/.local/bin
    make help                            # View Makefile build/install/test targets

  Verify readiness on this machine:
    volt doctor\n"
        );
    }

    if show("sandbox") {
        println!(
            "=== 2. SANDBOX BACKEND (Clean Pentest / Recon / OSINT Desk) ===
  Best when: Running trusted host tools (/usr, /opt) against untrusted targets while blocking
             ~/.ssh, ~/.gnupg, and host writes. Shares host kernel (do NOT use for live malware).

  Commands:
    volt init ENG-01 --profile laptop-dell --proxy socks5h://127.0.0.1:9050
    volt start ENG-01                    # Launches bwrap + seccomp + PTY + PCAP + screenshots
    volt start ENG-01 --headless         # Strips X11/Wayland/D-Bus/GPU sockets
    volt start ENG-01 --ephemeral --timeout 300
    volt join ENG-01                     # Attach additional synced terminal(s)
    volt env ENG-01 --set TARGET=10.10.1.5\n"
        );
    }

    if show("podman") {
        println!(
            "=== 3. PODMAN BACKEND (OCI Registries, .tar.xz Exports, GPU CDI) ===
  Supports Docker Hub images, .tar.xz (`podman load`), rootfs .xz (`podman import`), and CDI GPUs.

  Commands:
    volt init ALP-01 --backend podman --image docker.io/alpine:latest --headless --ephemeral
    volt init GPU-01 --backend podman --image ./kali.tar.xz --cdi nvidia.com/gpu=all --max-ram 4G
    volt start ALP-01
    volt join ALP-01 --cmd 'id && uname -a'\n"
        );
    }

    if show("kvm") {
        println!(
            "=== 4. KVM/QEMU BACKEND (Full VM Isolation for Live Malware & Exploit Dev) ===
  Runs full VM with bare-metal SMBIOS (0-3), kvm=off/-hypervisor, QCOW2 overlays, & QMP controls.

  Commands:
    volt init MAL-01 --backend kvm --image ./win10.qcow2 --vm-net sink --snapshot --ram 4G
    volt start MAL-01 --vm-display vnc   # Connect with vncviewer or --vm-display gtk
    volt memdump MAL-01 --label infected # Dump physical RAM ELF64 core via QMP (Volatility3)
    volt screenshot MAL-01 --label gui   # Capture VM display via QMP screendump
    volt snapshot create clean --case MAL-01
    volt snapshot restore clean --case MAL-01\n"
        );
    }

    if show("network") {
        println!(
            "=== 5. NETWORKING, PROXIES, FAKENET SINK & L2 SWITCHES ===
  KVM `--vm-net` modes (repeatable for multi-NIC VMs):
    none           Air-gapped (-nic none)
    user           Default QEMU SLIRP NAT
    proxy          Transparent L2/L3 VoltVmGateway -> ProxyManager (--proxy socks5h://...)
                   No proxy config needed inside guest; writes live pcaps/vm_gateway.pcap!
    sink           Offline FakeNet C2 trap: answers DNS (A/AAAA/TXT/MX), auto-terminates TLS on ANY port
                   with SNI+JA3 capture, carves HTTP/HTTPS POST bodies, answers SMTP/FTP/IRC
    switch:<name>  Rootless VM-only L2 virtual switch (persists across VMs; logs switch_<name>.pcap)
    br:<bridge>    Host isolated bridge (create via: sudo volt switch create br0)
    tap:<iface>    Existing host TAP interface

  Switch Daemon Example:
    volt switch start lab0 --pcap ./lab0.pcap
    volt init VM1 --backend kvm --image ./a.qcow2 --vm-net switch:lab0
    volt init VM2 --backend kvm --image ./b.qcow2 --vm-net switch:lab0\n"
        );
    }

    if show("detonate") {
        println!(
            "=== 6. ONE-COMMAND AUTOMATED DETONATION & CASE DIFF ===
  Runs init -> stage sample -> isolated execution -> PCAP/FakeNet -> triage -> MITRE/STIX -> reports -> seal:
    volt detonate ./suspect.bin --backend sandbox --timeout 20
    volt detonate ./suspect.exe --backend kvm --image ./win10.qcow2 --timeout 60 --yara ./rules.yar

  Baseline Comparison:
    volt diff CLEAN-BASE INFECTED-CASE
    volt diff CLEAN-BASE INFECTED-CASE --json\n"
        );
    }

    if show("forensics") {
        println!(
            "=== 7. TRIAGE, REPORTS, ENCRYPTION & VERIFICATION ===
  Analyze artifacts, PE/ELF sections & imports, XOR/Base64 IOCs, PCAP JA3/beacons, & MITRE/STIX 2.1:
    volt triage <CASE> [--yara <RULES>]
    volt replay <CASE> --speed 2.0
    volt report <CASE> --format html

  Seal, Encrypt at Rest, Export & Independently Verify:
    VOLT_PASSPHRASE='...' volt seal <CASE> --encrypt
    volt export <CASE> --output <CASE>.volt
    volt verify <CASE>.volt [--decrypt]
    volt unseal <CASE>
    volt shred <CASE> --yes\n"
        );
    }

    if show("mcp") {
        println!(
            "=== 8. AI MCP SANDBOX MODE (`volt start --mcp`) ===
  Give an AI agent isolated PC/OS execution (zero host escape) while watching every command live:
    volt init AI-BOX --backend podman --image docker.io/ubuntu:24.04 --proxy socks5h://127.0.0.1:9050
    volt start AI-BOX --mcp --mcp-port 8765 --mcp-token mysecret

  Observer vs Manual Intervention:
    • Terminal 1 (`--mcp`): READ-ONLY live observer stream (AI tool calls logged to evidence/mcp_audit.jsonl)
    • Terminal 2 (`volt join AI-BOX`): Full interactive operator shell inside the exact same isolated box!
    • Stdio bridge for Claude/Cursor/Antigravity:  volt mcp-bridge AI-BOX\n"
        );
    }

    println!("See docs/USER_MANUAL.md for full command reference, flag tables, and volt.toml configuration.");
    Ok(())
}
