use clap::{Parser, Subcommand};
use std::path::PathBuf;

const ROOT_AFTER_HELP: &str = "\
Quick Start & Docs:
  1. Launch interactive TUI dashboard:   volt tui
  2. Check host tools & KVM readiness:   volt doctor
  3. Built-in build & operator guide:    volt guide [build|sandbox|podman|kvm|network|forensics]
  4. Detailed manual:  docs/USER_MANUAL.md";

const ROOT_AFTER_LONG_HELP: &str = "\
BUILD & INSTALL FROM SOURCE:
  Prerequisites:  Rust 1.75+ (cargo), bubblewrap (sandbox), tcpdump, podman + xz (containers),
                  qemu-system-x86_64 + qemu-img (kvm), openssl + python3 (FakeNet TLS), gpg (crypto)
  Release build:  cargo build --release          (binary at ./target/release/volt)
  Offline build:  cargo build --offline
  System install: ./install.sh  (or: make install  |  user-local: PREFIX=$HOME/.local ./install.sh)
  Verify setup:   volt doctor

USAGE EXAMPLES:
  1. Pentest / Clean IR Sandbox (shared tools, isolated $HOME, proxy enforced):
     volt init ENG-01 --profile laptop-dell --proxy socks5h://127.0.0.1:9050
     volt start ENG-01
     volt join ENG-01                     # attach synced 2nd terminal

  2. OCI / Minimal Container Box (Alpine, Kali, or .tar.xz / GPU CDI):
     volt init ALP-01 --backend podman --image docker.io/alpine:latest --headless --ephemeral
     volt start ALP-01

  3. Live Malware KVM VM (bare-metal SMBIOS, offline FakeNet C2 + TLS SNI + auto PCAP):
     volt init MAL-01 --backend kvm --image ./win10.qcow2 --vm-net sink --snapshot
     volt start MAL-01
     volt memdump MAL-01 && volt screenshot MAL-01

  4. Automated One-Command Detonation & Forensic Pipeline:
     volt detonate ./sample.bin --backend sandbox --timeout 20
     volt diff BASE-01 DETONATE-sample-... --json

  5. Forensic Triage, Audit Report, Encryption, & Bundle Verification:
     volt triage ENG-01 && volt report ENG-01 --format html
     volt seal ENG-01 --encrypt && volt export ENG-01 --output ENG-01.volt
     volt verify ENG-01.volt --decrypt

Need step-by-step instructions? Run 'volt guide' or open docs/USER_MANUAL.md.";

#[derive(Parser, Debug)]
#[command(
    name = "volt",
    author = "VOLT Security Team",
    version,
    about = "Volatile Observation & Logging Terminal — Sandboxed, Podman/CDI & KVM/QEMU security lab and forensic vault",
    long_about = "VOLT provides isolated sandbox, Podman/CDI container, and KVM/QEMU virtual machine boxes for cyber operations with always-on recording of terminal I/O, network packets, screenshots, and file changes into a tamper-evident hash-chained vault.",
    after_help = ROOT_AFTER_HELP,
    after_long_help = ROOT_AFTER_LONG_HELP
)]
pub struct Cli {
    #[arg(short, long, global = true, help = "Enable verbose debug logging")]
    pub verbose: bool,

    #[arg(long, global = true, help = "Path to custom volt.toml configuration")]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    #[command(
        about = "Initialize a new evidence case / security box",
        after_help = "Examples:\n  volt init IR-01 --profile laptop-dell --proxy socks5h://127.0.0.1:9050\n  volt init BOX-01 --backend podman --image docker.io/alpine:latest --headless\n  volt init VM-01 --backend kvm --image ./vm.qcow2 --vm-net sink --snapshot"
    )]
    Init {
        #[arg(short, long, help = "Unique case identifier (e.g. IR-2026-0042)")]
        case: Option<String>,

        #[arg(help = "Case identifier (positional, e.g. 'volt init IR-2026-0042')")]
        case_pos: Option<String>,

        #[arg(short, long, default_value = "Investigator", help = "Name/ID of operator")]
        investigator: String,

        #[arg(
            short,
            long,
            default_value = "laptop-dell",
            help = "Hardware profile: laptop-dell | desktop-hp | workstation-lenovo | vm-virtualbox"
        )]
        profile: String,

        #[arg(
            short,
            long,
            default_value = "forensics",
            help = "Operation mode: forensics | red-team | blue-team | malware"
        )]
        mode: String,

        #[arg(
            short = 'x',
            long,
            help = "Route traffic through proxy (e.g. socks5h://127.0.0.1:9050, http://127.0.0.1:8080) or 'none'"
        )]
        proxy: Option<String>,

        #[arg(
            short = 'b',
            long,
            help = "Execution backend: sandbox | podman | kvm (alias: qemu)"
        )]
        backend: Option<String>,

        #[arg(
            long,
            help = "Image spec: for podman (docker.io/alpine:latest, ./img.tar.xz, ./rootfs.xz) or kvm (./vm.qcow2, ./disk.qcow2.xz, ./live.iso)"
        )]
        image: Option<String>,

        #[arg(long = "cdi", help = "Podman CDI device (e.g. nvidia.com/gpu=all), repeatable")]
        cdi_devices: Vec<String>,

        #[arg(long = "cdi-dir", help = "Custom CDI spec directory, repeatable")]
        cdi_dirs: Vec<String>,

        #[arg(long, help = "Disable GUI/X11/Wayland/D-Bus/GPU socket forwarding (recommended for untrusted analysis)")]
        headless: bool,

        #[arg(long, help = "Use volatile RAM-backed root/tmpfs so changes are discarded on exit")]
        ephemeral: bool,

        #[arg(long, help = "Max memory limit (e.g. 2G, 512M)")]
        max_ram: Option<String>,

        #[arg(long, help = "Max CPU limit (e.g. 2 or 200%)")]
        max_cpu: Option<String>,

        #[arg(long, help = "Max PIDs inside container/sandbox (anti-fork-bomb)")]
        max_pids: Option<u32>,

        #[arg(long, help = "Auto-terminate session after N seconds")]
        timeout: Option<u64>,

        // KVM/QEMU specific options
        #[arg(long, help = "KVM vCPU count (default: 2)")]
        vcpus: Option<u32>,

        #[arg(long, help = "KVM RAM size (e.g. 2048M, 4G)")]
        ram: Option<String>,

        #[arg(long, help = "Resize per-case KVM QCOW2 overlay (e.g. 20G)")]
        disk_size: Option<String>,

        #[arg(long, help = "KVM display backend: none | vnc | gtk | spice (default: none/serial)")]
        vm_display: Option<String>,

        #[arg(
            long = "vm-net",
            help = "KVM NIC spec (repeatable): none | user | proxy | sink | switch[:name] | br:<bridge> | tap:<iface>"
        )]
        vm_net: Vec<String>,

        #[arg(long, help = "KVM direct kernel image path (-kernel)")]
        kernel: Option<String>,

        #[arg(long, help = "KVM initrd path (-initrd)")]
        initrd: Option<String>,

        #[arg(long, help = "KVM kernel command line (-append)")]
        append: Option<String>,

        #[arg(long, help = "KVM ephemeral -snapshot mode (discard all disk writes on exit)")]
        snapshot: bool,

        #[arg(long, help = "KVM force KVM acceleration")]
        kvm: bool,

        #[arg(long, help = "KVM disable KVM and force TCG software emulation")]
        no_kvm: bool,

        #[arg(long, help = "KVM architecture: x86_64 | aarch64")]
        arch: Option<String>,

        #[arg(long, help = "KVM generate cloud-init seed ISO (sets spoofed hostname & SSH key)")]
        cloud_init: bool,

        #[arg(long, help = "KVM forward localhost:<PORT> to guest SSH port 22 (for volt join)")]
        ssh_port: Option<u16>,

        #[arg(long, help = "Mark case for at-rest GPG encryption on seal/export")]
        encrypt: bool,

        #[arg(long, help = "Law enforcement / Security Agency name")]
        agency: Option<String>,

        #[arg(long, help = "Search warrant or formal legal authorization reference")]
        warrant: Option<String>,

        #[arg(long, help = "Physical/Digital evidence tracking tag ID")]
        evidence_id: Option<String>,
    },

    #[command(
        about = "Start an isolated VOLT session (sandbox, podman, or kvm) with always-on capture",
        after_help = "Examples:\n  volt start IR-01\n  volt start VM-01 --vm-net sink --vm-display vnc\n  volt start BOX-01 --mcp                 # AI MCP endpoint + read-only observer\n  volt start IR-01 --headless --ephemeral --timeout 120"
    )]
    Start {
        #[arg(short, long, help = "Case identifier to launch into")]
        case: Option<String>,

        #[arg(help = "Case identifier (positional, e.g. 'volt start IR-2026-0042')")]
        case_pos: Option<String>,

        #[arg(short, long, help = "Override hardware profile template")]
        profile: Option<String>,

        #[arg(
            short = 'x',
            long,
            help = "Override proxy server URL (e.g. socks5h://127.0.0.1:9050, http://127.0.0.1:8080) or 'none'"
        )]
        proxy: Option<String>,

        #[arg(short = 'b', long, help = "Override backend: sandbox | podman | kvm")]
        backend: Option<String>,

        #[arg(long, help = "Override image/archive/disk path")]
        image: Option<String>,

        #[arg(long = "cdi", help = "Additional Podman CDI device(s)")]
        cdi_devices: Vec<String>,

        #[arg(long, help = "Enable headless mode (strip X11/Wayland/D-Bus/GPU mounts)")]
        headless: bool,

        #[arg(long, help = "Enable ephemeral RAM-backed execution")]
        ephemeral: bool,

        #[arg(long, help = "Override timeout watchdog in seconds")]
        timeout: Option<u64>,

        #[arg(
            long = "vm-net",
            help = "Override KVM NIC spec (repeatable): none | user | proxy | sink | switch[:name] | br:<bridge> | tap:<iface>"
        )]
        vm_net: Vec<String>,

        #[arg(long, help = "Override KVM display: none | vnc | gtk | spice")]
        vm_display: Option<String>,

        #[arg(long, help = "Override KVM ephemeral -snapshot mode")]
        snapshot: bool,

        #[arg(long, help = "Trace syscalls inside container via strace (logs/syscalls.trace)")]
        trace: bool,

        #[arg(long, help = "Start isolated AI MCP server mode (read-only live observer here; use 'volt join' in another terminal to intervene)")]
        mcp: bool,

        #[arg(long, help = "Localhost TCP port for MCP HTTP endpoint when --mcp is set (default: auto free port)")]
        mcp_port: Option<u16>,

        #[arg(long, help = "Optional Bearer token required by MCP HTTP endpoint")]
        mcp_token: Option<String>,
    },

    #[command(
        about = "Attach an extra terminal into an active VOLT session (alias: exec, attach)",
        alias = "exec",
        alias = "attach"
    )]
    Join {
        #[arg(short, long, help = "Active case identifier")]
        case: Option<String>,

        #[arg(help = "Active case identifier (positional, e.g. 'volt join IR-2026-0042')")]
        case_pos: Option<String>,

        #[arg(long, help = "Optional command to run instead of interactive shell")]
        cmd: Option<String>,

        #[arg(long, help = "Custom label for this terminal stream")]
        label: Option<String>,
    },

    #[command(about = "Stop the active VOLT session and stop all capture daemons")]
    Stop {
        #[arg(short, long, help = "Case identifier")]
        case: Option<String>,

        #[arg(help = "Case identifier (positional, e.g. 'volt stop IR-2026-0042')")]
        case_pos: Option<String>,
    },

    #[command(about = "Manage VM-only virtual L2 switches and isolated Linux bridges")]
    Switch {
        #[command(subcommand)]
        action: SwitchAction,
    },

    #[command(about = "Manage KVM QCOW2 copy-on-write VM snapshots (create | restore | list)")]
    Snapshot {
        #[arg(help = "Action: create | restore | list")]
        action: String,

        #[arg(short, long, help = "Case identifier")]
        case: Option<String>,

        #[arg(help = "Snapshot tag name (required for create/restore)")]
        tag: Option<String>,
    },

    #[command(
        about = "Run static + YARA + IOC triage on a case (hashes, entropy, ELF/PE, URLs/IPs)",
        after_help = "Examples:\n  volt triage IR-01\n  volt triage MAL-01 --yara ./rules/malware.yar"
    )]
    Triage {
        #[arg(short, long, help = "Case identifier")]
        case: Option<String>,

        #[arg(help = "Case identifier (positional)")]
        case_pos: Option<String>,

        #[arg(long, help = "Optional YARA rules file or directory")]
        yara: Option<PathBuf>,
    },

    #[command(about = "Capture raw guest physical RAM ELF core via KVM QMP (Volatility3 compatible)")]
    Memdump {
        #[arg(short, long, help = "Active KVM case identifier")]
        case: Option<String>,

        #[arg(help = "Case identifier (positional)")]
        case_pos: Option<String>,

        #[arg(short, long, help = "Optional label for memory dump")]
        label: Option<String>,
    },

    #[command(about = "Replay recorded PTY terminal session output with timing")]
    Replay {
        #[arg(short, long, help = "Case identifier")]
        case: Option<String>,

        #[arg(help = "Case identifier (positional)")]
        case_pos: Option<String>,

        #[arg(long, default_value = "primary", help = "Stream name ('primary' or terminal ID)")]
        stream: String,

        #[arg(long, default_value_t = 1.0, help = "Playback speed multiplier (e.g. 2.0 for 2x, 0 for instant)")]
        speed: f64,
    },

    #[command(
        about = "Seal the evidence vault and compute cryptographic hash chain",
        after_help = "Examples:\n  volt seal IR-01\n  VOLT_PASSPHRASE=secret volt seal IR-01 --encrypt"
    )]
    Seal {
        #[arg(short, long, help = "Case identifier")]
        case: Option<String>,

        #[arg(help = "Case identifier (positional, e.g. 'volt seal IR-2026-0042')")]
        case_pos: Option<String>,

        #[arg(long, help = "Encrypt vault artifacts at rest with GPG")]
        sign: bool,

        #[arg(long, help = "Encrypt case vault at rest (uses --gpg-key or VOLT_PASSPHRASE)")]
        encrypt: bool,

        #[arg(long, help = "GPG key ID or email to encrypt/sign with")]
        gpg_key: Option<String>,
    },

    #[command(about = "Decrypt an at-rest GPG-encrypted case vault back to readable state")]
    Unseal {
        #[arg(short, long, help = "Case identifier or directory")]
        case: Option<String>,

        #[arg(help = "Case identifier (positional)")]
        case_pos: Option<String>,
    },

    #[command(about = "Securely shred and wipe a case directory from disk")]
    Shred {
        #[arg(short, long, help = "Case identifier")]
        case: Option<String>,

        #[arg(help = "Case identifier (positional)")]
        case_pos: Option<String>,

        #[arg(long, help = "Confirm destructive overwrite & deletion")]
        yes: bool,
    },

    #[command(
        about = "Verify the integrity of a sealed case or exported bundle",
        after_help = "Examples:\n  volt verify ./cases/IR-01\n  volt verify IR-01.volt\n  VOLT_PASSPHRASE=secret volt verify IR-01.volt --decrypt"
    )]
    Verify {
        #[arg(help = "Path to case directory or .volt bundle")]
        target: Option<PathBuf>,

        #[arg(short, long, help = "Target case or bundle (flag option)")]
        case: Option<PathBuf>,

        #[arg(long, help = "Temporarily decrypt .gpg vault during verification")]
        decrypt: bool,
    },

    #[command(
        about = "Generate a court-admissible forensic & operational audit report",
        after_help = "Examples:\n  volt report IR-01 --format html\n  VOLT_PASSPHRASE=secret volt report IR-01 --decrypt --format markdown"
    )]
    Report {
        #[arg(short, long, help = "Case identifier to generate report for")]
        case: Option<String>,

        #[arg(help = "Case identifier (positional, e.g. 'volt report IR-2026-0042')")]
        case_pos: Option<String>,

        #[arg(
            short,
            long,
            default_value = "markdown",
            help = "Report format: markdown | html"
        )]
        format: String,

        #[arg(short, long, help = "Custom output path for report")]
        output: Option<PathBuf>,

        #[arg(long, help = "Temporarily decrypt .gpg vault while generating report")]
        decrypt: bool,
    },

    #[command(about = "Show status of cases, active captures, and disk usage")]
    Status {
        #[arg(short, long, help = "Optional specific case identifier")]
        case: Option<String>,

        #[arg(help = "Optional case identifier (positional)")]
        case_pos: Option<String>,
    },

    #[command(about = "Take an immediate on-demand screenshot in the active case")]
    Screenshot {
        #[arg(short, long, help = "Case identifier")]
        case: Option<String>,

        #[arg(help = "Case identifier (positional, e.g. 'volt screenshot IR-2026-0042')")]
        case_pos: Option<String>,

        #[arg(short, long, help = "Optional label/tag for the screenshot")]
        label: Option<String>,
    },

    #[command(about = "Export a sealed case into a compressed evidence bundle")]
    Export {
        #[arg(short, long, help = "Case identifier")]
        case: Option<String>,

        #[arg(help = "Case identifier (positional, e.g. 'volt export IR-2026-0042')")]
        case_pos: Option<String>,

        #[arg(short, long, default_value = "volt", help = "Format: volt | targz")]
        format: String,

        #[arg(short, long, help = "Output destination file/directory")]
        output: Option<PathBuf>,
    },

    #[command(about = "Manage and inspect shared environment variables across terminal sessions", alias = "environment")]
    Env {
        #[arg(short, long, help = "Case identifier")]
        case: Option<String>,

        #[arg(help = "Case identifier (positional, e.g. 'volt env IR-2026-0042')")]
        case_pos: Option<String>,

        #[arg(long, help = "Set a shared variable across all shells (e.g. --set KEY=VALUE)")]
        set: Option<String>,

        #[arg(long, help = "Get the value of a shared variable (e.g. --get KEY)")]
        get: Option<String>,

        #[arg(long, help = "Unset a shared variable across all shells (e.g. --unset KEY)")]
        unset: Option<String>,

        #[arg(long, help = "Clear all shared environment variables")]
        clear: bool,

        #[arg(long, help = "Output variables in JSON format")]
        json: bool,

        #[arg(long, help = "Output variables in shell export format")]
        export: bool,
    },

    #[command(
        about = "Automated one-command sample detonation (stage -> isolate/trace -> PCAP/FakeNet -> triage -> MITRE/STIX -> report -> seal)",
        after_help = "Examples:\n  volt detonate ./sample.bin --backend sandbox --timeout 20\n  volt detonate ./malware.exe --backend kvm --image ./win10.qcow2 --timeout 60 --encrypt"
    )]
    Detonate {
        #[arg(help = "Sample file or executable to detonate inside an isolated box")]
        sample: PathBuf,

        #[arg(short, long, help = "Custom case identifier (auto-generated if omitted)")]
        case: Option<String>,

        #[arg(short = 'b', long, default_value = "sandbox", help = "Execution backend: sandbox | podman | kvm")]
        backend: String,

        #[arg(long, help = "Container image (for podman) or base VM disk (for kvm)")]
        image: Option<String>,

        #[arg(short = 'p', long, default_value = "laptop-dell", help = "Hardware spoof profile")]
        profile: String,

        #[arg(short = 'x', long, help = "Optional upstream proxy URL (or omit for headless FakeNet/unshare isolation)")]
        proxy: Option<String>,

        #[arg(long, default_value_t = 25, help = "Maximum detonation timeout in seconds")]
        timeout: u64,

        #[arg(long, help = "Optional YARA rules file or directory for triage")]
        yara: Option<PathBuf>,

        #[arg(long, help = "Override command executed inside sandbox/container")]
        cmd: Option<String>,

        #[arg(long, help = "Trace syscalls via strace (logs/syscalls.trace)")]
        trace: bool,

        #[arg(long, help = "Encrypt case at rest after sealing")]
        encrypt: bool,
    },

    #[command(
        about = "Compare artifacts, IOCs, MITRE ATT&CK techniques, and risk score between two cases",
        after_help = "Examples:\n  volt diff CLEAN-BASE INFECTED-RUN\n  volt diff CLEAN-BASE INFECTED-RUN --json"
    )]
    Diff {
        #[arg(help = "Baseline case ID or directory")]
        case_a: String,

        #[arg(help = "Target case ID or directory")]
        case_b: String,

        #[arg(long, help = "Output comparison in JSON format")]
        json: bool,
    },

    #[command(
        about = "Built-in interactive guide for building, installing, and operating VOLT",
        aliases = ["manual", "quickstart", "howto"]
    )]
    Guide {
        #[arg(
            default_value = "all",
            help = "Topic: all | build | sandbox | podman | kvm | network | forensics | detonate | mcp"
        )]
        topic: String,
    },

    #[command(about = "Check host build tools, runtime dependencies, KVM, namespaces & CAP_NET_RAW readiness")]
    Doctor,

    #[command(
        about = "Launch full interactive TUI workspace to create, start, audit, verify, & manage cases",
        aliases = ["ui", "dashboard"],
        after_help = "TUI Controls:\n  ↑/↓ or j/k : Select case or action     Tab / 1-5 : Switch panes & tabs\n  c          : Create new case wizard    d         : Detonate sample wizard\n  s / a      : Start / Join session      t / v     : Triage / Verify vault\n  x          : Shred / Delete case       w / D     : Switch Manager / Doctor\n  /          : Filter cases              ? / q     : Guide / Quit"
    )]
    Tui,

    #[command(about = "Bridge stdio MCP JSON-RPC to an active 'volt start --mcp' box for Claude/Cursor/Antigravity")]
    McpBridge {
        #[arg(short, long, help = "Active --mcp case identifier")]
        case: Option<String>,

        #[arg(help = "Active --mcp case identifier (positional)")]
        case_pos: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum SwitchAction {
    #[command(about = "Run a foreground VM-only L2 virtual switch (or create a Linux bridge with --bridge)")]
    Start {
        #[arg(help = "Switch name (e.g. lab0)")]
        name: String,

        #[arg(long, help = "Optional PCAP output file capturing all switch L2 frames")]
        pcap: Option<PathBuf>,
    },

    #[command(about = "Create an isolated host Linux bridge (requires sudo; no physical NIC enslaved)")]
    Create {
        #[arg(help = "Linux bridge interface name (e.g. br0 or volt-lab0)")]
        bridge_name: String,
    },

    #[command(about = "List active VOLT virtual switches and host Linux bridges")]
    List,

    #[command(about = "Remove a stopped switch socket")]
    Stop {
        #[arg(help = "Switch name")]
        name: String,
    },
}
