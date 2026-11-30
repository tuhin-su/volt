# ⚡ VOLT — Complete Operator Reference & User Manual

> **Version:** `0.1.6`  
> **Architecture:** Pure Rust (`volt` CLI) + Bubblewrap (`sandbox`) + OCI/CDI (`podman`) + QEMU/KVM (`kvm`) + Transparent L2/L3 Virtual Gateway (`VoltVmGateway`) + Offline TLS/HTTP/SMTP/FTP/IRC Sink (`FakeNetServer`) + Automated Triage, MITRE ATT&CK, & STIX 2.1 Engine.

---

## Table of Contents
1. [When to Use Which Backend (Security Boundaries)](#-1-when-to-use-which-backend-security-boundaries)
2. [Installation & Building from Source](#-2-installation--building-from-source)
3. [Quick-Start Operational Workflows](#-3-quick-start-operational-workflows)
4. [Execution Backends Deep Dive (`sandbox` | `podman` | `kvm`)](#-4-execution-backends-deep-dive)
5. [Networking, Proxying, Virtual Switches & FakeNet](#-5-networking-proxying-virtual-switches--fakenet)
6. [Complete CLI Command Reference (All 19 Commands)](#-6-complete-cli-command-reference)
7. [Automated Detonation, Triage, MITRE ATT&CK & STIX 2.1](#-7-automated-detonation-triage-mitre-attck--stix-21)
8. [Hardware Spoofing & Anti-Analysis Profiles](#-8-hardware-spoofing--anti-analysis-profiles)
9. [Evidence Vault Structure, Hash Chain & At-Rest Encryption](#-9-evidence-vault-structure-hash-chain--at-rest-encryption)
10. [Configuration (`volt.toml`) & Environment Variables](#-10-configuration-volttoml--environment-variables)
11. [Troubleshooting & Safety Checklist](#-11-troubleshooting--safety-checklist)

---

## 🛡️ 1. When to Use Which Backend (Security Boundaries)

Choosing the right isolation layer is critical when running on a personal workstation or dedicated analyst laptop:

| Operation Scenario | Recommended Backend | Recommended Flags | Why |
|---|---|---|---|
| **Pentesting / Authorized Recon / Bug Bounty / Clean IR Desk** (trusted tools -> untrusted targets/networks) | `--backend sandbox` | `--profile laptop-dell --proxy socks5h://...` | Instant startup, zero host `$HOME` pollution (`~/.ssh`/`~/.gnupg` blocked), read-only host `/usr` & `/opt`, automatic PTY + PCAP + screenshots + SHA-256 hash chain. |
| **Untrusted Reproducible Toolchains / GPU Compute / Custom Distros** | `--backend podman` | `--image docker.io/alpine:latest --headless --ephemeral --max-ram 2G --max-pids 256` | OCI container rootfs (supports `registry/tag`, `.tar.xz`, `.xz` rootfs), zero-dependency static proxy shim, resource cgroups, CDI (`--cdi`), and `podman diff` tracking. |
| **Live Malware Detonation / Untrusted Zero-Day / Exploit Analysis / Kernel Work** | `--backend kvm` | `--image <vm.qcow2> --vm-net sink --snapshot --vm-display none` (or `vnc`) | **True hardware/hypervisor VM isolation.** `--backend sandbox` (`bwrap`) shares your host Linux kernel; malware should NEVER be detonated inside a shared-kernel namespace on your personal laptop. |
| **Multi-VM Lateral Movement / AD Attack Range Lab** | `--backend kvm` | `--vm-net switch:lab0` (or `br:br0` / `tap:<iface>`) | Attaches multiple KVM VMs to an isolated VM-only L2 Ethernet switch (with automatic switch `.pcap` capture) or host Linux bridge without leaking to your LAN. |
| **Covert / Proxy-Forced Guest OS Analysis (Whonix-style)** | `--backend kvm` | `--vm-net proxy --proxy socks5h://127.0.0.1:9050` | QEMU traffic enters `VoltVmGateway` over `-netdev stream`; DNS resolves to `198.18.X.Y` mapped internally and every guest TCP connection is transparently routed over `proxy.sock` into `ProxyManager`. |

> [!CAUTION]
> **Shared-Kernel Warning (`--backend sandbox` / `--backend podman`):**
> Container namespaces isolate filesystem, PIDs, IPC, hostname, and network, and apply seccomp cBPF (`ptrace`, `bpf`, `io_uring_*`, `kexec_*`, `*_module`, `userfaultfd` blocked) + `--cap-drop ALL`, but they still share the **host Linux kernel**. Always add `--headless` when running untrusted GUI/CLI binaries (strips X11/Wayland/D-Bus/`/dev/dri` sockets so keylogging/X11 injection against host windows is impossible), and use **`--backend kvm`** for real malware detonation.

---

## 🔨 2. Installation & Building from Source

### Prerequisites
| Component | Required For | Install Example (Arch / Debian / Ubuntu) |
|---|---|---|
| Rust toolchain (`cargo`, `rustc` 1.75+) | Building VOLT | `rustup toolchain install stable` |
| `bubblewrap` (`bwrap`) | `--backend sandbox` | `sudo apt install bubblewrap` / `sudo pacman -S bubblewrap` |
| `tcpdump` | Live packet capture (`sandbox`/`podman`) | `sudo apt install tcpdump` |
| `podman`, `xz` | `--backend podman` (`docker.io/*` & `.tar.xz`) | `sudo apt install podman xz-utils` |
| `qemu-system-x86_64`, `qemu-img` | `--backend kvm` | `sudo apt install qemu-system-x86 qemu-utils` |
| `openssl`, `python3` | FakeNet TLS `443` sidecar | `sudo apt install openssl python3` |
| `gpg` (GnuPG) | `--encrypt`, `volt unseal`, `--decrypt` | `sudo apt install gnupg` |
| `yara`, `volatility3` *(optional)* | External YARA rules & Volatility3 RAM plugins | `pip install volatility3 && sudo apt install yara` |

### Build
```bash
git clone https://github.com/tuhin-su/volt.git
cd volt
cargo build --release
sudo cp target/release/volt /usr/local/bin/volt
```

---

## ⚡ 3. Quick-Start Operational Workflows

### Workflow A: Automated One-Command Sample Detonation (`volt detonate`)
Run a binary or script end-to-end (stage -> isolate -> capture -> triage -> MITRE ATT&CK / STIX 2.1 -> HTML/MD reports -> seal):
```bash
volt detonate ./suspicious.bin \
    --backend sandbox \
    --timeout 20 \
    --profile laptop-dell
```
For a full KVM VM disk detonation:
```bash
volt detonate ./suspicious.exe \
    --backend kvm \
    --image ./win10_clean.qcow2 \
    --timeout 60 \
    --encrypt
```

### Workflow B: Clean Pentest / OSINT Desk (`sandbox` + SOCKS5)
```bash
# 1. Initialize case with Tor/SOCKS5 proxy enforcement & Dell hardware spoof
volt init PENTEST-2026-01 \
    --investigator "OperatorA" \
    --mode red-team \
    --profile laptop-dell \
    --proxy socks5h://127.0.0.1:9050

# 2. Launch interactive session
volt start PENTEST-2026-01

# 3. Open a second synced terminal into the same sandbox
volt join PENTEST-2026-01

# 4. Seal, report, export, and verify cryptographic chain
volt seal PENTEST-2026-01
volt report PENTEST-2026-01 --format html
volt export PENTEST-2026-01 --output PENTEST-2026-01.volt
volt verify PENTEST-2026-01.volt
```

### Workflow C: Multi-VM Air-Gapped Malware Lab (`switch:` + `sink`)
```bash
# Start a persistent detached L2 switch with wire PCAP recording
volt switch start lab0 --pcap ./lab0.pcap &

# Initialize target VM on the isolated switch (air-gapped from LAN/Internet)
volt init LAB-DC01 --backend kvm --image ./dc01.qcow2 --vm-net switch:lab0 --snapshot
volt init LAB-WKSTN --backend kvm --image ./wkstn.qcow2 --vm-net switch:lab0 --vm-net sink --snapshot

volt start LAB-DC01
volt start LAB-WKSTN   # Dual-homed to lab0 switch + FakeNet Sink gateway!
```

---

## 🧱 4. Execution Backends Deep Dive

### 1. `--backend sandbox` (Default)
- Uses Linux namespaces via `bubblewrap` (`--unshare-all` when rootless; `--unshare-pid/ipc/uts` + dropped dangerous caps when `sudo`).
- Applies a custom classic BPF (`seccomp`) filter blocking dangerous syscalls (`ptrace`, `bpf`, `init_module`/`finit_module`/`delete_module`, `kexec_load`, `userfaultfd`, `process_vm_readv/writev`, `open_by_handle_at`, `io_uring_setup/enter/register`, `keyctl`, `pivot_root`, `reboot`).
- Mounts host `/usr`, `/lib*`, `/opt` read-only while blocking host `$HOME`, `~/.ssh`, `~/.gnupg`, and writing exclusively inside `<case>/overlay/upper`.
- Injects hardware spoof mounts (`/sys/class/dmi/id/*`, `/sys/devices/virtual/dmi/id/*`, `/etc/hostname`, `/etc/machine-id`, `/proc/cpuinfo`, `/proc/version`, `/etc/passwd`).
- `--headless` strips `DISPLAY`, `WAYLAND_DISPLAY`, `/tmp/.X11-unix`, `XDG_RUNTIME_DIR`, PulseAudio, D-Bus, and `/dev/dri`.
- `--ephemeral` mounts RAM-backed volatile scratch (`tmpfs`) and cleans up session changes on exit.

### 2. `--backend podman`
- Supports `--image`:
  - Remote/local OCI registry references (`docker.io/alpine:latest`, `kalilinux/kali-rolling`),
  - Exported compressed tarballs (`./image.tar.xz` via `podman load` or `./rootfs.xz` via `podman import`).
- Forces `--entrypoint=""` and drops caps (`--cap-drop=ALL --security-opt=no-new-privileges`) so minimal images (Alpine, BusyBox, scratch) launch cleanly without failing on missing entrypoint interpreters.
- Supports `--cdi <DEVICE>` (e.g., `nvidia.com/gpu=all`) and `--cdi-dir` validated against CDI specs pre-launch.
- Captures rootless container network traffic (`nsenter --user --net`) and container overlay diffs (`podman diff` -> `file_changes.jsonl`).
- Injects `LD_PRELOAD` proxy hooks into both `volt start` and `volt join` containers.

### 3. `--backend kvm` (alias: `qemu`)
- Runs isolated QEMU/KVM virtual machines (`x86_64` or `aarch64`, `--kvm` / `--no-kvm` TCG fallback).
- Creates copy-on-write per-case overlays (`vm/overlay.qcow2` backed by your golden `--image`) and supports `.qcow2`, `.qcow2.xz`, `.img`, and `.iso`, plus direct `--kernel` / `--initrd` / `--append` and optional `--snapshot` ephemeral mode.
- Anti-VM hardening automatically passes `-cpu host,kvm=off,-hypervisor` and injects full SMBIOS Type `0` (BIOS), `1` (System), `2` (Baseboard), and `3` (Chassis) tables matching the active hardware profile.
- Exposes QMP socket (`vm/qmp.sock`) for live guest PNG screenshots (`volt screenshot`) and raw ELF64 physical RAM dumps (`volt memdump`).
- Optional `--cloud-init` seed ISO pre-configures guest hostname and ephemeral SSH key + `--ssh-port <PORT>` forwarding (`127.0.0.1:<PORT>` -> `10.0.2.15:22`) so `volt join` attaches seamlessly into Linux VMs.

---

## 🌐 5. Networking, Proxying, Virtual Switches & FakeNet

### Sandbox / Podman `--proxy` Isolation
- Passing `--proxy socks5h://127.0.0.1:9050` (or `socks5://`, `http://`, `https://`) spawns VOLT's asynchronous `ProxyManager` host bridge listening on `<case>/proxy/proxy.sock` + local port and runs the container with `--unshare-net` and `/etc/resolv.conf -> /dev/null`.
- All DNS/TCP attempts routed via `ALL_PROXY`/`HTTP_PROXY`/`HTTPS_PROXY`, static `volt-proxy-bridge-bin` (Alpine-compatible), or `LD_PRELOAD` `volt_tproxy_*.so` log their **real target domain/IP and port** (`target_host`, `target_port`) to `evidence/proxy_connections.jsonl` — including unauthenticated `SOCKS5` passthrough (Tor / SSH `-D`).

### KVM `--vm-net` Modes (Repeatable for Multi-NIC Guests)
| `--vm-net` Spec | Mechanism | Security & Capture Behavior |
|---|---|---|
| `none` | `-nic none` | Air-gapped guest with no virtual network interface at all. |
| `user` | QEMU SLIRP NAT | Standard outbound NAT (use only for trusted lab updates). |
| `proxy` | `VoltVmGateway` (`GatewayMode::TransparentProxy`) over `-netdev stream` | **Whonix-style transparent split-VM routing.** Guest needs NO proxy config: DHCP gives `10.0.2.15`, DNS (`10.0.2.3`) maps domains to `198.18.X.Y`, and ALL guest TCP connections (any IP/port) transparently bridge over `proxy.sock` -> `ProxyManager` -> upstream Tor/SOCKS5/HTTP proxy. |
| `sink` | `VoltVmGateway` (`GatewayMode::FakeNetSink`) + `FakeNetServer` | **INetSim-style offline C2 trap.** Intercepts ANY hardcoded IP & ANY domain (DNS `A`, `AAAA`, `TXT`, `MX`). Auto-detects TLS `ClientHello` on **any port** (443, 8443, 9443, etc.) to terminate TLS cleanly via OpenSSL, capture SNI & JA3, carve HTTP/HTTPS `POST`/`PUT` bodies into `evidence/carved/`, emit realistic SMTP (`25`/`587`), FTP (`21`), POP3 (`110`), IRC, and `.exe`/`.ps1`/`.sh` decoy responses! |
| `switch:<name>` | `VirtualSwitch` L2 Unix-socket hub | Rootless VM-to-VM Ethernet switch (no `sudo`). Persists as a detached daemon across individual VM lifecycles and records switch frames to `.pcap`. |
| `br:<bridge>` | `-netdev bridge,br=<bridge>` | Connects VM directly to an isolated host Linux bridge created via `volt switch create <bridge>`. |
| `tap:<iface>` | `-netdev tap,ifname=<iface>` | Connects VM directly to a pre-created host TAP interface. |

> [!TIP]
> In both `proxy` and `sink` modes, `VoltVmGateway` synchronously writes every Rx and Tx Ethernet frame directly to **`<case>/pcaps/vm_gateway.pcap`** (libpcap Ethernet linktype `1`), giving full lossless Wireshark `.pcap` capture in rootless KVM mode with zero `tcpdump` or `sudo` needed.

---

## 📋 6. Complete CLI Command Reference

Global flags accepted before any subcommand:
- `-v, --verbose` — Enable debug tracing logs.
- `--config <CONFIG>` — Load custom `volt.toml` instead of auto-discovery.

> **Built-in Terminal Help:** Run `volt --help` for full examples & build steps, `volt guide [build|sandbox|podman|kvm|network|forensics|detonate]` for interactive workflows, and `volt doctor` to inspect your machine's dependency & kernel readiness.

### 1. `volt init [CASE]`
Create and register a new case vault and genesis hash block (`chain.jsonl` Block 0).
```bash
volt init <CASE_ID> [OPTIONS]
```
Key options:
- `-c, --case <CASE>` or positional `<CASE_POS>`
- `-i, --investigator <NAME>` (default: `Investigator`)
- `-p, --profile <PROFILE>` (`laptop-dell` [default] | `desktop-hp` | `workstation-lenovo` | `vm-virtualbox` | `./custom.json`)
- `-m, --mode <MODE>` (`forensics` [default] | `red-team` | `blue-team` | `malware`)
- `-b, --backend <BACKEND>` (`sandbox` | `podman` | `kvm`)
- `--image <SPEC>` (container image/`.tar.xz`/`.xz` or VM `.qcow2`/`.img`/`.iso`)
- `-x, --proxy <URL>` (`socks5h://...`, `http://...`, or `none`)
- `--headless`, `--ephemeral`, `--max-ram <SIZE>`, `--max-cpu <CORES>`, `--max-pids <N>`, `--timeout <SECS>`
- Podman: `--cdi <DEV>`, `--cdi-dir <DIR>`
- KVM: `--vcpus <N>`, `--ram <SIZE>`, `--disk-size <SIZE>`, `--vm-display <none|vnc|gtk|spice>`, `--vm-net <SPEC>`, `--kernel <PATH>`, `--initrd <PATH>`, `--append <CMDLINE>`, `--snapshot`, `--kvm`, `--no-kvm`, `--arch <x86_64|aarch64>`, `--cloud-init`, `--ssh-port <PORT>`
- Legal / Crypto: `--encrypt`, `--agency <NAME>`, `--warrant <REF>`, `--evidence-id <ID>`

### 2. `volt start [CASE]`
Start an active session inside the configured backend with all capture workers running. Supports runtime overrides (`-b`, `-p`, `-x`, `--image`, `--cdi`, `--headless`, `--ephemeral`, `--timeout`, `--vm-net`, `--vm-display`, `--snapshot`, `--trace` for `strace` syscall capture into `logs/syscalls.trace`).

### 3. `volt join [CASE]` *(aliases: `exec`, `attach`)*
Attach additional synchronized terminals to an active session (`--cmd <CMD>` for non-interactive command execution, `--label <NAME>` for separate PTY stream identification). Works across `sandbox` (`nsenter`), `podman` (`podman exec`), and `kvm` (over `--ssh-port` tunnel).

### 4. `volt stop [CASE]`
Gracefully terminate active sandbox/container/QEMU processes (`SIGTERM` / QMP `system_powerdown`) and stop capture workers.

### 5. `volt switch <SUBCOMMAND>`
Manage VM-only L2 switches and isolated host Linux bridges:
- `volt switch start <NAME> [--pcap <PATH>]` — Foreground L2 hub switching Ethernet frames between KVM `-netdev stream` guests.
- `volt switch create <BRIDGE>` — Create an isolated host Linux bridge (no physical NIC enslaved).
- `volt switch list` — List active switches and host bridges.
- `volt switch stop <NAME>` — Stop detached daemon and clean socket.

### 6. `volt snapshot <ACTION> [--case <CASE>] [TAG]`
Manage QCOW2 copy-on-write snapshots (`create <TAG>`, `restore <TAG>`, `list`).

### 7. `volt detonate <SAMPLE> [OPTIONS]`
Automated single-command detonation pipeline: creates case -> stages `<SAMPLE>` into `transfer/` & `/root/` -> executes under timeout + isolation + capture -> runs `triage` (PCAP/PE/ELF/XOR/MITRE/STIX) -> generates Markdown & HTML reports -> seals case!
```bash
volt detonate <SAMPLE> [-c <CASE>] [-b sandbox|podman|kvm] [--image <DISK_OR_IMG>] \
    [-p <PROFILE>] [-x <PROXY>] [--timeout 25] [--yara <RULES>] [--cmd <CMD>] [--trace] [--encrypt]
```

### 8. `volt triage [CASE] [--yara <RULES>]`
Run multi-layer static + dynamic + network + memory triage, output `reports/<CASE>_triage.json` and `reports/<CASE>_stix2.json`, and record their SHA-256 hashes in `chain.jsonl`.

### 9. `volt diff <CASE_A> <CASE_B> [--json]`
Compare baseline case `<CASE_A>` against `<CASE_B>` showing risk score delta, newly dropped/modified files, new contacted IPs/domains/URLs, newly executed binaries, and new MITRE ATT&CK techniques.

### 10. `volt memdump [CASE] [--label <TAG>]`
Issue QMP `dump-guest-memory` against a running `--backend kvm` guest to write a Volatility3-compatible ELF64 core (`evidence/memdump_<ts>.elf`) and record its hash into `chain.jsonl`.

### 11. `volt screenshot [CASE] [--label <TAG>]`
Capture an immediate on-demand screenshot (desktop display capture or KVM QMP `screendump`) and record its SHA-256 into `chain.jsonl`.

### 12. `volt replay [CASE] [--stream primary] [--speed 1.0]`
Replay recorded PTY session output (`--speed 0` for instant dump, `2.0` for 2x playback). Sensitive password-prompt responses (`stdin_redacted`) remain redacted.

### 13. `volt env [CASE]` *(alias: `environment`)*
Inspect or mutate shared case environment variables across live terminals (`--set KEY=VAL`, `--get KEY`, `--unset KEY`, `--clear`, `--json`, `--export`). Inside sessions, use `volt-env` or standard `export KEY=VAL`.

### 14. `volt status [CASE]`
Display status (`ACTIVE`, `IDLE`, `SEALED (Court-Ready)`, `SEALED (GPG Encrypted at Rest)`), storage usage, and case paths.

### 15. `volt report [CASE] [--format markdown|html] [--output <PATH>] [--decrypt]`
Generate formal audit reports containing Case Metadata, Hardware Profile, Triage Summary (`3c`), MITRE ATT&CK Matrix & Attack Timeline (`3d`), Chronological Hash Chain Table (`4`), and Evidence Artifact Inventory (`5`). Pass `--decrypt` on GPG-encrypted vaults.

### 16. `volt seal [CASE] [--sign] [--encrypt] [--gpg-key <ID>]`
Lock the case as `Sealed`, build `evidence_manifest.json` (SHA-256 of every artifact), append final `CASE_SEALED` block to `chain.jsonl`, generate formal audit report, and optionally encrypt the entire vault at rest with GPG (`--encrypt`, using `--gpg-key` or `VOLT_PASSPHRASE`), shredding plaintext copies.

### 17. `volt unseal [CASE]`
Decrypt an at-rest GPG-encrypted vault back to readable state using `VOLT_PASSPHRASE` / GPG agent.

### 18. `volt export [CASE] [--format volt|targz] [--output <FILE>]`
Package a sealed (or encrypted sealed) case into a compressed `.volt` (`.tar.gz`) distribution bundle and print its SHA-256 fingerprint.

### 19. `volt verify [TARGET] [--case <PATH>] [--decrypt]`
Independently verify any sealed case directory OR exported `.volt` / `.tar.gz` bundle (extracting into a temporary shred-cleaned workspace if given an archive). Checks `chain.jsonl` Genesis-to-Tip linkage (`prev_hash` + `block_hash`) and re-hashes every artifact in `evidence_manifest.json`. Supports `--decrypt` for encrypted cases.

### 20. `volt shred [CASE] --yes`
Overwrite files securely before deleting a sensitive case directory (`--yes` required).

### 21. `volt guide [TOPIC]` *(aliases: `manual`, `quickstart`, `howto`)*
Display VOLT's built-in build, installation, and operator manual directly in the terminal (`all | build | sandbox | podman | kvm | network | forensics | detonate`).

### 22. `volt doctor`
Verify host build tools (`rustc`, `cargo`, `setcap`), backend binaries (`bwrap`, `tcpdump`, `podman`, `xz`, `qemu-system-x86_64`, `qemu-img`), TLS/crypto tools (`openssl`, `python3`, `gpg`), optional tools (`yara`, `volatility3`, `strace`), `/dev/kvm` R/W access, and `userns_clone`.

### 23. `volt tui` *(aliases: `ui`, `dashboard`)*
Launch VOLT's zero-dependency full-screen terminal UI to create cases, pick backends/profiles interactively, start/join/stop sessions, detonate samples, inspect triage/MITRE ATT&CK/PCAP/hash-chain/FakeNet logs, run diffs, generate reports, seal/encrypt/unseal/verify vaults, manage virtual switches, and shred cases without memorizing CLI flags.

### 24. `volt start <CASE> --mcp` & `volt mcp-bridge <CASE>` *(AI Sandbox / PC-Use Mode)*
Start an isolated AI execution environment where MCP clients (Claude Desktop, Cursor, Antigravity, MCP Inspector) can execute commands, install packages, read/write files, manage synced environment variables, and capture screenshots **strictly inside the VOLT box with zero outside host access**:
- **Start MCP box:** `volt start BOX-01 --mcp` (or `--backend podman --image docker.io/alpine:latest --mcp`, or `--backend kvm --cloud-init --ssh-port 2222 --mcp`)
- **HTTP Streamable Endpoint:** `http://127.0.0.1:<PORT>/mcp` (supports optional `--mcp-port` and `--mcp-token <SECRET>`)
- **Stdio Client Config:** `"command": "volt", "args": ["mcp-bridge", "<CASE>"]` (also written automatically to `<case>/mcp/mcp_client_config.json`)
- **Read-Only Live Observer:** The terminal where `volt start --mcp` was launched streams every AI tool call, argument, exit code, and output preview live into `evidence/mcp_audit.jsonl` + `chain.jsonl` while blocking keyboard command input. To intervene or execute commands manually inside the exact same box, open another terminal and run `volt join <CASE>`.

#### Interactive TUI Keybindings & Panes
| Key | Action | Scope |
|---|---|---|
| `↑` / `↓` or `j` / `k` | Navigate cases, actions, or scroll logs | Global / Pane |
| `Tab` / `←` / `→` | Switch between Case Explorer and Detail Panes / Tabs | Main Screen |
| `1` – `5` | Jump to Tab: `1:Overview/Act`, `2:Triage/MITRE`, `3:Audit Logs`, `4:Report/Term`, `5:Switches/Doctor` | Main Screen |
| `Enter` | Open selected case actions OR execute highlighted action | Main Screen |
| `/` | Live filter case list by name, backend, or mode | Case Explorer |
| `c` | Open **Create New Case Wizard** (`sandbox`/`podman`/`kvm`, profile, proxy, image, flags) | Global |
| `d` | Open **Automated Detonate Sample Wizard** | Global |
| `s` / `a` / `r` | Start active session (`volt start`) / Join (`volt join`) / Refresh case list | Selected Case |
| `t` / `v` / `e` | Run `volt triage` / `volt verify` (prompts GPG passphrase if encrypted) / `volt env` | Selected Case |
| `b` | Verify an external `.volt` / `.tar.gz` bundle path | Global |
| `w` | Open **Virtual L2 Switch & Linux Bridge Manager** | Global |
| `x` | Open guarded **Delete / Shred Confirmation** modal (`type case name or YES`) | Selected Case |
| `D` / `g` or `?` / `q` | View `volt doctor` readiness / `volt guide` manual / Quit cleanly | Global |

---

## 🔬 7. Automated Detonation, Triage, MITRE ATT&CK & STIX 2.1

`volt triage` automatically fuses evidence from up to 8 data sources inside a case:
1. **Dropped / Transfer / Carved Files (`/root`, `/transfer`, `evidence/carved/`):**
   - SHA-256, magic classification (`ELF`, `PE/MZ`, scripts, archives), Shannon entropy (`>= 7.0` flagged as packed/encrypted), built-in signatures (`UPX!`, `KVMKVMKVM`, `VBoxGuest`, `/dev/tcp/`, `LD_PRELOAD`, `PTRACE_TRACEME`, `\\.\pipe\MSSE-`) + external `yara` rules (`--yara`).
   - **Native PE32/PE64 & ELF Header + Section + Import Inspector:** parses `PE\0\0` machine/sections and `ELF64` section headers for per-section high entropy (`UPX0`/`vmp`/packed `.text`) and extracts suspicious APIs (`VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`, `SetWindowsHookEx`, `URLDownloadToFile`, `IsDebuggerPresent`, `CryptEncrypt`, `ptrace`, `memfd_create`, `dlopen`, `execveat`, `mprotect`).
   - **Single-Pass Differential XOR (`0x01..0xFF`) & Base64 Decoder:** automatically recovers XOR-hidden and Base64-encoded C2 URLs (`http://`, `https://`, `/bin/sh`) from binaries and RAM cores.
2. **KVM Guest RAM ELF64 Cores (`evidence/memdump_*.elf`):** Parses `PT_LOAD` program segments natively for signatures, URLs, IPs, and XOR-masked IOCs, and automatically runs `volatility3 -q -f <core> linux.pslist` if `volatility3` is installed.
3. **Syscall Trace (`logs/syscalls.trace`):** Extracts `execve(...)` launches, external `connect(...)` IPs, `memfd_create`, and `ptrace` attempts.
4. **Native Pure-Rust PCAP Analyzer (`pcaps/*.pcap`):** Parses libpcap (`0xa1b2c3d4`/`0xd4c3b2a1`, Ethernet linktype `1` & Linux SLL `113`) directly to extract unique TCP/UDP flows, DNS QNAMEs, TLS ClientHello SNI & JA3 SHA-256 prefixes, HTTP Host/URI pairs, and **low-jitter periodic C2 beaconing** (`>= 5` SYNs, interval `>= 0.25s`, CV `< 0.25`).
5. **FakeNet & Proxy Logs (`fakenet_requests.jsonl`, `proxy_connections.jsonl`, `terminal_stream_*.jsonl`, `file_changes.jsonl`).**
6. **MITRE ATT&CK Auto-Mapper:** Assigns `T1059` (Execution), `T1071.001` (Web C2), `T1071.004` (DNS C2), `T1027` (Obfuscated/Packed Payloads), `T1055` (Process Injection), `T1497` (Anti-VM/Anti-Debug), and `T1041` (Exfiltration Over C2).
7. **Deterministic Behavioral Score (`0–100`) & Verdict:** `BENIGN` (`0–24`), `SUSPICIOUS` (`25–59`), `MALICIOUS` (`60–100`).
8. **STIX 2.1 IOC Bundle (`reports/<CASE>_stix2.json`):** Standards-compliant STIX 2.1 JSON `bundle` exporting every IPv4, Domain, URL, malicious File SHA-256 `indicator`, and MITRE `attack-pattern` for direct ingestion into MISP, OpenCTI, Splunk, or Microsoft Sentinel.

---

## 🎭 8. Hardware Spoofing & Anti-Analysis Profiles

Built-in presets resolved by `HardwareProfile::load_or_preset`:
- `laptop-dell` *(default; aliases: `dell`, `baremetal-dell`, `baremetal`, `workstation`)* — Dell Inc. Latitude 5520 notebook SMBIOS/DMI, chassis `10`, Intel i7-1185G7, Dell OUI `b8:85:84:*`
- `desktop-hp` *(alias: `hp`)* — HP EliteDesk 800 G6 SFF, chassis `3`, Intel i5-10500, HP OUI `9c:b6:54:*`
- `workstation-lenovo` *(aliases: `lenovo`, `thinkpad`)* — LENOVO ThinkPad T14 Gen 3 (`21AHCTO1WW`), chassis `10`, Intel i7-1260P, Lenovo OUI `00:2b:67:*`
- `vm-virtualbox` *(aliases: `virtualbox`, `vbox`)* — Intentionally VirtualBox-labeled test profile for testing evasion-aware payloads
- Custom JSON: pass `--profile ./my_profile.json` or drop `.json` files in `./profiles/`, `/usr/share/volt/profiles/`, or `/usr/local/share/volt/profiles/`.

---

## 🔐 9. Evidence Vault Structure, Hash Chain & At-Rest Encryption

```text
<cases_dir>/<CASE_ID>/
├── case.json                          # Metadata, backend, profile, proxy, status
├── hardware_profile.json              # Spoofed DMI/SMBIOS/MAC/CPU attributes
├── evidence_manifest.json             # Cryptographic SHA-256 inventory (on seal)
├── evidence/
│   ├── chain.jsonl                    # Sequential SHA-256 hash chain (flock-synchronized)
│   ├── terminal_stream_primary.jsonl  # Timestamped PTY I/O (ANSI-safe + password-redacted)
│   ├── terminal_stream_sub_*.jsonl    # Joined terminal streams
│   ├── file_changes.jsonl             # OverlayFS / container diff audit log
│   ├── proxy_connections.jsonl        # L7 domain/IP, DNS qtype, TLS SNI + JA3 log
│   ├── fakenet_requests.jsonl         # Captured FakeNet HTTP/HTTPS/SMTP/FTP/IRC traffic
│   ├── carved/                        # Carved HTTP/HTTPS POST/PUT exfil payloads
│   └── memdump_*.elf                  # QMP guest physical RAM cores
├── pcaps/
│   ├── vm_gateway.pcap                # Real-time L2 libpcap written by VoltVmGateway
│   ├── switch_*.pcap                  # Multi-VM L2 switch captures
│   └── capture_*.pcap                 # Auto-rotated tcpdump captures
├── screenshots/
│   ├── screenshots_manifest.jsonl
│   └── *.png / *.ppm
├── logs/
│   └── syscalls.trace                 # Optional strace syscall audit log
├── overlay/upper/                     # Persistent volatile sandbox CoW filesystem
├── transfer/                          # Staging / transfer zone
├── vm/                                # KVM QCOW2 overlay, seed ISO, QMP & gateway sockets
└── reports/
    ├── <CASE_ID>_triage.json          # Full triage JSON (scores, MITRE ATT&CK, PCAP, timeline)
    ├── <CASE_ID>_stix2.json           # STIX 2.1 IOC indicator bundle
    ├── <CASE_ID>_audit_report.md      # Court-ready Markdown report
    └── <CASE_ID>_audit_report.html    # Court-ready styled HTML report
```

**Hash Chain Guarantee:** Each block computes `SHA256(index || timestamp || event_type || payload_hash || prev_hash)`. When `--encrypt` is enabled on `volt seal`, sub-directories and root JSON metadata (`case.json`, `hardware_profile.json`, `evidence_manifest.json`) are encrypted into `.gpg` files and plaintext originals are shredded; `volt verify --decrypt`, `volt report --decrypt`, and `volt unseal` recover into a shred-wiped workspace cleanly.

---

## ⚙️ 10. Configuration (`volt.toml`) & Environment Variables

Config lookup order: `--config <PATH>` -> `./volt.toml` -> `~/.volt/volt.toml` -> `~/.config/volt/volt.toml`.
```toml
cases_dir = "~/.cases"
default_hardware_profile = "laptop-dell"
screenshot_interval_secs = 30
pcap_rotate_mb = 100
disk_warning_pct = 80
disk_emergency_seal_pct = 95
default_proxy = "none"
default_backend = "sandbox"
```

Environment variables:
- `VOLT_CASES_DIR` — Override default case storage folder.
- `VOLT_SWITCH_DIR` — Override virtual switch Unix-socket directory (`~/.volt/switches` by default).
- `VOLT_PASSPHRASE` — Non-interactive passphrase for GPG `--encrypt`, `--decrypt`, and `unseal`.

---

## 🧰 11. Troubleshooting & Safety Checklist

- **`bwrap: Creating new namespace failed`**: The host kernel or an outer container sandbox restricts unprivileged user namespaces (`sysctl kernel.unprivileged_userns_clone=1` or AppArmor `bwrap` profile on Ubuntu 24.04+). Inside containers, use `--backend kvm`.
- **Rootless `nmap -sS` / `nmap -sU` fails (`EPERM`)**: Kernel requires `CAP_NET_RAW` in the owning user namespace. Use `nmap -sT` in rootless mode or see [Capabilities & Networking Guide](capabilities-and-networking.md).
- **KVM VM needs no guest proxy config under `--vm-net proxy` / `sink`**: `VoltVmGateway` handles DHCP (`10.0.2.15`), DNS (`10.0.2.3`), and transparent TCP interception directly at L2/L3. Simply configure guest networking for DHCP.
- **Checking raw artifacts safely**: Run `volt report --format html` or open `reports/<CASE>_stix2.json`; never execute files inside `overlay/upper/` or `evidence/carved/` on your host outside VOLT.
