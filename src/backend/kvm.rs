use anyhow::{bail, Context, Result};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::hwgen::HardwareProfile;
use crate::network::switch::switch_socket_path;
use crate::network::ProxyConfig;
use crate::utils::timestamps::now_filename_safe;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum VmNetSpec {
    /// Completely air-gapped (-nic none)
    None,
    /// Standard SLIRP NAT (-netdev user)
    User,
    /// Restricted user-mode network (-netdev user,restrict=on) forwarding only via host proxy
    Proxy,
    /// Built-in INetSim-style offline FakeNet sink redirecting ports 80/443/53/21/25/8080 -> host FakeNet
    Sink,
    /// VOLT userspace L2 virtual Ethernet switch (-netdev stream over Unix socket)
    Switch(String),
    /// Host Linux bridge (-netdev bridge,br=<name>,helper=/usr/lib/qemu/qemu-bridge-helper)
    Bridge(String),
    /// Pre-created Linux TAP interface (-netdev tap,ifname=<name>,script=no,downscript=no)
    Tap(String),
}

impl VmNetSpec {
    pub fn parse(input: &str) -> Result<Self> {
        let s = input.trim();
        let lower = s.to_lowercase();
        if lower.is_empty() || lower == "none" || lower == "airgap" {
            Ok(Self::None)
        } else if lower == "user" || lower == "nat" || lower == "slirp" {
            Ok(Self::User)
        } else if lower == "proxy" {
            Ok(Self::Proxy)
        } else if lower == "sink" || lower == "fakenet" || lower == "inetsim" {
            Ok(Self::Sink)
        } else if lower == "switch" {
            Ok(Self::Switch("default".to_string()))
        } else if let Some(name) = s.strip_prefix("switch:") {
            if name.trim().is_empty() {
                bail!("Invalid switch spec '{}': expected switch:<name>", s);
            }
            Ok(Self::Switch(name.trim().to_string()))
        } else if let Some(br) = s.strip_prefix("br:").or_else(|| s.strip_prefix("bridge:")) {
            if br.trim().is_empty() {
                bail!("Invalid bridge spec '{}': expected br:<bridge_name>", s);
            }
            Ok(Self::Bridge(br.trim().to_string()))
        } else if let Some(tap) = s.strip_prefix("tap:") {
            if tap.trim().is_empty() {
                bail!("Invalid tap spec '{}': expected tap:<iface>", s);
            }
            Ok(Self::Tap(tap.trim().to_string()))
        } else {
            bail!(
                "Invalid --vm-net '{}'. Expected: none | user | proxy | switch[:name] | br:<bridge> | tap:<iface>",
                input
            );
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct KvmOptions {
    #[serde(default = "default_vcpus")]
    pub vcpus: u32,
    #[serde(default = "default_ram")]
    pub ram: String,
    pub disk_size: Option<String>,
    #[serde(default = "default_display")]
    pub display: String,
    pub kernel: Option<String>,
    pub initrd: Option<String>,
    pub append: Option<String>,
    #[serde(default)]
    pub snapshot: bool,
    #[serde(default)]
    pub net_specs: Vec<String>,
    #[serde(default)]
    pub cloud_init: bool,
    pub ssh_port: Option<u16>,
    /// None = auto (/dev/kvm -> kvm else tcg), Some("kvm") / Some("tcg")
    pub accel: Option<String>,
    #[serde(default = "default_arch")]
    pub arch: String,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

fn default_vcpus() -> u32 {
    2
}
fn default_ram() -> String {
    "2048M".to_string()
}
fn default_display() -> String {
    "none".to_string()
}
fn default_arch() -> String {
    "x86_64".to_string()
}

impl Default for KvmOptions {
    fn default() -> Self {
        Self {
            vcpus: default_vcpus(),
            ram: default_ram(),
            disk_size: None,
            display: default_display(),
            kernel: None,
            initrd: None,
            append: None,
            snapshot: false,
            net_specs: Vec::new(),
            cloud_init: false,
            ssh_port: None,
            accel: None,
            arch: default_arch(),
            timeout_secs: None,
        }
    }
}

pub struct KvmLauncher {
    pub case_name: String,
    pub case_dir: PathBuf,
    pub profile: HardwareProfile,
    pub proxy: String,
    pub image: Option<PathBuf>,
    pub options: KvmOptions,
}

impl KvmLauncher {
    pub fn new(
        case_name: &str,
        case_dir: &Path,
        profile: HardwareProfile,
        image: Option<PathBuf>,
        options: KvmOptions,
    ) -> Self {
        Self {
            case_name: case_name.to_string(),
            case_dir: case_dir.to_path_buf(),
            profile,
            proxy: "none".to_string(),
            image,
            options,
        }
    }

    pub fn with_proxy(mut self, proxy: &str) -> Self {
        self.proxy = proxy.to_string();
        self
    }

    pub fn qmp_socket_path(&self) -> PathBuf {
        self.case_dir.join("vm/qmp.sock")
    }

    pub fn overlay_qcow2_path(&self) -> PathBuf {
        self.case_dir.join("vm/overlay.qcow2")
    }

    pub fn cloud_init_iso_path(&self) -> PathBuf {
        self.case_dir.join("vm/seed.iso")
    }

    /// Resolve effective network specs (defaulting to Proxy when --proxy is active, else User).
    pub fn resolved_net_specs(&self) -> Result<Vec<VmNetSpec>> {
        if !self.options.net_specs.is_empty() {
            return self
                .options
                .net_specs
                .iter()
                .map(|s| VmNetSpec::parse(s))
                .collect();
        }
        let has_proxy = ProxyConfig::parse(&self.proxy).ok().flatten().is_some();
        if has_proxy {
            Ok(vec![VmNetSpec::Proxy])
        } else {
            Ok(vec![VmNetSpec::User])
        }
    }

    /// Prepare per-case QCOW2 copy-on-write overlay, optional decompression of `.xz` VM images,
    /// optional disk resize, and optional Cloud-Init seed ISO.
    pub fn prepare_disk_and_cloud_init(&self) -> Result<(Option<PathBuf>, Option<PathBuf>, Option<PathBuf>)> {
        let vm_dir = self.case_dir.join("vm");
        fs::create_dir_all(&vm_dir)?;
        fs::create_dir_all(self.case_dir.join("pcaps"))?;

        let mut disk_path: Option<PathBuf> = None;
        let mut cdrom_iso: Option<PathBuf> = None;

        if let Some(ref img_raw) = self.image {
            let base = resolve_vm_image_decompressed(img_raw)?;
            let ext = base
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_lowercase();

            if ext == "iso" {
                cdrom_iso = Some(base);
                let scratch = self.overlay_qcow2_path();
                if !scratch.exists() {
                    let sz = self.options.disk_size.as_deref().unwrap_or("20G");
                    let out = Command::new("qemu-img")
                        .args(["create", "-f", "qcow2"])
                        .arg(&scratch)
                        .arg(sz)
                        .output()
                        .context("Failed to execute 'qemu-img create'")?;
                    if !out.status.success() {
                        bail!(
                            "qemu-img create failed: {}",
                            String::from_utf8_lossy(&out.stderr).trim()
                        );
                    }
                }
                disk_path = Some(scratch);
            } else {
                let overlay = self.overlay_qcow2_path();
                if !overlay.exists() {
                    let abs_base = fs::canonicalize(&base).unwrap_or(base.clone());
                    let fmt = detect_image_format(&abs_base).unwrap_or_else(|| "qcow2".to_string());
                    let out = Command::new("qemu-img")
                        .args(["create", "-f", "qcow2", "-b"])
                        .arg(&abs_base)
                        .args(["-F", &fmt])
                        .arg(&overlay)
                        .output()
                        .context("Failed to execute 'qemu-img create' overlay")?;
                    if !out.status.success() {
                        bail!(
                            "qemu-img create overlay failed: {}",
                            String::from_utf8_lossy(&out.stderr).trim()
                        );
                    }
                    if let Some(ref resize_sz) = self.options.disk_size {
                        let r = Command::new("qemu-img")
                            .arg("resize")
                            .arg(&overlay)
                            .arg(resize_sz)
                            .output()?;
                        if !r.status.success() {
                            bail!(
                                "qemu-img resize failed: {}",
                                String::from_utf8_lossy(&r.stderr).trim()
                            );
                        }
                    }
                }
                disk_path = Some(overlay);
            }
        }

        let seed_iso = if self.options.cloud_init {
            let iso = self.generate_cloud_init_iso()?;
            Some(iso)
        } else {
            None
        };

        // Ensure transfer share folder exists for virtio-9p guest exchange
        fs::create_dir_all(self.case_dir.join("transfer"))?;

        // Write lightweight stdin/stdout <-> Unix forwarder for QEMU guestfwd (proxy & FakeNet sink)
        let fwd_script = self.guestfwd_script_path();
        let proxy_sock = self.case_dir.join("proxy/proxy.sock");
        let py = format!(
            "#!/usr/bin/env python3\nimport os, selectors, socket, sys\ntarget = sys.argv[1] if len(sys.argv) > 1 else {:?}\ns = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\ns.connect(target)\ns.setblocking(False)\nos.set_blocking(0, False)\nsel = selectors.DefaultSelector()\nsel.register(0, selectors.EVENT_READ)\nsel.register(s, selectors.EVENT_READ)\nwhile True:\n    for k, _ in sel.select():\n        if k.fileobj == 0:\n            d = os.read(0, 65536)\n            if not d: sys.exit(0)\n            s.sendall(d)\n        else:\n            d = s.recv(65536)\n            if not d: sys.exit(0)\n            os.write(1, d)\n",
            proxy_sock.to_string_lossy().to_string()
        );
        let _ = fs::write(&fwd_script, py);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&fwd_script, fs::Permissions::from_mode(0o755));
        }

        Ok((disk_path, cdrom_iso, seed_iso))
    }

    pub fn transfer_dir(&self) -> PathBuf {
        self.case_dir.join("transfer")
    }

    pub fn guestfwd_script_path(&self) -> PathBuf {
        self.case_dir.join("vm/volt_guestfwd.py")
    }

    fn generate_cloud_init_iso(&self) -> Result<PathBuf> {
        let ci_dir = self.case_dir.join("vm/cloud-init");
        fs::create_dir_all(&ci_dir)?;

        let meta_data = format!(
            "instance-id: {}\nlocal-hostname: {}\n",
            self.case_name, self.profile.hostname
        );
        fs::write(ci_dir.join("meta-data"), meta_data)?;

        let mut pub_key = String::new();
        if let Ok(home) = std::env::var("HOME") {
            for cand in &[".ssh/id_ed25519.pub", ".ssh/id_rsa.pub"] {
                let p = PathBuf::from(&home).join(cand);
                if let Ok(k) = fs::read_to_string(p) {
                    pub_key = k.trim().to_string();
                    break;
                }
            }
        }

        let mut user_data = format!(
            "#cloud-config\nhostname: {}\nmanage_etc_hosts: true\ndisable_root: false\nssh_pwauth: true\n",
            self.profile.hostname
        );
        if !pub_key.is_empty() {
            user_data.push_str(&format!("ssh_authorized_keys:\n  - {}\n", pub_key));
        }
        if let Some(proxy_cfg) = ProxyConfig::parse(&self.proxy).ok().flatten() {
            let guest_proxy_url = format!("{}://10.0.2.250:{}", proxy_cfg.scheme, proxy_cfg.local_port());
            user_data.push_str(&format!(
                "write_files:\n  - path: /etc/profile.d/volt-proxy.sh\n    permissions: '0644'\n    content: |\n      export ALL_PROXY={url}\n      export HTTP_PROXY={url}\n      export HTTPS_PROXY={url}\n      export all_proxy={url}\n      export http_proxy={url}\n      export https_proxy={url}\n",
                url = guest_proxy_url
            ));
        }
        fs::write(ci_dir.join("user-data"), user_data)?;

        let iso_path = self.cloud_init_iso_path();
        let status = Command::new("genisoimage")
            .args(["-output"])
            .arg(&iso_path)
            .args(["-volid", "cidata", "-joliet", "-rock"])
            .arg(ci_dir.join("user-data"))
            .arg(ci_dir.join("meta-data"))
            .output()
            .context("Failed to execute 'genisoimage' for cloud-init seed ISO")?;

        if !status.status.success() {
            bail!(
                "genisoimage failed: {}",
                String::from_utf8_lossy(&status.stderr).trim()
            );
        }

        Ok(iso_path)
    }

    /// Build complete `qemu-system-<arch>` argument vector (starting with QEMU binary name).
    pub fn build_qemu_args(
        &self,
        disk_path: Option<&Path>,
        cdrom_iso: Option<&Path>,
        seed_iso: Option<&Path>,
    ) -> Result<Vec<String>> {
        let qemu_bin = match self.options.arch.as_str() {
            "aarch64" | "arm64" => "qemu-system-aarch64",
            _ => "qemu-system-x86_64",
        };
        let mut args = vec![qemu_bin.to_string()];

        // Acceleration: KVM if /dev/kvm accessible and not disabled, else TCG
        let use_kvm = match self.options.accel.as_deref() {
            Some("kvm") => true,
            Some("tcg") => false,
            _ => Path::new("/dev/kvm").exists(),
        };
        if use_kvm && qemu_bin == "qemu-system-x86_64" {
            args.push("-enable-kvm".to_string());
            args.push("-cpu".to_string());
            // Hide KVM CPUID hypervisor leaf & bit 31 to resist VM evasion
            args.push("host,kvm=off,-hypervisor".to_string());
        } else {
            args.push("-accel".to_string());
            args.push("tcg".to_string());
        }

        args.push("-smp".to_string());
        args.push(self.options.vcpus.to_string());
        args.push("-m".to_string());
        args.push(self.options.ram.clone());

        // Hardware Identity Spoofing at Firmware/SMBIOS layer (Types 0, 1, 2, 3)
        if qemu_bin == "qemu-system-x86_64" {
            args.push("-smbios".to_string());
            args.push(format!(
                "type=0,vendor={},version={},date={}",
                sanitize_smbios(&self.profile.bios_vendor),
                sanitize_smbios(&self.profile.bios_version),
                sanitize_smbios(&self.profile.bios_date)
            ));
            args.push("-smbios".to_string());
            args.push(format!(
                "type=1,manufacturer={},product={},version={},serial={},uuid={}",
                sanitize_smbios(&self.profile.board_vendor),
                sanitize_smbios(&self.profile.product_name),
                sanitize_smbios(&self.profile.product_version),
                sanitize_smbios(&self.profile.product_serial),
                self.profile.product_uuid
            ));
            args.push("-smbios".to_string());
            args.push(format!(
                "type=2,manufacturer={},product={},version={},serial={}",
                sanitize_smbios(&self.profile.board_vendor),
                sanitize_smbios(&self.profile.board_name),
                sanitize_smbios(&self.profile.board_version),
                sanitize_smbios(&self.profile.board_serial)
            ));
            args.push("-smbios".to_string());
            args.push(format!(
                "type=3,manufacturer={},serial={}",
                sanitize_smbios(&self.profile.board_vendor),
                sanitize_smbios(&self.profile.product_serial)
            ));
        }

        // Virtio-9p shared transfer directory (`mount -t 9p -o trans=virtio volt_transfer /mnt/volt`)
        let transfer_dir = self.transfer_dir();
        if transfer_dir.exists() {
            args.push("-fsdev".to_string());
            args.push(format!(
                "local,id=voltfs0,path={},security_model=none",
                transfer_dir.display()
            ));
            args.push("-device".to_string());
            args.push("virtio-9p-pci,fsdev=voltfs0,mount_tag=volt_transfer".to_string());
        }

        // Disk / ISO / Direct Kernel
        if let Some(disk) = disk_path {
            args.push("-drive".to_string());
            args.push(format!("file={},if=virtio,format=qcow2", disk.display()));
        }
        if let Some(iso) = cdrom_iso {
            args.push("-cdrom".to_string());
            args.push(iso.to_string_lossy().to_string());
            args.push("-boot".to_string());
            args.push("d".to_string());
        }
        if let Some(seed) = seed_iso {
            args.push("-drive".to_string());
            args.push(format!("file={},media=cdrom,readonly=on", seed.display()));
        }
        if self.options.snapshot {
            args.push("-snapshot".to_string());
        }
        if let Some(ref kernel) = self.options.kernel {
            args.push("-kernel".to_string());
            args.push(kernel.clone());
            if let Some(ref initrd) = self.options.initrd {
                args.push("-initrd".to_string());
                args.push(initrd.clone());
            }
            let append_line = self
                .options
                .append
                .as_deref()
                .unwrap_or("console=ttyS0 nokaslr quiet");
            args.push("-append".to_string());
            args.push(append_line.to_string());
        }

        // Display / Serial Console
        match self.options.display.to_lowercase().as_str() {
            "gtk" => {
                args.push("-display".to_string());
                args.push("gtk".to_string());
                args.push("-vga".to_string());
                args.push("virtio".to_string());
            }
            "vnc" => {
                args.push("-vnc".to_string());
                args.push("127.0.0.1:0".to_string());
                args.push("-vga".to_string());
                args.push("virtio".to_string());
            }
            "spice" => {
                args.push("-spice".to_string());
                args.push("port=5930,addr=127.0.0.1,disable-ticketing=on".to_string());
                args.push("-vga".to_string());
                args.push("qxl".to_string());
            }
            _ => {
                // Headless serial console piped directly into VOLT PtyRecorder + headless virtio GPU so QMP screendump works
                args.push("-display".to_string());
                args.push("none".to_string());
                args.push("-serial".to_string());
                args.push("mon:stdio".to_string());
                args.push("-vga".to_string());
                args.push("virtio".to_string());
            }
        }

        // QMP control socket for guest screendump + graceful ACPI powerdown
        let qmp_sock = self.qmp_socket_path();
        args.push("-qmp".to_string());
        args.push(format!("unix:{},server,nowait", qmp_sock.display()));

        // Multi-NIC Network Specs (airgap | user | proxy | switch:<name> | br:<bridge> | tap:<if>)
        let specs = self.resolved_net_specs()?;
        if specs.iter().all(|s| matches!(s, VmNetSpec::None)) {
            args.push("-nic".to_string());
            args.push("none".to_string());
        } else {
            for (idx, spec) in specs.iter().enumerate() {
                if matches!(spec, VmNetSpec::None) {
                    continue;
                }
                let net_id = format!("net{}", idx);
                let mac = derive_indexed_mac(&self.profile.mac_address, idx);
                let pcap_file = self.case_dir.join(format!("pcaps/vm_{}.pcap", net_id));

                match spec {
                    VmNetSpec::None => {}
                    VmNetSpec::User => {
                        let mut netdev = format!("user,id={}", net_id);
                        if idx == 0 {
                            if let Some(ssh_p) = self.options.ssh_port {
                                netdev.push_str(&format!(",hostfwd=tcp:127.0.0.1:{}-:22", ssh_p));
                            }
                        }
                        args.push("-netdev".to_string());
                        args.push(netdev);
                    }
                    VmNetSpec::Proxy => {
                        // Hypervisor-enforced isolation: restrict=on blocks guest from touching host LAN/internet
                        let mut netdev = format!("user,id={},restrict=on", net_id);
                        if let Some(proxy_cfg) = ProxyConfig::parse(&self.proxy).ok().flatten() {
                            netdev.push_str(&format!(
                                ",guestfwd=tcp:10.0.2.250:{}-cmd:{}",
                                proxy_cfg.local_port(),
                                self.guestfwd_script_path().display()
                            ));
                        }
                        if idx == 0 {
                            if let Some(ssh_p) = self.options.ssh_port {
                                netdev.push_str(&format!(",hostfwd=tcp:127.0.0.1:{}-:22", ssh_p));
                            }
                        }
                        args.push("-netdev".to_string());
                        args.push(netdev);
                    }
                    VmNetSpec::Sink => {
                        // INetSim-style offline FakeNet sink: redirect common C2 ports -> fakenet.sock
                        let fakenet_sock = self.case_dir.join("proxy/fakenet.sock");
                        let fwd = self.guestfwd_script_path();
                        let mut netdev = format!("user,id={},restrict=on", net_id);
                        for port in &[53u16, 80, 443, 8080, 21, 25] {
                            netdev.push_str(&format!(
                                ",guestfwd=tcp:10.0.2.250:{}-cmd:{} {}",
                                port,
                                fwd.display(),
                                fakenet_sock.display()
                            ));
                        }
                        args.push("-netdev".to_string());
                        args.push(netdev);
                    }
                    VmNetSpec::Switch(name) => {
                        let sock = switch_socket_path(name)?;
                        args.push("-netdev".to_string());
                        args.push(format!(
                            "stream,id={},addr.type=unix,addr.path={}",
                            net_id,
                            sock.display()
                        ));
                    }
                    VmNetSpec::Bridge(br_name) => {
                        let helper = find_qemu_bridge_helper()
                            .unwrap_or_else(|| "/usr/lib/qemu/qemu-bridge-helper".to_string());
                        args.push("-netdev".to_string());
                        args.push(format!(
                            "bridge,id={},br={},helper={}",
                            net_id, br_name, helper
                        ));
                    }
                    VmNetSpec::Tap(ifname) => {
                        args.push("-netdev".to_string());
                        args.push(format!(
                            "tap,id={},ifname={},script=no,downscript=no",
                            net_id, ifname
                        ));
                    }
                }

                args.push("-device".to_string());
                args.push(format!("virtio-net-pci,netdev={},mac={}", net_id, mac));

                // Built-in zero-root hypervisor Ethernet packet capture per NIC
                args.push("-object".to_string());
                args.push(format!(
                    "filter-dump,id=voltcap{},netdev={},file={}",
                    idx,
                    net_id,
                    pcap_file.display()
                ));
            }
        }

        Ok(args)
    }

    /// Capture guest framebuffer via QMP `screendump` and convert raw PPM -> lossless PNG.
    pub fn qmp_screendump(case_dir: &Path, label: Option<&str>) -> Result<PathBuf> {
        let qmp_sock = case_dir.join("vm/qmp.sock");
        if !qmp_sock.exists() {
            bail!("QMP socket not found at {}", qmp_sock.display());
        }
        let ts = now_filename_safe();
        let tag = label.unwrap_or("vm");
        let ppm_path = case_dir.join(format!("screenshots/{}_{}.ppm", ts, tag));
        let png_path = case_dir.join(format!("screenshots/{}_{}.png", ts, tag));
        if let Some(parent) = ppm_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let mut stream = UnixStream::connect(&qmp_sock)?;
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut greeting = String::new();
        let _ = reader.read_line(&mut greeting);

        stream.write_all(b"{\"execute\":\"qmp_capabilities\"}\n")?;
        let mut cap_resp = String::new();
        let _ = reader.read_line(&mut cap_resp);

        let cmd = format!(
            "{{\"execute\":\"screendump\",\"arguments\":{{\"filename\":\"{}\"}}}}\n",
            ppm_path.display()
        );
        stream.write_all(cmd.as_bytes())?;
        let mut dump_resp = String::new();
        let _ = reader.read_line(&mut dump_resp);

        if ppm_path.exists() {
            if ppm_to_png(&ppm_path, &png_path).is_ok() {
                let _ = fs::remove_file(&ppm_path);
                return Ok(png_path);
            }
        }
        Ok(ppm_path)
    }

    /// Dump full guest physical RAM into an ELF core file via QMP `dump-guest-memory`
    /// (compatible with Volatility3 / `strings` / YARA memory analysis).
    pub fn qmp_memdump(case_dir: &Path, label: Option<&str>) -> Result<PathBuf> {
        let qmp_sock = case_dir.join("vm/qmp.sock");
        if !qmp_sock.exists() {
            bail!("QMP socket not found at {} (is the VM running?)", qmp_sock.display());
        }
        let ts = now_filename_safe();
        let tag = label.unwrap_or("ram");
        let out_path = case_dir.join(format!("evidence/memdump_{}_{}.elf", ts, tag));
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let mut stream = UnixStream::connect(&qmp_sock)?;
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut greeting = String::new();
        let _ = reader.read_line(&mut greeting);

        stream.write_all(b"{\"execute\":\"qmp_capabilities\"}\n")?;
        let mut cap_resp = String::new();
        let _ = reader.read_line(&mut cap_resp);

        let cmd = format!(
            "{{\"execute\":\"dump-guest-memory\",\"arguments\":{{\"paging\":false,\"protocol\":\"file:{}\"}}}}\n",
            out_path.display()
        );
        stream.write_all(cmd.as_bytes())?;
        let mut resp = String::new();
        let _ = reader.read_line(&mut resp);
        if resp.contains("\"error\"") {
            bail!("QMP dump-guest-memory failed: {}", resp.trim());
        }
        Ok(out_path)
    }

    /// Send graceful ACPI powerdown over QMP.
    pub fn qmp_powerdown(case_dir: &Path) -> Result<()> {
        let qmp_sock = case_dir.join("vm/qmp.sock");
        if !qmp_sock.exists() {
            return Ok(());
        }
        let mut stream = UnixStream::connect(&qmp_sock)?;
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut greeting = String::new();
        let _ = reader.read_line(&mut greeting);
        stream.write_all(b"{\"execute\":\"qmp_capabilities\"}\n")?;
        let mut cap_resp = String::new();
        let _ = reader.read_line(&mut cap_resp);
        stream.write_all(b"{\"execute\":\"system_powerdown\"}\n")?;
        Ok(())
    }
}

/// Manages `qemu-img snapshot` create/restore/list on the case's `overlay.qcow2`.
pub fn manage_vm_snapshot(case_dir: &Path, action: &str, tag: Option<&str>) -> Result<String> {
    let overlay = case_dir.join("vm/overlay.qcow2");
    if !overlay.exists() {
        bail!("VM overlay disk not found at {}", overlay.display());
    }
    let out = match action {
        "list" => Command::new("qemu-img")
            .args(["snapshot", "-l"])
            .arg(&overlay)
            .output()?,
        "create" => {
            let t = tag.context("Snapshot tag name required for 'create'")?;
            Command::new("qemu-img")
                .args(["snapshot", "-c", t])
                .arg(&overlay)
                .output()?
        }
        "restore" => {
            let t = tag.context("Snapshot tag name required for 'restore'")?;
            Command::new("qemu-img")
                .args(["snapshot", "-a", t])
                .arg(&overlay)
                .output()?
        }
        other => bail!("Unknown snapshot action '{}' (expected list | create | restore)", other),
    };
    if !out.status.success() {
        bail!(
            "qemu-img snapshot {} failed: {}",
            action,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn sanitize_smbios(s: &str) -> String {
    s.replace(',', " ")
}

fn derive_indexed_mac(base_mac: &str, index: usize) -> String {
    if index == 0 {
        return base_mac.to_string();
    }
    let parts: Vec<&str> = base_mac.split(':').collect();
    if parts.len() == 6 {
        if let Ok(last) = u8::from_str_radix(parts[5], 16) {
            return format!(
                "{}:{}:{}:{}:{}:{:02x}",
                parts[0],
                parts[1],
                parts[2],
                parts[3],
                parts[4],
                last.wrapping_add(index as u8)
            );
        }
    }
    base_mac.to_string()
}

fn find_qemu_bridge_helper() -> Option<String> {
    for cand in &[
        "/usr/lib/qemu/qemu-bridge-helper",
        "/usr/libexec/qemu-bridge-helper",
    ] {
        if Path::new(cand).exists() {
            return Some((*cand).to_string());
        }
    }
    None
}

fn detect_image_format(path: &Path) -> Option<String> {
    let out = Command::new("qemu-img")
        .args(["info", "--output=json"])
        .arg(path)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    val.get("format")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

fn resolve_vm_image_decompressed(image: &Path) -> Result<PathBuf> {
    if !image.exists() {
        bail!("VM image not found: {}", image.display());
    }
    let lower = image.to_string_lossy().to_lowercase();
    if !lower.ends_with(".xz") {
        return Ok(image.to_path_buf());
    }

    let cache_dir = if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home).join(".cache/volt/images")
    } else {
        PathBuf::from("/tmp/volt-image-cache")
    };
    fs::create_dir_all(&cache_dir)?;

    let stem = image
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("vm-image.qcow2");
    let cached = cache_dir.join(stem);
    if cached.exists() {
        return Ok(cached);
    }

    tracing::info!("Decompressing VM image {} -> {}...", image.display(), cached.display());
    let xz_out = Command::new("xz")
        .args(["-dc"])
        .arg(image)
        .stdout(fs::File::create(&cached)?)
        .status()
        .context("Failed to execute 'xz -dc'")?;
    if !xz_out.success() {
        let _ = fs::remove_file(&cached);
        bail!("Failed to decompress '{}'", image.display());
    }
    Ok(cached)
}

/// Convert QEMU QMP binary P6 PPM screenshot into standard lossless PNG (pure Rust, zero external libs).
fn ppm_to_png(ppm_path: &Path, png_path: &Path) -> Result<()> {
    let raw = fs::read(ppm_path)?;
    if !raw.starts_with(b"P6") {
        bail!("Not a binary P6 PPM");
    }
    let mut pos = 2usize;
    let mut header_tokens = Vec::with_capacity(3);
    while header_tokens.len() < 3 && pos < raw.len() {
        while pos < raw.len() && raw[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos < raw.len() && raw[pos] == b'#' {
            while pos < raw.len() && raw[pos] != b'\n' {
                pos += 1;
            }
            continue;
        }
        let start = pos;
        while pos < raw.len() && !raw[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if start < pos {
            header_tokens.push(std::str::from_utf8(&raw[start..pos])?.parse::<u32>()?);
        }
    }
    if header_tokens.len() < 3 || pos >= raw.len() {
        bail!("Invalid PPM header");
    }
    let width = header_tokens[0];
    let height = header_tokens[1];
    pos += 1; // single whitespace separator before binary RGB data
    let pixels = &raw[pos..];
    let expected = (width as usize) * (height as usize) * 3;
    if pixels.len() < expected {
        bail!("Truncated PPM pixel payload");
    }

    // Build uncompressed PNG scanlines (filter byte 0 + RGB row)
    let row_bytes = (width as usize) * 3;
    let mut scanlines = Vec::with_capacity((row_bytes + 1) * (height as usize));
    for y in 0..(height as usize) {
        scanlines.push(0u8);
        let row_start = y * row_bytes;
        scanlines.extend_from_slice(&pixels[row_start..row_start + row_bytes]);
    }

    // Wrap scanlines in zlib stored DEFLATE stream (RFC 1950 + RFC 1951)
    let mut zlib = Vec::with_capacity(scanlines.len() + 64);
    zlib.push(0x78); // CMF: deflate, 32K window
    zlib.push(0x01); // FCHECK
    for (idx, chunk) in scanlines.chunks(65535).enumerate() {
        let is_last = (idx + 1) * 65535 >= scanlines.len();
        zlib.push(if is_last { 0x01 } else { 0x00 });
        let len = chunk.len() as u16;
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&(!len).to_le_bytes());
        zlib.extend_from_slice(chunk);
    }
    zlib.extend_from_slice(&adler32(&scanlines).to_be_bytes());

    let mut png = Vec::with_capacity(zlib.len() + 128);
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(2); // color type 2 = RGB
    ihdr.push(0); // compression
    ihdr.push(0); // filter
    ihdr.push(0); // interlace
    write_png_chunk(&mut png, b"IHDR", &ihdr);
    write_png_chunk(&mut png, b"IDAT", &zlib);
    write_png_chunk(&mut png, b"IEND", &[]);

    fs::write(png_path, png)?;
    Ok(())
}

fn write_png_chunk(out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(data);
    let mut crc_in = Vec::with_capacity(4 + data.len());
    crc_in.extend_from_slice(tag);
    crc_in.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_in).to_be_bytes());
}

fn adler32(data: &[u8]) -> u32 {
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + byte as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}
