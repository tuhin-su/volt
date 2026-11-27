use std::path::Path;

use crate::hwgen::HardwareProfile;
use crate::network::ProxyConfig;
use crate::sandbox::mounts::SandboxMounts;

pub struct SandboxLauncher {
    pub case_dir: std::path::PathBuf,
    pub profile: HardwareProfile,
    pub proxy: String,
    pub headless: bool,
    pub ephemeral: bool,
}

impl SandboxLauncher {
    pub fn new(case_dir: &Path, profile: HardwareProfile) -> Self {
        Self {
            case_dir: case_dir.to_path_buf(),
            profile,
            proxy: "none".to_string(),
            headless: false,
            ephemeral: false,
        }
    }

    pub fn with_proxy(mut self, proxy: &str) -> Self {
        self.proxy = proxy.to_string();
        self
    }

    pub fn with_headless(mut self, headless: bool) -> Self {
        self.headless = headless;
        self
    }

    pub fn with_ephemeral(mut self, ephemeral: bool) -> Self {
        self.ephemeral = ephemeral;
        self
    }

    /// Build the bwrap command argument list with universal support for any Linux OS and Desktop Environment
    pub fn build_bwrap_args(
        &self,
        mounts: &SandboxMounts,
        user_command: Option<&str>,
    ) -> Vec<String> {
        self.build_bwrap_args_with_seccomp(mounts, user_command, None)
    }

    /// Build the bwrap command argument list with optional seccomp BPF fd.
    pub fn build_bwrap_args_with_seccomp(
        &self,
        mounts: &SandboxMounts,
        user_command: Option<&str>,
        seccomp_fd: Option<i32>,
    ) -> Vec<String> {
        let mut args: Vec<String> = Vec::new();

        // Ensure sandbox processes terminate if the parent VOLT process dies
        args.push("--die-with-parent".to_string());

        if let Some(fd) = seccomp_fd {
            args.push("--seccomp".to_string());
            args.push(fd.to_string());
        }

        // Retain capabilities if running as root or privileged
        let is_root = nix::unistd::geteuid().is_root();
        let parsed_proxy = ProxyConfig::parse(&self.proxy).ok().flatten();
        let has_proxy = parsed_proxy.is_some();

        if is_root {
            // Drop all capabilities first, then grant only the minimal safe set.
            // Dangerous caps (CAP_SYS_ADMIN, CAP_SYS_PTRACE, CAP_SYS_MODULE, CAP_BPF, etc.) stay dropped.
            args.push("--unshare-pid".to_string());
            args.push("--unshare-ipc".to_string());
            args.push("--unshare-uts".to_string());
            args.push("--unshare-cgroup-try".to_string());
            args.push("--cap-drop".to_string());
            args.push("ALL".to_string());
            for cap in &[
                "cap_net_bind_service",
                "cap_net_raw",
                "cap_net_admin",
                "cap_dac_override",
                "cap_chown",
                "cap_fowner",
                "cap_setuid",
                "cap_setgid",
                "cap_sys_chroot",
            ] {
                args.push("--cap-add".to_string());
                args.push(cap.to_string());
            }
            if has_proxy {
                args.push("--unshare-net".to_string());
            }
        } else {
            // Unprivileged rootless sandbox: unshare all namespaces including user namespace,
            // mapping the user to UID 0 / GID 0 inside the sandbox.
            args.push("--unshare-all".to_string());
            if !has_proxy {
                args.push("--share-net".to_string());
            }
            args.push("--uid".to_string());
            args.push("0".to_string());
            args.push("--gid".to_string());
            args.push("0".to_string());
        }

        // 3. Fake hostname from hardware profile
        args.push("--hostname".to_string());
        args.push(self.profile.hostname.clone());

        // 4. Base filesystem mounts (read-only host tools, libraries, and third-party tools in /opt)
        args.push("--ro-bind".to_string());
        args.push("/usr".to_string());
        args.push("/usr".to_string());

        args.push("--ro-bind-try".to_string());
        args.push("/lib".to_string());
        args.push("/lib".to_string());

        args.push("--ro-bind-try".to_string());
        args.push("/lib64".to_string());
        args.push("/lib64".to_string());

        args.push("--ro-bind-try".to_string());
        args.push("/lib32".to_string());
        args.push("/lib32".to_string());

        // Third-party software directory (Chrome, Brave, VS Code, Burp Suite, etc.)
        args.push("--ro-bind-try".to_string());
        args.push("/opt".to_string());
        args.push("/opt".to_string());

        // Symlinks for merged /bin and /sbin
        args.push("--symlink".to_string());
        args.push("usr/bin".to_string());
        args.push("/bin".to_string());

        args.push("--symlink".to_string());
        args.push("usr/sbin".to_string());
        args.push("/sbin".to_string());

        // Devices, POSIX shared memory, and proc
        args.push("--dev".to_string());
        args.push("/dev".to_string());
        args.push("--proc".to_string());
        args.push("/proc".to_string());

        // POSIX shared memory (/dev/shm) tmpfs — required for X11 MIT-SHM, Wayland wl_shm, and Chromium/Firefox
        args.push("--dir".to_string());
        args.push("/dev/shm".to_string());
        args.push("--tmpfs".to_string());
        args.push("/dev/shm".to_string());

        // GPU Direct Rendering for accelerated graphics across Mesa / Intel / AMD / NVIDIA (omitted in headless mode)
        if !self.headless {
            args.push("--dev-bind-try".to_string());
            args.push("/dev/dri".to_string());
            args.push("/dev/dri".to_string());
        }

        // 5. System configuration mounts in /etc and /var
        args.push("--dir".to_string());
        args.push("/etc".to_string());

        // Universal system configuration directories across all Linux distros
        let mut host_etc_mounts = vec![
            "/etc/fonts",
            "/etc/ssl",
            "/etc/ca-certificates",
            "/etc/pki",
            "/etc/resolv.conf",
            "/etc/localtime",
            "/etc/timezone",
            "/etc/mime.types",
            "/etc/xdg",
            "/etc/alternatives",
            "/etc/nsswitch.conf",
            "/etc/protocols",
            "/etc/services",
            "/etc/ld.so.cache",
            "/etc/ld.so.conf",
            "/etc/ld.so.conf.d",
            "/etc/inputrc",
            "/etc/environment",
        ];
        if !self.headless {
            host_etc_mounts.extend_from_slice(&[
                "/etc/gtk-2.0",
                "/etc/gtk-3.0",
                "/etc/gtk-4.0",
                "/etc/glvnd",
                "/etc/vulkan",
                "/etc/X11",
            ]);
        }
        for path in &host_etc_mounts {
            args.push("--ro-bind-try".to_string());
            args.push(path.to_string());
            args.push(path.to_string());
        }

        // Host Fontconfig cache
        args.push("--ro-bind-try".to_string());
        args.push("/var/cache/fontconfig".to_string());
        args.push("/var/cache/fontconfig".to_string());

        if !self.headless {
            // D-Bus and systemd resolution sockets (disabled in headless security mode)
            args.push("--ro-bind-try".to_string());
            args.push("/run/dbus".to_string());
            args.push("/run/dbus".to_string());

            args.push("--ro-bind-try".to_string());
            args.push("/run/systemd/resolve".to_string());
            args.push("/run/systemd/resolve".to_string());
        }

        // 6. Identity spoofing layers (mounted over /etc, /proc, and /sys)
        let spoof = &mounts.spoof_dir;

        args.push("--ro-bind-try".to_string());
        args.push(spoof.join("etc/hostname").to_string_lossy().to_string());
        args.push("/etc/hostname".to_string());

        args.push("--ro-bind-try".to_string());
        args.push(spoof.join("etc/hosts").to_string_lossy().to_string());
        args.push("/etc/hosts".to_string());

        args.push("--ro-bind-try".to_string());
        args.push(spoof.join("etc/os-release").to_string_lossy().to_string());
        args.push("/etc/os-release".to_string());

        args.push("--ro-bind-try".to_string());
        args.push(spoof.join("etc/passwd").to_string_lossy().to_string());
        args.push("/etc/passwd".to_string());

        args.push("--ro-bind-try".to_string());
        args.push(spoof.join("etc/shadow").to_string_lossy().to_string());
        args.push("/etc/shadow".to_string());

        args.push("--ro-bind-try".to_string());
        args.push(spoof.join("etc/machine-id").to_string_lossy().to_string());
        args.push("/etc/machine-id".to_string());

        // Also spoof /var/lib/dbus/machine-id if present on host
        args.push("--ro-bind-try".to_string());
        args.push(spoof.join("etc/machine-id").to_string_lossy().to_string());
        args.push("/var/lib/dbus/machine-id".to_string());

        args.push("--ro-bind-try".to_string());
        args.push(spoof.join("proc/cpuinfo").to_string_lossy().to_string());
        args.push("/proc/cpuinfo".to_string());

        args.push("--ro-bind-try".to_string());
        args.push(spoof.join("proc/version").to_string_lossy().to_string());
        args.push("/proc/version".to_string());

        // Sysfs DMI spoofing - ensure parent directories exist
        args.push("--dir".to_string());
        args.push("/sys".to_string());
        args.push("--dir".to_string());
        args.push("/sys/class".to_string());
        args.push("--dir".to_string());
        args.push("/sys/class/dmi".to_string());
        args.push("--dir".to_string());
        args.push("/sys/class/dmi/id".to_string());

        args.push("--ro-bind-try".to_string());
        args.push(spoof.join("sys/class/dmi/id").to_string_lossy().to_string());
        args.push("/sys/class/dmi/id".to_string());

        // Also spoof underlying /sys/devices/virtual/dmi/id target path
        args.push("--dir".to_string());
        args.push("/sys/devices".to_string());
        args.push("--dir".to_string());
        args.push("/sys/devices/virtual".to_string());
        args.push("--dir".to_string());
        args.push("/sys/devices/virtual/dmi".to_string());
        args.push("--dir".to_string());
        args.push("/sys/devices/virtual/dmi/id".to_string());
        args.push("--ro-bind-try".to_string());
        args.push(spoof.join("sys/class/dmi/id").to_string_lossy().to_string());
        args.push("/sys/devices/virtual/dmi/id".to_string());

        // 7. Transparent application shims via /volt-shims
        args.push("--dir".to_string());
        args.push("/volt-shims".to_string());
        args.push("--ro-bind".to_string());
        args.push(mounts.shim_bin_dir.to_string_lossy().to_string());
        args.push("/volt-shims".to_string());

        // 8. Writable scratch spaces (tmpfs and case overlay)
        args.push("--tmpfs".to_string());
        args.push("/tmp".to_string());

        args.push("--dir".to_string());
        args.push("/var/tmp".to_string());
        args.push("--tmpfs".to_string());
        args.push("/var/tmp".to_string());

        args.push("--dir".to_string());
        args.push("/run/lock".to_string());
        args.push("--tmpfs".to_string());
        args.push("/run/lock".to_string());

        if !self.headless {
            // Forward host X11 and ICE unix domain sockets into sandbox /tmp
            args.push("--ro-bind-try".to_string());
            args.push("/tmp/.X11-unix".to_string());
            args.push("/tmp/.X11-unix".to_string());

            args.push("--ro-bind-try".to_string());
            args.push("/tmp/.ICE-unix".to_string());
            args.push("/tmp/.ICE-unix".to_string());

            // Forward Wayland / PipeWire / PulseAudio runtime directory if present on host
            if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
                if Path::new(&runtime_dir).exists() {
                    args.push("--ro-bind-try".to_string());
                    args.push(runtime_dir.clone());
                    args.push(runtime_dir);
                }
            }
        }

        if self.ephemeral {
            // RAM-backed /root: nothing persists to host SSD across sessions
            args.push("--tmpfs".to_string());
            args.push("/root".to_string());
        } else {
            let overlay_upper = self.case_dir.join("overlay/upper");
            args.push("--bind".to_string());
            args.push(overlay_upper.to_string_lossy().to_string());
            args.push("/root".to_string());
        }

        // 9. Environment variables
        args.push("--setenv".to_string());
        args.push("USER".to_string());
        args.push("root".to_string());

        args.push("--setenv".to_string());
        args.push("HOME".to_string());
        args.push("/root".to_string());

        args.push("--setenv".to_string());
        args.push("SHELL".to_string());
        args.push("/bin/bash".to_string());

        args.push("--setenv".to_string());
        args.push("PATH".to_string());
        args.push("/volt-shims:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin".to_string());

        let host_term = std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".to_string());
        args.push("--setenv".to_string());
        args.push("TERM".to_string());
        args.push(host_term);

        if self.headless {
            for var in &[
                "DISPLAY",
                "WAYLAND_DISPLAY",
                "XDG_RUNTIME_DIR",
                "PULSE_SERVER",
                "XAUTHORITY",
            ] {
                args.push("--unsetenv".to_string());
                args.push((*var).to_string());
            }
        } else {
            // Forward and auto-detect GUI display variables (X11 & Wayland)
            if let Ok(display) = std::env::var("DISPLAY") {
                args.push("--setenv".to_string());
                args.push("DISPLAY".to_string());
                args.push(display);
            } else if Path::new("/tmp/.X11-unix/X0").exists() {
                args.push("--setenv".to_string());
                args.push("DISPLAY".to_string());
                args.push(":0".to_string());
            }

            if let Ok(wayland_display) = std::env::var("WAYLAND_DISPLAY") {
                args.push("--setenv".to_string());
                args.push("WAYLAND_DISPLAY".to_string());
                args.push(wayland_display);
            } else if let Ok(ref runtime) = std::env::var("XDG_RUNTIME_DIR") {
                if Path::new(runtime).join("wayland-0").exists() {
                    args.push("--setenv".to_string());
                    args.push("WAYLAND_DISPLAY".to_string());
                    args.push("wayland-0".to_string());
                }
            }

            if let Ok(ref runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
                args.push("--setenv".to_string());
                args.push("XDG_RUNTIME_DIR".to_string());
                args.push(runtime_dir.clone());

                // Auto-configure PulseAudio / PipeWire audio server
                let pulse_socket = Path::new(runtime_dir).join("pulse/native");
                if pulse_socket.exists() {
                    args.push("--setenv".to_string());
                    args.push("PULSE_SERVER".to_string());
                    args.push(format!("unix:{}", pulse_socket.display()));
                }
            }

            // Forward Desktop Environment integration variables (GNOME, KDE Plasma, DDE / Deepin, XFCE, Cinnamon, MATE)
            for var in &[
                "XDG_CURRENT_DESKTOP",
                "XDG_SESSION_TYPE",
                "DESKTOP_SESSION",
                "QT_QPA_PLATFORMTHEME",
                "QT_QPA_PLATFORM",
                "GDK_BACKEND",
            ] {
                if let Ok(val) = std::env::var(var) {
                    args.push("--setenv".to_string());
                    args.push(var.to_string());
                    args.push(val);
                }
            }

            let xauth_path = self.case_dir.join("overlay/upper/.Xauthority");
            if xauth_path.exists() {
                args.push("--setenv".to_string());
                args.push("XAUTHORITY".to_string());
                args.push("/root/.Xauthority".to_string());
            }
        }

        // Disable internal nested namespace sandboxing (VOLT outer sandbox provides isolation)
        args.push("--setenv".to_string());
        args.push("MOZ_DISABLE_CONTENT_SANDBOX".to_string());
        args.push("1".to_string());

        args.push("--setenv".to_string());
        args.push("MOZ_DISABLE_SANDBOX".to_string());
        args.push("1".to_string());

        args.push("--setenv".to_string());
        args.push("NO_SANDBOX".to_string());
        args.push("1".to_string());

        args.push("--setenv".to_string());
        args.push("ELECTRON_DISABLE_SANDBOX".to_string());
        args.push("1".to_string());

        args.push("--setenv".to_string());
        args.push("NO_AT_SPI_BUS".to_string());
        args.push("1".to_string());

        // Signal raw socket availability to sandboxed application shims
        args.push("--setenv".to_string());
        args.push("VOLT_RAW_SOCKETS".to_string());
        args.push(if is_root { "1" } else { "0" }.to_string());

        // Unset desktop session manager to prevent ICE non-local connection rejections
        args.push("--unsetenv".to_string());
        args.push("SESSION_MANAGER".to_string());

        // Proxy isolation and Unix-socket bridge configuration (when proxy != none)
        if let Some(ref proxy_cfg) = parsed_proxy {
            // Forward host-side proxy Unix socket directory into isolated sandbox
            args.push("--dir".to_string());
            args.push("/run/volt-proxy".to_string());

            let case_proxy = self.case_dir.join("proxy");
            args.push("--bind-try".to_string());
            args.push(case_proxy.to_string_lossy().to_string());
            args.push("/run/volt-proxy".to_string());

            // Mask host DNS resolver so direct DNS leaks/timeouts cannot occur inside --unshare-net
            args.push("--ro-bind-try".to_string());
            args.push("/dev/null".to_string());
            args.push("/etc/resolv.conf".to_string());

            // Route all proxy-aware applications through the local bridge (127.0.0.1:<local_port>)
            let proxy_url = proxy_cfg.local_proxy_url();
            let local_port = proxy_cfg.local_port().to_string();

            for var in &[
                "ALL_PROXY",
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "FTP_PROXY",
                "all_proxy",
                "http_proxy",
                "https_proxy",
                "ftp_proxy",
                "VOLT_PROXY",
            ] {
                args.push("--setenv".to_string());
                args.push((*var).to_string());
                args.push(proxy_url.clone());
            }

            args.push("--setenv".to_string());
            args.push("NO_PROXY".to_string());
            args.push("localhost,127.0.0.1,::1".to_string());

            args.push("--setenv".to_string());
            args.push("no_proxy".to_string());
            args.push("localhost,127.0.0.1,::1".to_string());

            args.push("--setenv".to_string());
            args.push("VOLT_PROXY_HOST".to_string());
            args.push("127.0.0.1".to_string());

            args.push("--setenv".to_string());
            args.push("VOLT_PROXY_PORT".to_string());
            args.push(local_port);
        }

        args.push("--chdir".to_string());
        args.push("/root".to_string());

        // 10. Command to execute inside sandbox
        if has_proxy {
            args.push("/volt-shims/volt-proxy-entry.sh".to_string());
        }

        if let Some(cmd) = user_command {
            args.push("/bin/sh".to_string());
            args.push("-c".to_string());
            args.push(cmd.to_string());
        } else {
            // Proper interactive shell with rcfile and job control
            args.push("/bin/bash".to_string());
            args.push("--rcfile".to_string());
            args.push("/root/.bashrc".to_string());
            args.push("-i".to_string());
        }

        args
    }
}
