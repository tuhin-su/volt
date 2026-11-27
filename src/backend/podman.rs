use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::hwgen::HardwareProfile;
use crate::network::ProxyConfig;
use crate::sandbox::mounts::SandboxMounts;

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct PodmanOptions {
    #[serde(default)]
    pub cdi_devices: Vec<String>,
    #[serde(default)]
    pub cdi_dirs: Vec<String>,
    #[serde(default)]
    pub headless: bool,
    #[serde(default)]
    pub ephemeral: bool,
    pub memory: Option<String>,
    pub cpus: Option<String>,
    pub pids_limit: Option<u32>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PodmanImageSource {
    Registry(String),
    XzArchive(PathBuf),
    TarArchive(PathBuf),
}

impl PodmanImageSource {
    pub fn parse(image_spec: &str) -> Result<Self> {
        let trimmed = image_spec.trim();
        if trimmed.is_empty() {
            bail!("Podman backend requires --image <registry/image:tag | path/to/image.tar.xz>");
        }
        let lower = trimmed.to_lowercase();
        let path = PathBuf::from(trimmed);
        if lower.ends_with(".tar.xz") || lower.ends_with(".txz") || lower.ends_with(".xz") {
            Ok(Self::XzArchive(path))
        } else if lower.ends_with(".tar")
            || lower.ends_with(".tar.gz")
            || lower.ends_with(".tgz")
            || lower.ends_with(".oci")
        {
            Ok(Self::TarArchive(path))
        } else {
            Ok(Self::Registry(trimmed.to_string()))
        }
    }
}

/// Discovers CDI specs in standard and user-specified directories (`/etc/cdi`, `/var/run/cdi`, etc.).
pub fn list_available_cdi_specs(extra_dirs: &[String]) -> Vec<PathBuf> {
    let mut dirs = vec![
        PathBuf::from("/etc/cdi"),
        PathBuf::from("/var/run/cdi"),
    ];
    for d in extra_dirs {
        let p = PathBuf::from(d);
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    let mut found = Vec::new();
    for dir in dirs {
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
                    if matches!(ext, "yaml" | "yml" | "json") {
                        found.push(p);
                    }
                }
            }
        }
    }
    found
}

/// Validate requested CDI devices (e.g. `nvidia.com/gpu=all`) against installed CDI specs.
pub fn validate_cdi_devices(devices: &[String], extra_dirs: &[String]) -> Result<()> {
    if devices.is_empty() {
        return Ok(());
    }
    let specs = list_available_cdi_specs(extra_dirs);
    if specs.is_empty() {
        bail!("CDI device(s) {:?} requested, but no CDI spec files found in /etc/cdi or /var/run/cdi", devices);
    }
    let mut combined = String::new();
    for sp in &specs {
        if let Ok(txt) = fs::read_to_string(sp) {
            combined.push_str(&txt);
            combined.push('\n');
        }
    }
    for dev in devices {
        // CDI format: vendor.com/class=name
        let kind_part = dev.split('=').next().unwrap_or(dev);
        if !combined.contains(kind_part) {
            bail!(
                "Requested CDI device '{}' (kind '{}') was not found in available CDI specs: {:?}",
                dev,
                kind_part,
                specs
            );
        }
    }
    Ok(())
}

/// Inspect a `.xz` compressed archive without unpacking it fully to disk:
/// returns `true` if it contains `manifest.json` or `oci-layout` (an OCI/Docker `save` archive),
/// or `false` if it is a raw Linux rootfs tarball (handled via `podman import`).
pub fn is_xz_oci_save_archive(path: &Path) -> Result<bool> {
    if !path.exists() {
        bail!("Image archive not found: {}", path.display());
    }
    let xz_child = Command::new("xz")
        .args(["-dc"])
        .arg(path)
        .stdout(Stdio::piped())
        .spawn()
        .with_context(|| format!("Failed to launch 'xz -dc {}'", path.display()))?;

    let tar_out = Command::new("tar")
        .arg("-tf")
        .arg("-")
        .stdin(xz_child.stdout.context("Missing xz stdout pipe")?)
        .output()
        .context("Failed to inspect archive entries via 'tar -tf -'")?;

    if !tar_out.status.success() {
        bail!(
            "Failed to inspect xz archive '{}': {}",
            path.display(),
            String::from_utf8_lossy(&tar_out.stderr).trim()
        );
    }

    let listing = String::from_utf8_lossy(&tar_out.stdout);
    let is_oci = listing.lines().any(|line| {
        let trimmed = line.trim().trim_start_matches("./");
        trimmed == "manifest.json" || trimmed == "oci-layout" || trimmed == "index.json"
    });
    Ok(is_oci)
}

/// Resolve `--image` into a runnable Podman image tag/ID.
/// Handles registry tags (`docker.io/alpine:latest`), `.tar`/`.tar.gz` archives, and `.xz`/`.tar.xz` exports.
pub fn ensure_podman_image(case_name: &str, image_spec: &str) -> Result<String> {
    match PodmanImageSource::parse(image_spec)? {
        PodmanImageSource::Registry(img) => Ok(img),
        PodmanImageSource::XzArchive(path) => load_or_import_xz(case_name, &path),
        PodmanImageSource::TarArchive(path) => {
            if !path.exists() {
                bail!("Podman tar archive not found: {}", path.display());
            }
            let out = Command::new("podman")
                .args(["load", "-i"])
                .arg(&path)
                .output()
                .context("Failed to run 'podman load'")?;
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                if let Some(tag) = parse_podman_loaded_image(&text) {
                    return Ok(tag);
                }
            }
            // Fallback: import as raw rootfs tarball
            let tag = format!("localhost/volt-{}:latest", sanitize_tag(case_name));
            let imp = Command::new("podman")
                .arg("import")
                .arg(&path)
                .arg(&tag)
                .output()
                .context("Failed to run 'podman import'")?;
            if !imp.status.success() {
                bail!(
                    "Failed to load or import '{}': {}",
                    path.display(),
                    String::from_utf8_lossy(&imp.stderr).trim()
                );
            }
            Ok(tag)
        }
    }
}

fn load_or_import_xz(case_name: &str, path: &Path) -> Result<String> {
    let is_oci = is_xz_oci_save_archive(path)?;
    let xz_child = Command::new("xz")
        .args(["-dc"])
        .arg(path)
        .stdout(Stdio::piped())
        .spawn()
        .with_context(|| format!("Failed to decompress '{}'", path.display()))?;

    if is_oci {
        let out = Command::new("podman")
            .arg("load")
            .stdin(xz_child.stdout.context("Missing xz stdout pipe")?)
            .output()
            .context("Failed to execute 'podman load'")?;
        if !out.status.success() {
            bail!(
                "podman load failed for '{}': {}",
                path.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        parse_podman_loaded_image(&stdout).with_context(|| {
            format!("podman load succeeded but could not parse image ref from: {}", stdout)
        })
    } else {
        let tag = format!("localhost/volt-{}:latest", sanitize_tag(case_name));
        let out = Command::new("podman")
            .args(["import", "-", &tag])
            .stdin(xz_child.stdout.context("Missing xz stdout pipe")?)
            .output()
            .context("Failed to execute 'podman import'")?;
        if !out.status.success() {
            bail!(
                "podman import failed for '{}': {}",
                path.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(tag)
    }
}

fn parse_podman_loaded_image(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("Loaded image:") {
            let v = rest.trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
        if let Some(rest) = line.strip_prefix("Loaded image(s):") {
            let v = rest.trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub fn sanitize_tag(name: &str) -> String {
    let cleaned: String = name
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
        .collect();
    if cleaned.is_empty() {
        "case".to_string()
    } else {
        cleaned
    }
}

pub fn container_name_for_case(case_name: &str) -> String {
    format!("volt-{}", sanitize_tag(case_name))
}

pub struct PodmanLauncher {
    pub case_name: String,
    pub case_dir: PathBuf,
    pub profile: HardwareProfile,
    pub proxy: String,
    pub image: String,
    pub options: PodmanOptions,
}

impl PodmanLauncher {
    pub fn new(
        case_name: &str,
        case_dir: &Path,
        profile: HardwareProfile,
        image: String,
        options: PodmanOptions,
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

    /// Build the `podman run ...` argument vector (starting with `"podman"`).
    pub fn build_run_args(
        &self,
        mounts: &SandboxMounts,
        user_command: Option<&str>,
    ) -> Vec<String> {
        let mut args = vec!["podman".to_string(), "run".to_string(), "-it".to_string()];

        if self.options.ephemeral {
            args.push("--rm".to_string());
            args.push("--read-only".to_string());
        } else {
            args.push("--replace".to_string());
        }

        let cname = container_name_for_case(&self.case_name);
        args.push("--name".to_string());
        args.push(cname);

        // Drop all capabilities and prevent setuid privilege escalation
        args.push("--cap-drop=ALL".to_string());
        args.push("--security-opt=no-new-privileges".to_string());

        // Hostname & spoofed machine-id
        args.push("--hostname".to_string());
        args.push(self.profile.hostname.clone());

        // Resource caps
        if let Some(ref mem) = self.options.memory {
            args.push("--memory".to_string());
            args.push(mem.clone());
        }
        if let Some(ref cpus) = self.options.cpus {
            args.push("--cpus".to_string());
            args.push(cpus.clone());
        }
        if let Some(pids) = self.options.pids_limit {
            args.push("--pids-limit".to_string());
            args.push(pids.to_string());
        }

        // CDI spec directories and devices (e.g. nvidia.com/gpu=all)
        for cdi_dir in &self.options.cdi_dirs {
            args.push("--cdi-spec-dir".to_string());
            args.push(cdi_dir.clone());
        }
        for cdi_dev in &self.options.cdi_devices {
            args.push("--device".to_string());
            args.push(cdi_dev.clone());
        }

        // Shims and spoofed identity mounts
        args.push("-v".to_string());
        args.push(format!("{}:/volt-shims:ro", mounts.shim_bin_dir.display()));

        let spoof = &mounts.spoof_dir;
        for (rel, target) in &[
            ("etc/machine-id", "/etc/machine-id"),
            ("etc/hosts", "/etc/hosts"),
        ] {
            let src = spoof.join(rel);
            if src.exists() {
                args.push("-v".to_string());
                args.push(format!("{}:{}:ro", src.display(), target));
            }
        }

        // Writable /root & /tmp
        if self.options.ephemeral {
            args.push("--tmpfs".to_string());
            args.push("/root:rw,exec,size=512m".to_string());
            args.push("--tmpfs".to_string());
            args.push("/tmp:rw,exec,size=512m".to_string());
        } else {
            let overlay_upper = self.case_dir.join("overlay/upper");
            args.push("-v".to_string());
            args.push(format!("{}:/root:rw", overlay_upper.display()));
            args.push("--tmpfs".to_string());
            args.push("/tmp:rw,exec".to_string());
        }

        // GUI mounts only when not headless
        if !self.options.headless {
            if Path::new("/tmp/.X11-unix").exists() {
                args.push("-v".to_string());
                args.push("/tmp/.X11-unix:/tmp/.X11-unix:ro".to_string());
                if let Ok(disp) = std::env::var("DISPLAY") {
                    args.push("-e".to_string());
                    args.push(format!("DISPLAY={}", disp));
                }
            }
        }

        args.push("-e".to_string());
        args.push("HOME=/root".to_string());
        args.push("-e".to_string());
        args.push("PATH=/volt-shims:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string());
        args.push("-w".to_string());
        args.push("/root".to_string());

        // Proxy isolation
        let parsed_proxy = ProxyConfig::parse(&self.proxy).ok().flatten();
        if let Some(ref proxy_cfg) = parsed_proxy {
            args.push("--network=none".to_string());
            args.push("-v".to_string());
            args.push(format!("{}:/run/volt-proxy:rw", self.case_dir.join("proxy").display()));
            args.push("-v".to_string());
            args.push("/dev/null:/etc/resolv.conf:ro".to_string());

            let proxy_url = proxy_cfg.local_proxy_url();
            for var in &[
                "ALL_PROXY",
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "all_proxy",
                "http_proxy",
                "https_proxy",
                "VOLT_PROXY",
            ] {
                args.push("-e".to_string());
                args.push(format!("{}={}", var, proxy_url));
            }
            args.push("-e".to_string());
            args.push(format!("VOLT_PROXY_PORT={}", proxy_cfg.local_port()));
            args.push("-e".to_string());
            args.push("VOLT_PROXY_HOST=127.0.0.1".to_string());
        }

        // Override any image ENTRYPOINT so VOLT proxy shim + interactive shell always execute cleanly
        args.push("--entrypoint=".to_string());
        args.push(self.image.clone());

        if parsed_proxy.is_some() {
            args.push("/volt-shims/volt-proxy-entry.sh".to_string());
        }

        if let Some(cmd) = user_command {
            args.push("/bin/sh".to_string());
            args.push("-c".to_string());
            args.push(cmd.to_string());
        } else {
            args.push("/bin/sh".to_string());
            args.push("-c".to_string());
            args.push("if [ -x /bin/bash ]; then exec /bin/bash -i; else exec /bin/sh -i; fi".to_string());
        }

        args
    }

    /// Build `podman exec -it` command for `volt join` into a running container.
    pub fn build_join_args(case_name: &str, cmd: Option<&str>) -> Vec<String> {
        let cname = container_name_for_case(case_name);
        let mut args = vec!["podman".to_string(), "exec".to_string(), "-it".to_string(), cname];
        let wrapper_script = if let Some(c) = cmd {
            format!(
                "for so in /tmp/volt_tproxy_*.so; do [ -f \"$so\" ] && export LD_PRELOAD=\"$so${{LD_PRELOAD:+:$LD_PRELOAD}}\"; done; exec /bin/sh -c {}",
                shell_single_quote(c)
            )
        } else {
            "for so in /tmp/volt_tproxy_*.so; do [ -f \"$so\" ] && export LD_PRELOAD=\"$so${LD_PRELOAD:+:$LD_PRELOAD}\"; done; if [ -x /bin/bash ]; then exec /bin/bash -i; else exec /bin/sh -i; fi".to_string()
        };
        args.push("/bin/sh".to_string());
        args.push("-c".to_string());
        args.push(wrapper_script);
        args
    }

    /// Query PID of running container for netns tcpdump capture.
    pub fn container_pid(case_name: &str) -> Option<u32> {
        let cname = container_name_for_case(case_name);
        let out = Command::new("podman")
            .args(["inspect", "-f", "{{.State.Pid}}", &cname])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        String::from_utf8_lossy(&out.stdout).trim().parse::<u32>().ok().filter(|&p| p > 0)
    }

    /// Capture filesystem diff via `podman diff` into evidence JSONL when container is retained.
    pub fn record_container_diff(case_name: &str, out_path: &Path) -> Result<()> {
        let cname = container_name_for_case(case_name);
        let out = Command::new("podman").args(["diff", &cname]).output()?;
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut lines = String::new();
            let ts = crate::utils::timestamps::now_rfc3339();
            for line in text.lines() {
                if let Some((tag, p)) = line.split_once(' ') {
                    let event = match tag {
                        "A" => "created",
                        "C" => "modified",
                        "D" => "deleted",
                        _ => continue,
                    };
                    let rec = serde_json::json!({
                        "timestamp": ts,
                        "event": event,
                        "path": p.trim(),
                        "sha256": serde_json::Value::Null,
                        "size_bytes": serde_json::Value::Null
                    });
                    lines.push_str(&rec.to_string());
                    lines.push('\n');
                }
            }
            if !lines.is_empty() {
                use std::io::Write;
                let mut f = fs::OpenOptions::new().create(true).append(true).open(out_path)?;
                f.write_all(lines.as_bytes())?;
            }
        }
        Ok(())
    }

    pub fn stop_container(case_name: &str) {
        let cname = container_name_for_case(case_name);
        let _ = Command::new("podman").args(["rm", "-f", &cname]).output();
    }
}
