use anyhow::{bail, Result};
use std::process::Command;

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct ResourceLimits {
    /// Maximum RAM (e.g., "2G", "512M")
    pub max_ram: Option<String>,
    /// CPU quota percentage or cores (e.g., "200%" or "2")
    pub max_cpu: Option<String>,
    /// Max PIDs/tasks inside sandbox (anti-fork-bomb)
    pub max_pids: Option<u32>,
    /// Auto-kill session timeout in seconds
    pub timeout_secs: Option<u64>,
}

impl ResourceLimits {
    pub fn is_empty(&self) -> bool {
        self.max_ram.is_none() && self.max_cpu.is_none() && self.max_pids.is_none()
    }

    /// Wrap a command with `systemd-run --user --scope` when cgroups v2 user scope is available.
    /// Falls back cleanly to original command if systemd user bus is unavailable (e.g. headless root/container).
    pub fn wrap_with_systemd_scope(&self, command: Vec<String>) -> Vec<String> {
        if self.is_empty() || command.is_empty() {
            return command;
        }
        if !systemd_user_scope_available() {
            return command;
        }

        let mut wrapped = vec![
            "systemd-run".to_string(),
            "--user".to_string(),
            "--scope".to_string(),
            "--quiet".to_string(),
        ];

        if let Some(ref ram) = self.max_ram {
            wrapped.push("-p".to_string());
            wrapped.push(format!("MemoryMax={}", ram));
        }
        if let Some(ref cpu) = self.max_cpu {
            let quota = if cpu.ends_with('%') {
                cpu.clone()
            } else if let Ok(cores) = cpu.parse::<f64>() {
                format!("{}%", (cores * 100.0).round() as u64)
            } else {
                cpu.clone()
            };
            wrapped.push("-p".to_string());
            wrapped.push(format!("CPUQuota={}", quota));
        }
        if let Some(pids) = self.max_pids {
            wrapped.push("-p".to_string());
            wrapped.push(format!("TasksMax={}", pids));
        }

        wrapped.push("--".to_string());
        wrapped.extend(command);
        wrapped
    }

    /// Apply defense-in-depth POSIX resource limits inside the child process before exec.
    /// Safe to invoke inside `fork()` child before `execvp()` (async-signal-safe).
    pub unsafe fn apply_child_rlimits_raw(
        ram_bytes: Option<u64>,
        max_pids: Option<u64>,
        disable_core: bool,
    ) {
        if disable_core {
            let zero = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            libc::setrlimit(libc::RLIMIT_CORE, &zero);
        }
        if let Some(bytes) = ram_bytes {
            let lim = libc::rlimit {
                rlim_cur: bytes,
                rlim_max: bytes,
            };
            libc::setrlimit(libc::RLIMIT_AS, &lim);
        }
        if let Some(pids) = max_pids {
            let lim = libc::rlimit {
                rlim_cur: pids,
                rlim_max: pids,
            };
            libc::setrlimit(libc::RLIMIT_NPROC, &lim);
        }
    }

    pub fn parsed_ram_bytes(&self) -> Option<u64> {
        self.max_ram
            .as_deref()
            .and_then(|s| parse_size_bytes(s).ok())
    }
}

/// Parse human-readable sizes like "512M", "2G", "4096K", "1073741824".
pub fn parse_size_bytes(spec: &str) -> Result<u64> {
    let s = spec.trim();
    if s.is_empty() {
        bail!("Empty size specification");
    }
    let upper = s.to_uppercase();
    let (num_str, mult) = if let Some(n) = upper.strip_suffix("GB") {
        (n, 1024u64 * 1024 * 1024)
    } else if let Some(n) = upper.strip_suffix('G') {
        (n, 1024u64 * 1024 * 1024)
    } else if let Some(n) = upper.strip_suffix("MB") {
        (n, 1024u64 * 1024)
    } else if let Some(n) = upper.strip_suffix('M') {
        (n, 1024u64 * 1024)
    } else if let Some(n) = upper.strip_suffix("KB") {
        (n, 1024u64)
    } else if let Some(n) = upper.strip_suffix('K') {
        (n, 1024u64)
    } else if let Some(n) = upper.strip_suffix('B') {
        (n, 1u64)
    } else {
        (upper.as_str(), 1u64)
    };
    let val: u64 = num_str
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("Invalid size '{}'", spec))?;
    Ok(val.saturating_mul(mult))
}

fn systemd_user_scope_available() -> bool {
    if nix::unistd::geteuid().is_root() {
        return false;
    }
    Command::new("systemd-run")
        .args(["--user", "--scope", "--quiet", "--", "/bin/true"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}
