use anyhow::{bail, Context, Result};
use nix::pty::openpty;
use nix::sys::termios::{tcgetattr, tcsetattr, SetArg};
use nix::unistd::{close, dup2, execvp, fork, ForkResult};
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::evidence::EvidenceVault;
use crate::sandbox::cgroups::ResourceLimits;
use crate::utils::crypto::sha256_bytes;
use crate::utils::timestamps::now_rfc3339;

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct TerminalChunk {
    pub timestamp: String,
    pub direction: String, // "stdin" or "stdout"
    pub bytes_len: usize,
    pub data_hex: String,
    pub chunk_hash: String,
}

pub struct PtyRecorder {
    log_file: PathBuf,
}

impl PtyRecorder {
    pub fn new<P: AsRef<Path>>(log_file: P) -> Self {
        Self {
            log_file: log_file.as_ref().to_path_buf(),
        }
    }

    /// Spawn a command inside a pseudo-terminal while capturing all stdin & stdout I/O.
    pub fn run_session(&self, command_args: &[String], vault: Arc<EvidenceVault>) -> Result<i32> {
        self.run_session_with_hook(command_args, vault, |_| {})
    }

    /// Spawn a command inside a pseudo-terminal with a hook invoked right after fork
    /// with the child PID (used e.g. to attach netns tcpdump to bwrap).
    pub fn run_session_with_hook<F>(
        &self,
        command_args: &[String],
        vault: Arc<EvidenceVault>,
        on_spawn: F,
    ) -> Result<i32>
    where
        F: FnOnce(u32),
    {
        self.run_session_controlled(command_args, vault, None, on_spawn)
    }

    /// Spawn a command inside a PTY with optional POSIX rlimits, session timeout watchdog,
    /// and post-fork child PID hook.
    pub fn run_session_controlled<F>(
        &self,
        command_args: &[String],
        vault: Arc<EvidenceVault>,
        limits: Option<&ResourceLimits>,
        on_spawn: F,
    ) -> Result<i32>
    where
        F: FnOnce(u32),
    {
        if command_args.is_empty() {
            bail!("No command provided to PTY recorder");
        }

        let prog = CString::new(command_args[0].as_str())
            .context("Command executable contains interior NUL byte")?;
        let c_args: Vec<CString> = command_args
            .iter()
            .map(|s| CString::new(s.as_str()).context("Command arg contains interior NUL byte"))
            .collect::<Result<Vec<_>>>()?;

        let ram_bytes = limits.and_then(|l| l.parsed_ram_bytes());
        let max_pids = limits.and_then(|l| l.max_pids.map(|p| p as u64));
        let timeout_secs = limits.and_then(|l| l.timeout_secs);

        // Query caller's terminal window size so child PTY has matching columns/rows
        let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
        let has_ws = unsafe { libc::ioctl(libc::STDIN_FILENO, libc::TIOCGWINSZ, &mut ws) } == 0;
        let nix_ws = if has_ws && ws.ws_col > 0 && ws.ws_row > 0 {
            Some(nix::pty::Winsize {
                ws_row: ws.ws_row,
                ws_col: ws.ws_col,
                ws_xpixel: ws.ws_xpixel,
                ws_ypixel: ws.ws_ypixel,
            })
        } else {
            None
        };

        let pty = openpty(nix_ws.as_ref(), None).context("Failed to open PTY master/slave pair")?;
        let master_fd = pty.master;
        let slave_fd = pty.slave;

        // Put stdin in raw mode so all keystrokes pass directly to PTY
        let stdin = io::stdin();
        let orig_termios = tcgetattr(&stdin).ok();

        if let Some(ref term) = orig_termios {
            let mut raw_term = term.clone();
            nix::sys::termios::cfmakeraw(&mut raw_term);
            let _ = tcsetattr(&stdin, SetArg::TCSANOW, &raw_term);
        }

        match unsafe { fork() } {
            Ok(ForkResult::Child) => {
                close(master_fd.as_raw_fd()).ok();

                unsafe {
                    libc::setsid();
                    libc::ioctl(slave_fd.as_raw_fd(), libc::TIOCSCTTY as _, 0);
                    ResourceLimits::apply_child_rlimits_raw(ram_bytes, max_pids, true);
                }

                if dup2(slave_fd.as_raw_fd(), 0).is_err()
                    || dup2(slave_fd.as_raw_fd(), 1).is_err()
                    || dup2(slave_fd.as_raw_fd(), 2).is_err()
                {
                    std::process::exit(126);
                }
                close(slave_fd.as_raw_fd()).ok();

                let _ = execvp(&prog, &c_args);
                std::process::exit(127);
            }
            Ok(ForkResult::Parent { child }) => {
                close(slave_fd.as_raw_fd()).ok();

                // Notify caller of child PID immediately
                on_spawn(child.as_raw() as u32);

                let running = Arc::new(AtomicBool::new(true));

                // Optional session detonation timeout watchdog
                if let Some(secs) = timeout_secs {
                    if secs > 0 {
                        let r_tm = running.clone();
                        let pid_raw = child.as_raw();
                        let v_tm = vault.clone();
                        std::thread::spawn(move || {
                            let mut elapsed = 0u64;
                            while elapsed < secs && r_tm.load(Ordering::Relaxed) {
                                std::thread::sleep(std::time::Duration::from_secs(1));
                                elapsed += 1;
                            }
                            if r_tm.load(Ordering::Relaxed) {
                                let _ = v_tm.record_event("SESSION_TIMEOUT", &format!("{}s", secs));
                                unsafe {
                                    libc::kill(pid_raw, libc::SIGTERM);
                                }
                                std::thread::sleep(std::time::Duration::from_secs(2));
                                if r_tm.load(Ordering::Relaxed) {
                                    unsafe {
                                        libc::kill(pid_raw, libc::SIGKILL);
                                    }
                                }
                            }
                        });
                    }
                }

                let log_file = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&self.log_file)
                    .context("Failed to open terminal stream log")?;
                let log_out = Arc::new(Mutex::new(log_file));

                let master_raw = master_fd.as_raw_fd();

                // Thread: copy stdin -> master PTY AND record every stdin chunk
                let r_clone = running.clone();
                let in_log = log_out.clone();
                let in_vault = vault.clone();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 1024];
                    let mut stdin_reader = io::stdin();
                    while r_clone.load(Ordering::Relaxed) {
                        match stdin_reader.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                let input_bytes = &buf[..n];
                                let _ = unsafe {
                                    libc::write(master_raw, input_bytes.as_ptr() as _, n)
                                };
                                record_chunk(&in_log, &in_vault, "stdin", input_bytes, false);
                            }
                            Err(_) => break,
                        }
                    }
                });

                // Main loop: read master PTY -> stdout & log file
                let mut buf = [0u8; 4096];
                let mut stdout = io::stdout();

                loop {
                    let n = unsafe { libc::read(master_raw, buf.as_mut_ptr() as _, buf.len()) };
                    if n <= 0 {
                        break;
                    }
                    let chunk_bytes = &buf[..n as usize];
                    let _ = stdout.write_all(chunk_bytes);
                    let _ = stdout.flush();

                    record_chunk(&log_out, &vault, "stdout", chunk_bytes, true);
                }

                running.store(false, Ordering::Relaxed);

                // Final fsync of terminal stream log
                if let Ok(file) = log_out.lock() {
                    let _ = file.sync_all();
                }

                if let Some(ref term) = orig_termios {
                    let _ = tcsetattr(&stdin, SetArg::TCSANOW, term);
                }

                let mut status = 0;
                unsafe { libc::waitpid(child.as_raw(), &mut status, 0) };
                let exit_code = if libc::WIFEXITED(status) {
                    libc::WEXITSTATUS(status)
                } else {
                    1
                };

                Ok(exit_code)
            }
            Err(e) => {
                if let Some(ref term) = orig_termios {
                    let _ = tcsetattr(&stdin, SetArg::TCSANOW, term);
                }
                bail!("Fork failed: {}", e)
            }
        }
    }
}

fn record_chunk(
    log_out: &Arc<Mutex<File>>,
    vault: &Arc<EvidenceVault>,
    direction: &str,
    chunk_bytes: &[u8],
    sync_disk: bool,
) {
    let chunk_hash = sha256_bytes(chunk_bytes);
    let rec = TerminalChunk {
        timestamp: now_rfc3339(),
        direction: direction.to_string(),
        bytes_len: chunk_bytes.len(),
        data_hex: hex::encode(chunk_bytes),
        chunk_hash: chunk_hash.clone(),
    };

    if let Ok(line) = serde_json::to_string(&rec) {
        if let Ok(mut guard) = log_out.lock() {
            let _ = writeln!(guard, "{}", line);
            let _ = guard.flush();
            if sync_disk {
                let _ = guard.sync_data();
            }
        }
    }

    let event_type = if direction == "stdin" {
        "PTY_INPUT"
    } else {
        "PTY_OUTPUT"
    };
    let _ = vault.record_event(event_type, &chunk_hash);
}
