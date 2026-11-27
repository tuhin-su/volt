use anyhow::{Context, Result};
use std::io::Write;
use std::os::unix::io::{FromRawFd, IntoRawFd, OwnedFd};

/// Seccomp cBPF filter generator for `bwrap --seccomp <fd>`.
///
/// Generates a classic BPF (`struct sock_filter`) program blocking high-risk
/// kernel/sandbox-escape syscalls (kernel modules, kexec, ptrace, bpf, io_uring,
/// perf_event_open, reboot, process_vm_readv/writev, userfaultfd, open_by_handle_at,
/// etc.) while allowing normal operational and GUI/CLI workloads.
#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc000_00b7;

#[cfg(target_arch = "x86_64")]
fn blocked_syscalls() -> &'static [u32] {
    &[
        libc::SYS_ptrace as u32,
        libc::SYS_kexec_load as u32,
        libc::SYS_kexec_file_load as u32,
        libc::SYS_init_module as u32,
        libc::SYS_finit_module as u32,
        libc::SYS_delete_module as u32,
        libc::SYS_reboot as u32,
        libc::SYS_swapon as u32,
        libc::SYS_swapoff as u32,
        libc::SYS_bpf as u32,
        libc::SYS_perf_event_open as u32,
        libc::SYS_userfaultfd as u32,
        libc::SYS_process_vm_readv as u32,
        libc::SYS_process_vm_writev as u32,
        libc::SYS_open_by_handle_at as u32,
        libc::SYS_acct as u32,
        libc::SYS_syslog as u32,
        libc::SYS_quotactl as u32,
        libc::SYS_pivot_root as u32,
        libc::SYS_add_key as u32,
        libc::SYS_request_key as u32,
        libc::SYS_keyctl as u32,
        425, // io_uring_setup
        426, // io_uring_enter
        427, // io_uring_register
    ]
}

#[cfg(target_arch = "aarch64")]
fn blocked_syscalls() -> &'static [u32] {
    &[
        libc::SYS_ptrace as u32,
        libc::SYS_kexec_load as u32,
        libc::SYS_kexec_file_load as u32,
        libc::SYS_init_module as u32,
        libc::SYS_finit_module as u32,
        libc::SYS_delete_module as u32,
        libc::SYS_reboot as u32,
        libc::SYS_swapon as u32,
        libc::SYS_swapoff as u32,
        libc::SYS_bpf as u32,
        libc::SYS_perf_event_open as u32,
        libc::SYS_userfaultfd as u32,
        libc::SYS_process_vm_readv as u32,
        libc::SYS_process_vm_writev as u32,
        libc::SYS_open_by_handle_at as u32,
        libc::SYS_acct as u32,
        libc::SYS_syslog as u32,
        libc::SYS_quotactl as u32,
        libc::SYS_pivot_root as u32,
        libc::SYS_add_key as u32,
        libc::SYS_request_key as u32,
        libc::SYS_keyctl as u32,
        425, // io_uring_setup
        426, // io_uring_enter
        427, // io_uring_register
    ]
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn blocked_syscalls() -> &'static [u32] {
    &[]
}

/// Compile the raw BPF filter bytes suitable for `bwrap --seccomp <fd>`.
pub fn build_seccomp_bpf_bytes() -> Vec<u8> {
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        return Vec::new();
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let syscalls = blocked_syscalls();
        let mut insns = Vec::with_capacity(syscalls.len() + 6);

        // 1. Validate architecture (seccomp_data.arch is at offset 4)
        insns.push(SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 4,
        });
        // If arch == AUDIT_ARCH skip 1 (to load syscall nr); else allow/deny check
        insns.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: AUDIT_ARCH,
        });
        // Non-native arch (e.g. compat32) -> return EPERM to prevent 32-bit syscall-number confusion bypass
        insns.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO_EPERM,
        });

        // 2. Load syscall number (seccomp_data.nr is at offset 0)
        insns.push(SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 0,
        });

        // 3. Compare each blocked syscall; jump to DENY on match
        let n = syscalls.len();
        for (idx, &nr) in syscalls.iter().enumerate() {
            // Remaining checks after this one, plus 1 instruction for ALLOW, puts DENY at jump offset (n - idx)
            let jump_to_deny = (n - idx) as u8;
            insns.push(SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: jump_to_deny,
                jf: 0,
                k: nr,
            });
        }

        // Default: ALLOW
        insns.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        });

        // Target for denied syscalls: return EPERM
        insns.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO_EPERM,
        });

        let mut bytes = Vec::with_capacity(insns.len() * std::mem::size_of::<SockFilter>());
        for insn in &insns {
            bytes.extend_from_slice(&insn.code.to_ne_bytes());
            bytes.push(insn.jt);
            bytes.push(insn.jf);
            bytes.extend_from_slice(&insn.k.to_ne_bytes());
        }
        bytes
    }
}

/// Create an anonymous inheritable file descriptor (`memfd_create` without `MFD_CLOEXEC`)
/// containing the compiled seccomp BPF filter for `bwrap --seccomp <fd>`.
pub fn create_seccomp_fd() -> Result<Option<OwnedFd>> {
    let bpf = build_seccomp_bpf_bytes();
    if bpf.is_empty() {
        return Ok(None);
    }

    let name = std::ffi::CString::new("volt-seccomp")?;
    // Do NOT set MFD_CLOEXEC because bwrap needs to inherit this fd across fork+exec
    let raw_fd = unsafe { libc::memfd_create(name.as_ptr(), 0) };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error())
            .context("Failed to create memfd for seccomp filter");
    }

    let mut file = unsafe { std::fs::File::from_raw_fd(raw_fd) };
    file.write_all(&bpf)?;
    file.flush()?;

    // Rewind to offset 0 so bwrap reads from the beginning
    use std::io::Seek;
    file.seek(std::io::SeekFrom::Start(0))?;

    let fd = file.into_raw_fd();
    Ok(Some(unsafe { OwnedFd::from_raw_fd(fd) }))
}
