use anyhow::{bail, Context, Result};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Encrypt a single artifact in-place to `<path>.gpg` using AES-256 (symmetric)
/// or a public key (`--recipient`), then securely shred the plaintext file.
pub fn encrypt_artifact_gpg(
    path: &Path,
    recipient: Option<&str>,
    passphrase: Option<&str>,
) -> Result<()> {
    let temp_homedir = if recipient.is_none() && passphrase.is_some() {
        Some(create_temp_gnupg_dir()?)
    } else {
        None
    };
    let res = encrypt_artifact_gpg_with_homedir(path, recipient, passphrase, temp_homedir.as_deref());
    if let Some(ref gh) = temp_homedir {
        cleanup_temp_gnupg_dir(gh);
    }
    res
}

fn encrypt_artifact_gpg_with_homedir(
    path: &Path,
    recipient: Option<&str>,
    passphrase: Option<&str>,
    homedir: Option<&Path>,
) -> Result<()> {
    if !path.is_file() {
        return Ok(());
    }
    if path.extension().and_then(|e| e.to_str()) == Some("gpg") {
        return Ok(());
    }
    let out_path = Path::new(&format!("{}.gpg", path.display())).to_path_buf();

    let mut cmd = Command::new("gpg");
    cmd.args(["--batch", "--yes", "--quiet", "--no-tty", "--output"])
        .arg(&out_path);

    if let Some(gh) = homedir {
        cmd.arg("--homedir").arg(gh);
    }

    if let Some(rec) = recipient {
        cmd.args(["--encrypt", "--trust-model", "always", "-r", rec]);
    } else if let Some(pass) = passphrase {
        cmd.args([
            "--symmetric",
            "--cipher-algo",
            "AES256",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            pass,
        ]);
    } else {
        bail!("GPG encryption requires either --gpg-key <recipient> or VOLT_PASSPHRASE");
    }

    cmd.arg(path);
    let out = cmd.output().context("Failed to execute 'gpg'")?;
    if !out.status.success() {
        bail!(
            "gpg encryption failed on {}: {}",
            path.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }

    shred_file(path)?;
    Ok(())
}

/// Encrypt sensitive case artifacts (evidence, pcaps, screenshots, reports, overlay/upper) at rest.
pub fn encrypt_case_at_rest(
    case_dir: &Path,
    recipient: Option<&str>,
    passphrase: Option<&str>,
) -> Result<usize> {
    let temp_homedir = if recipient.is_none() && passphrase.is_some() {
        Some(create_temp_gnupg_dir()?)
    } else {
        None
    };

    let mut count = 0usize;
    let res = (|| -> Result<usize> {
        for sub in &["evidence", "pcaps", "screenshots", "logs", "reports", "overlay/upper"] {
            let dir = case_dir.join(sub);
            if dir.exists() {
                count += encrypt_dir_recursive(
                    &dir,
                    recipient,
                    passphrase,
                    temp_homedir.as_deref(),
                )?;
            }
        }
        Ok(count)
    })();

    if let Some(ref gh) = temp_homedir {
        cleanup_temp_gnupg_dir(gh);
    }
    res
}

fn create_temp_gnupg_dir() -> Result<PathBuf> {
    let gh = std::env::temp_dir().join(format!(
        "volt-gnupg-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&gh)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&gh, fs::Permissions::from_mode(0o700))?;
    }
    Ok(gh)
}

fn cleanup_temp_gnupg_dir(gh: &Path) {
    let _ = Command::new("gpgconf")
        .arg("--homedir")
        .arg(gh)
        .args(["--kill", "gpg-agent"])
        .output();
    let _ = fs::remove_dir_all(gh);
}

fn encrypt_dir_recursive(
    dir: &Path,
    recipient: Option<&str>,
    passphrase: Option<&str>,
    homedir: Option<&Path>,
) -> Result<usize> {
    let mut count = 0usize;
    for entry in fs::read_dir(dir)?.flatten() {
        let p = entry.path();
        if p.is_dir() {
            count += encrypt_dir_recursive(&p, recipient, passphrase, homedir)?;
        } else if p.is_file() && p.extension().and_then(|e| e.to_str()) != Some("gpg") {
            encrypt_artifact_gpg_with_homedir(&p, recipient, passphrase, homedir)?;
            count += 1;
        }
    }
    Ok(count)
}

/// Overwrite a single file cleanly (shred-style zero pass + unlink) so deleted evidence cannot be easily recovered.
pub fn shred_file(path: &Path) -> Result<()> {
    if !path.is_file() {
        return Ok(());
    }
    if let Ok(status) = Command::new("shred")
        .args(["-uzn", "2"])
        .arg(path)
        .output()
    {
        if status.status.success() {
            return Ok(());
        }
    }

    // Pure-Rust fallback if `shred` binary is missing
    let len = fs::metadata(path).map(|m| m.len()).unwrap_or(0) as usize;
    if let Ok(mut file) = OpenOptions::new().write(true).open(path) {
        let buf = [0u8; 8192];
        let mut remaining = len;
        while remaining > 0 {
            let chunk = remaining.min(buf.len());
            if file.write_all(&buf[..chunk]).is_err() {
                break;
            }
            remaining -= chunk;
        }
        let _ = file.sync_all();
    }
    let _ = fs::remove_file(path);
    Ok(())
}

/// Recursively shred an entire case directory and remove it from disk.
pub fn shred_directory(dir: &Path) -> Result<usize> {
    let mut shredded = 0usize;
    if !dir.exists() {
        return Ok(0);
    }
    for entry in fs::read_dir(dir)?.flatten() {
        let p = entry.path();
        if p.is_symlink() {
            let _ = fs::remove_file(&p);
        } else if p.is_dir() {
            shredded += shred_directory(&p)?;
        } else if p.is_file() {
            shred_file(&p)?;
            shredded += 1;
        }
    }
    let _ = fs::remove_dir_all(dir);
    Ok(shredded)
}
