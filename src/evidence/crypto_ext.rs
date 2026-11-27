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
    let res =
        encrypt_artifact_gpg_with_homedir(path, recipient, passphrase, temp_homedir.as_deref());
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

fn decrypt_artifact_gpg_with_homedir(
    gpg_path: &Path,
    dest_path: &Path,
    passphrase: Option<&str>,
    homedir: Option<&Path>,
) -> Result<()> {
    if !gpg_path.is_file() {
        return Ok(());
    }
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut cmd = Command::new("gpg");
    cmd.args(["--batch", "--yes", "--quiet", "--no-tty", "--output"])
        .arg(dest_path);

    if let Some(gh) = homedir {
        cmd.arg("--homedir").arg(gh);
    }
    if let Some(pass) = passphrase {
        cmd.args(["--pinentry-mode", "loopback", "--passphrase", pass]);
    }
    cmd.arg("--decrypt").arg(gpg_path);

    let out = cmd.output().context("Failed to execute 'gpg --decrypt'")?;
    if !out.status.success() {
        bail!(
            "gpg decryption failed on {}: {}",
            gpg_path.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Encrypt ALL sensitive case artifacts at rest, including root-level
/// `case.json`, `hardware_profile.json`, and `evidence_manifest.json`,
/// as well as `evidence/`, `pcaps/`, `screenshots/`, `logs/`, `reports/`, `overlay/upper/`, `transfer/`.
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
        for sub in &[
            "evidence",
            "pcaps",
            "screenshots",
            "logs",
            "reports",
            "overlay/upper",
            "transfer",
        ] {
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
        // Encrypt root metadata & manifest files so target names and paths do not leak in plaintext
        for root_file in &[
            "evidence_manifest.json",
            "hardware_profile.json",
            "case.json",
        ] {
            let p = case_dir.join(root_file);
            if p.is_file() {
                encrypt_artifact_gpg_with_homedir(&p, recipient, passphrase, temp_homedir.as_deref())?;
                count += 1;
            }
        }
        Ok(count)
    })();

    if let Some(ref gh) = temp_homedir {
        cleanup_temp_gnupg_dir(gh);
    }
    res
}

/// Decrypt an encrypted case in-place (`volt unseal`), removing `.gpg` ciphertext once verified restored.
pub fn decrypt_case_in_place(case_dir: &Path, passphrase: Option<&str>) -> Result<usize> {
    let temp_homedir = if passphrase.is_some() {
        Some(create_temp_gnupg_dir()?)
    } else {
        None
    };
    let mut count = 0usize;
    let res = (|| -> Result<usize> {
        count += decrypt_dir_recursive(case_dir, case_dir, passphrase, temp_homedir.as_deref(), true)?;
        Ok(count)
    })();
    if let Some(ref gh) = temp_homedir {
        cleanup_temp_gnupg_dir(gh);
    }
    res
}

/// Decrypt an encrypted case into a fresh isolated `0o700` temp directory for read-only
/// `volt verify --decrypt` / `volt report --decrypt` without leaving plaintext in the vault.
pub fn decrypt_case_to_temp(case_dir: &Path, passphrase: Option<&str>) -> Result<PathBuf> {
    let dest = std::env::temp_dir().join(format!(
        "volt-decrypted-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&dest)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o700))?;
    }

    let temp_homedir = if passphrase.is_some() {
        Some(create_temp_gnupg_dir()?)
    } else {
        None
    };

    let res = decrypt_dir_recursive(case_dir, &dest, passphrase, temp_homedir.as_deref(), false);
    if let Some(ref gh) = temp_homedir {
        cleanup_temp_gnupg_dir(gh);
    }
    res?;
    Ok(dest)
}

pub fn is_case_encrypted(case_dir: &Path) -> bool {
    case_dir.join("case.json.gpg").exists() || case_dir.join("evidence/chain.jsonl.gpg").exists()
}

fn decrypt_dir_recursive(
    src_root: &Path,
    dst_root: &Path,
    passphrase: Option<&str>,
    homedir: Option<&Path>,
    remove_gpg_on_success: bool,
) -> Result<usize> {
    decrypt_dir_walk(src_root, src_root, dst_root, passphrase, homedir, remove_gpg_on_success)
}

fn decrypt_dir_walk(
    src_base: &Path,
    current: &Path,
    dst_base: &Path,
    passphrase: Option<&str>,
    homedir: Option<&Path>,
    remove_gpg_on_success: bool,
) -> Result<usize> {
    let mut count = 0usize;
    if !current.exists() {
        return Ok(0);
    }
    for entry in fs::read_dir(current)?.flatten() {
        let p = entry.path();
        if p.is_dir() {
            count += decrypt_dir_walk(src_base, &p, dst_base, passphrase, homedir, remove_gpg_on_success)?;
        } else if p.is_file() {
            let rel = p.strip_prefix(src_base)?;
            if p.extension().and_then(|e| e.to_str()) == Some("gpg") {
                let rel_str = rel.to_string_lossy();
                let plain_rel = rel_str.strip_suffix(".gpg").unwrap_or(&rel_str);
                let out_file = dst_base.join(plain_rel);
                decrypt_artifact_gpg_with_homedir(&p, &out_file, passphrase, homedir)?;
                if remove_gpg_on_success {
                    let _ = fs::remove_file(&p);
                }
                count += 1;
            } else if !remove_gpg_on_success {
                // Mirror unencrypted files too when staging temp verification tree
                let out_file = dst_base.join(rel);
                if let Some(parent) = out_file.parent() {
                    fs::create_dir_all(parent)?;
                }
                let _ = fs::copy(&p, &out_file);
            }
        }
    }
    Ok(count)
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
