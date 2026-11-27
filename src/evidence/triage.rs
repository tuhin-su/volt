use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::core::case::Case;
use crate::utils::crypto::sha256_file;
use crate::utils::timestamps::now_rfc3339;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriagedArtifact {
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub file_type: String,
    pub shannon_entropy: f64,
    pub packed_or_encrypted_suspect: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageReport {
    pub case_name: String,
    pub generated_at: String,
    pub artifacts: Vec<TriagedArtifact>,
    pub extracted_ips: Vec<String>,
    pub extracted_urls: Vec<String>,
    pub high_entropy_alerts: usize,
}

impl TriageReport {
    /// Analyze dropped files in `overlay/upper`, terminal streams, and PCAPs to compute
    /// entropy, binary magic types (ELF/PE/script), and extract network IOCs (IPs, URLs).
    pub fn analyze_case(case: &Case) -> Result<Self> {
        let mut artifacts = Vec::new();
        let mut ips = BTreeSet::new();
        let mut urls = BTreeSet::new();

        // 1. Scan dropped / modified files inside sandbox overlay/upper
        let upper = case.overlay_upper_dir();
        if upper.exists() {
            scan_payload_dir(&upper, &upper, &mut artifacts)?;
        }

        // 2. Scan terminal streams (decoding hex chunks) and PCAP strings for IOCs
        let ev_dir = case.evidence_dir();
        if ev_dir.exists() {
            if let Ok(entries) = fs::read_dir(&ev_dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                        if name.starts_with("terminal_stream_") && name.ends_with(".jsonl") {
                            if let Ok(text) = fs::read_to_string(&p) {
                                for line in text.lines() {
                                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                                        if let Some(hx) = v.get("data_hex").and_then(|d| d.as_str()) {
                                            if let Ok(raw) = hex::decode(hx) {
                                                let decoded = String::from_utf8_lossy(&raw);
                                                extract_iocs_from_text(&decoded, &mut ips, &mut urls);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let pcaps_dir = case.pcaps_dir();
        if pcaps_dir.exists() {
            if let Ok(entries) = fs::read_dir(&pcaps_dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_file() {
                        if let Ok(bytes) = fs::read(&p) {
                            let lossy = extract_ascii_strings(&bytes, 6);
                            extract_iocs_from_text(&lossy, &mut ips, &mut urls);
                        }
                    }
                }
            }
        }

        let high_entropy_alerts = artifacts
            .iter()
            .filter(|a| a.packed_or_encrypted_suspect)
            .count();

        Ok(Self {
            case_name: case.metadata.case_name.clone(),
            generated_at: now_rfc3339(),
            artifacts,
            extracted_ips: ips.into_iter().collect(),
            extracted_urls: urls.into_iter().collect(),
            high_entropy_alerts,
        })
    }

    pub fn save(&self, case: &Case) -> Result<PathBuf> {
        let reports_dir = case.reports_dir();
        fs::create_dir_all(&reports_dir)?;
        let out_path = reports_dir.join(format!("{}_triage.json", case.metadata.case_name));
        let json = serde_json::to_string_pretty(self)?;
        fs::write(&out_path, json)?;
        Ok(out_path)
    }
}

fn scan_payload_dir(root: &Path, current: &Path, out: &mut Vec<TriagedArtifact>) -> Result<()> {
    for entry in fs::read_dir(current)?.flatten() {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if p.is_symlink() {
            continue;
        }
        if p.is_dir() {
            scan_payload_dir(root, &p, out)?;
        } else if p.is_file() {
            // Skip tiny VOLT shell dotfiles
            if matches!(
                name.as_str(),
                ".bashrc" | ".volt_env" | ".volt_env_sync" | ".volt_history" | ".Xauthority"
            ) {
                continue;
            }
            let size = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            if size == 0 || size > 100 * 1024 * 1024 {
                continue;
            }
            let sha256 = sha256_file(&p).unwrap_or_default();
            let mut buf = vec![0u8; (size as usize).min(2 * 1024 * 1024)];
            if let Ok(mut f) = File::open(&p) {
                let n = f.read(&mut buf).unwrap_or(0);
                buf.truncate(n);
            }
            let file_type = classify_magic(&buf);
            let entropy = shannon_entropy(&buf);
            let packed = entropy >= 7.0 && !matches!(file_type.as_str(), "GZIP/Archive" | "XZ");
            let rel = p
                .strip_prefix(root)
                .map(|r| format!("/root/{}", r.to_string_lossy()))
                .unwrap_or_else(|_| p.to_string_lossy().to_string());

            out.push(TriagedArtifact {
                path: rel,
                size_bytes: size,
                sha256,
                file_type,
                shannon_entropy: (entropy * 1000.0).round() / 1000.0,
                packed_or_encrypted_suspect: packed,
            });
        }
    }
    Ok(())
}

pub fn classify_magic(bytes: &[u8]) -> String {
    if bytes.starts_with(b"\x7fELF") {
        "ELF binary".to_string()
    } else if bytes.starts_with(b"MZ") {
        "PE/MZ Windows executable".to_string()
    } else if bytes.starts_with(b"#!") {
        "Script (#!)".to_string()
    } else if bytes.starts_with(b"\x1f\x8b") || bytes.starts_with(b"PK\x03\x04") {
        "GZIP/Archive".to_string()
    } else if bytes.starts_with(b"\xfd7zXZ\x00") {
        "XZ".to_string()
    } else if bytes.iter().all(|&b| b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7e).contains(&b)) {
        "ASCII text".to_string()
    } else {
        "Binary data".to_string()
    }
}

pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn extract_ascii_strings(bytes: &[u8], min_len: usize) -> String {
    let mut out = String::new();
    let mut cur = Vec::new();
    for &b in bytes {
        if (0x20..=0x7e).contains(&b) {
            cur.push(b);
        } else {
            if cur.len() >= min_len {
                out.push_str(&String::from_utf8_lossy(&cur));
                out.push('\n');
            }
            cur.clear();
        }
    }
    if cur.len() >= min_len {
        out.push_str(&String::from_utf8_lossy(&cur));
    }
    out
}

pub fn extract_iocs_from_text(text: &str, ips: &mut BTreeSet<String>, urls: &mut BTreeSet<String>) {
    for token in text.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']' | ',' | ';')) {
        let tok = token.trim_end_matches('.');
        if tok.starts_with("http://") || tok.starts_with("https://") {
            if tok.len() > 10 {
                urls.insert(tok.to_string());
                if let Some(rest) = tok.split("://").nth(1) {
                    let host_port = rest.split('/').next().unwrap_or("");
                    let host = host_port.split(':').next().unwrap_or("");
                    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
                        if !ip.is_unspecified() && !ip.is_loopback() {
                            ips.insert(ip.to_string());
                        }
                    }
                }
            }
        }
        // Check IPv4 (filtering out obvious loopback 127.0.0.1 and 0.0.0.0)
        if let Ok(ip) = tok.parse::<std::net::Ipv4Addr>() {
            if !ip.is_unspecified() && !ip.is_loopback() {
                ips.insert(ip.to_string());
            }
        }
    }
}
