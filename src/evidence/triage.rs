use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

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
    #[serde(default)]
    pub yara_hits: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageReport {
    pub case_name: String,
    pub generated_at: String,
    pub artifacts: Vec<TriagedArtifact>,
    pub extracted_ips: Vec<String>,
    pub extracted_urls: Vec<String>,
    pub extracted_domains: Vec<String>,
    pub high_entropy_alerts: usize,
    pub yara_matches: usize,
}

impl TriageReport {
    /// Analyze dropped files in `overlay/upper` + `transfer/` + `evidence/memdump_*.elf`,
    /// run optional YARA CLI / built-in YARA-lite signatures, and extract IPs/URLs/domains
    /// across terminal streams, `proxy_connections.jsonl`, `fakenet_requests.jsonl`, and PCAPs.
    pub fn analyze_case_with_yara(case: &Case, yara_rules: Option<&Path>) -> Result<Self> {
        let mut artifacts = Vec::new();
        let mut ips = BTreeSet::new();
        let mut urls = BTreeSet::new();
        let mut domains = BTreeSet::new();

        for (label, dir) in &[
            ("/root", case.overlay_upper_dir()),
            ("/transfer", case.dir.join("transfer")),
        ] {
            if dir.exists() {
                scan_payload_dir(label, dir, dir, &mut artifacts, yara_rules)?;
            }
        }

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
                                        if v.get("direction").and_then(|d| d.as_str()) == Some("stdin_redacted") {
                                            continue;
                                        }
                                        if let Some(hx) = v.get("data_hex").and_then(|d| d.as_str()) {
                                            if let Ok(raw) = hex::decode(hx) {
                                                let decoded = String::from_utf8_lossy(&raw);
                                                extract_iocs_from_text(&decoded, &mut ips, &mut urls);
                                            }
                                        }
                                    }
                                }
                            }
                        } else if name == "proxy_connections.jsonl" {
                            if let Ok(text) = fs::read_to_string(&p) {
                                for line in text.lines() {
                                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                                        if let Some(host) = v.get("target_host").and_then(|d| d.as_str()) {
                                            if host.parse::<std::net::Ipv4Addr>().is_ok() {
                                                ips.insert(host.to_string());
                                            } else if !host.is_empty() {
                                                domains.insert(host.to_string());
                                            }
                                        }
                                    }
                                }
                            }
                        } else if name == "fakenet_requests.jsonl" {
                            if let Ok(text) = fs::read_to_string(&p) {
                                extract_iocs_from_text(&text, &mut ips, &mut urls);
                            }
                        } else if name.starts_with("memdump_") && name.ends_with(".elf") {
                            let size = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                            let sha = sha256_file(&p).unwrap_or_default();
                            let hits = scan_file_yara(&p, yara_rules);
                            artifacts.push(TriagedArtifact {
                                path: format!("evidence/{}", name),
                                size_bytes: size,
                                sha256: sha,
                                file_type: "QEMU Guest RAM ELF Core".to_string(),
                                shannon_entropy: 0.0,
                                packed_or_encrypted_suspect: false,
                                yara_hits: hits,
                            });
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
        let yara_matches = artifacts.iter().map(|a| a.yara_hits.len()).sum();

        Ok(Self {
            case_name: case.metadata.case_name.clone(),
            generated_at: now_rfc3339(),
            artifacts,
            extracted_ips: ips.into_iter().collect(),
            extracted_urls: urls.into_iter().collect(),
            extracted_domains: domains.into_iter().collect(),
            high_entropy_alerts,
            yara_matches,
        })
    }

    pub fn analyze_case(case: &Case) -> Result<Self> {
        Self::analyze_case_with_yara(case, None)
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

fn scan_payload_dir(
    label: &str,
    root: &Path,
    current: &Path,
    out: &mut Vec<TriagedArtifact>,
    yara_rules: Option<&Path>,
) -> Result<()> {
    for entry in fs::read_dir(current)?.flatten() {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if p.is_symlink() {
            continue;
        }
        if p.is_dir() {
            scan_payload_dir(label, root, &p, out, yara_rules)?;
        } else if p.is_file() {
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
            let mut yara_hits = scan_bytes_builtin_signatures(&buf);
            if let Some(rules) = yara_rules {
                yara_hits.extend(run_yara_cli(&p, rules));
            }
            let rel = p
                .strip_prefix(root)
                .map(|r| format!("{}/{}", label, r.to_string_lossy()))
                .unwrap_or_else(|_| p.to_string_lossy().to_string());

            out.push(TriagedArtifact {
                path: rel,
                size_bytes: size,
                sha256,
                file_type,
                shannon_entropy: (entropy * 1000.0).round() / 1000.0,
                packed_or_encrypted_suspect: packed,
                yara_hits,
            });
        }
    }
    Ok(())
}

fn scan_file_yara(path: &Path, yara_rules: Option<&Path>) -> Vec<String> {
    let mut hits = Vec::new();
    if let Some(rules) = yara_rules {
        hits.extend(run_yara_cli(path, rules));
    }
    if let Ok(mut f) = File::open(path) {
        let mut buf = vec![0u8; 4 * 1024 * 1024];
        if let Ok(n) = f.read(&mut buf) {
            buf.truncate(n);
            hits.extend(scan_bytes_builtin_signatures(&buf));
        }
    }
    hits
}

fn run_yara_cli(target: &Path, rules: &Path) -> Vec<String> {
    if !rules.exists() {
        return Vec::new();
    }
    let Ok(out) = Command::new("yara").arg("-r").arg(rules).arg(target).output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.split_whitespace().next().map(|r| format!("yara:{}", r)))
        .collect()
}

/// Built-in YARA-lite static signatures for common offensive/malware/anti-VM indicators.
pub fn scan_bytes_builtin_signatures(bytes: &[u8]) -> Vec<String> {
    let signatures: &[(&str, &[u8])] = &[
        ("builtin:UPX_Packer", b"UPX!"),
        ("builtin:AntiVM_KVM_CPUID", b"KVMKVMKVM"),
        ("builtin:AntiVM_VBox_Str", b"VBoxGuest"),
        ("builtin:ReverseShell_DevTcp", b"/dev/tcp/"),
        ("builtin:LD_PRELOAD_Hook", b"LD_PRELOAD"),
        ("builtin:Ptrace_AntiDebug", b"PTRACE_TRACEME"),
        ("builtin:CobaltStrike_Pipe", b"\\\\.\\pipe\\MSSE-"),
    ];
    signatures
        .iter()
        .filter(|(_, pat)| bytes.windows(pat.len()).any(|w| w == *pat))
        .map(|(name, _)| (*name).to_string())
        .collect()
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
        if let Ok(ip) = tok.parse::<std::net::Ipv4Addr>() {
            if !ip.is_unspecified() && !ip.is_loopback() {
                ips.insert(ip.to_string());
            }
        }
    }
}
