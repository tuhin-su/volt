use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::core::case::Case;
use crate::network::gateway::extract_tls_client_hello;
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
    #[serde(default)]
    pub binary_arch: Option<String>,
    #[serde(default)]
    pub suspicious_imports: Vec<String>,
    #[serde(default)]
    pub packed_sections: Vec<String>,
    #[serde(default)]
    pub decoded_obfuscated_iocs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MitreTechnique {
    pub id: String,
    pub tactic: String,
    pub name: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineEvent {
    pub timestamp: String,
    pub source: String,
    pub category: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PcapFlowSummary {
    pub total_packets: usize,
    pub unique_flows: Vec<String>,
    pub dns_queries: Vec<String>,
    pub tls_ja3_fingerprints: Vec<String>,
    pub beacon_suspects: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageReport {
    pub case_name: String,
    pub generated_at: String,
    pub risk_score: u8,
    pub verdict: String, // "BENIGN" | "SUSPICIOUS" | "MALICIOUS"
    pub behavioral_findings: Vec<String>,
    pub executed_commands: Vec<String>,
    pub artifacts: Vec<TriagedArtifact>,
    pub extracted_ips: Vec<String>,
    pub extracted_urls: Vec<String>,
    pub extracted_domains: Vec<String>,
    pub high_entropy_alerts: usize,
    pub yara_matches: usize,
    #[serde(default)]
    pub mitre_techniques: Vec<MitreTechnique>,
    #[serde(default)]
    pub pcap_summary: Option<PcapFlowSummary>,
    #[serde(default)]
    pub attack_timeline: Vec<TimelineEvent>,
    #[serde(default)]
    pub stix_bundle_path: Option<String>,
}

impl TriageReport {
    /// Full case triage: static PE/ELF structure & import inspection, XOR/Base64 IOC deobfuscation,
    /// YARA signatures, ELF64 RAM core `PT_LOAD` scan (+ optional `volatility3`), `strace` syscall summary,
    /// pure-Rust libpcap deep packet/JA3/beacon analysis, FakeNet/Proxy/carved payload IOCs,
    /// MITRE ATT&CK auto-mapping, chronological timeline, STIX 2.1 bundle export, and behavioral score.
    pub fn analyze_case_with_yara(case: &Case, yara_rules: Option<&Path>) -> Result<Self> {
        let mut artifacts = Vec::new();
        let mut ips = BTreeSet::new();
        let mut urls = BTreeSet::new();
        let mut domains = BTreeSet::new();
        let mut findings = BTreeSet::new();
        let mut executed = BTreeSet::new();
        let mut timeline: Vec<TimelineEvent> = Vec::new();
        let mut carved_payload_count = 0usize;

        for (label, dir) in &[
            ("/root", case.overlay_upper_dir()),
            ("/transfer", case.dir.join("transfer")),
            ("/carved", case.evidence_dir().join("carved")),
        ] {
            if dir.exists() {
                let before = artifacts.len();
                scan_payload_dir(label, dir, dir, &mut artifacts, yara_rules, &mut ips, &mut urls)?;
                if *label == "/carved" && artifacts.len() > before {
                    carved_payload_count = artifacts.len() - before;
                    findings.insert(format!("network:carved_exfil_payloads ({})", carved_payload_count));
                }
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
                                        if v.get("direction").and_then(|d| d.as_str())
                                            == Some("stdin_redacted")
                                        {
                                            continue;
                                        }
                                        if let Some(hx) = v.get("data_hex").and_then(|d| d.as_str())
                                        {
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
                                        let host = v.get("target_host").and_then(|d| d.as_str()).unwrap_or("");
                                        let proto = v.get("protocol").and_then(|d| d.as_str()).unwrap_or("proxy");
                                        let ts = v.get("timestamp").and_then(|d| d.as_str()).unwrap_or("");
                                        let port = v.get("target_port").and_then(|d| d.as_u64()).unwrap_or(0);
                                        let clean_host = host.split_whitespace().next().unwrap_or(host);
                                        if clean_host.parse::<std::net::Ipv4Addr>().is_ok() {
                                            ips.insert(clean_host.to_string());
                                        } else if !clean_host.is_empty() && clean_host != "-" {
                                            domains.insert(clean_host.to_string());
                                        }
                                        if !clean_host.is_empty() && timeline.len() < 120 {
                                            timeline.push(TimelineEvent {
                                                timestamp: ts.to_string(),
                                                source: "proxy_gateway".to_string(),
                                                category: proto.to_string(),
                                                summary: format!("{}:{}", host, port),
                                            });
                                        }
                                    }
                                }
                                if !text.trim().is_empty() {
                                    findings.insert("network:outbound_proxy_or_dns_activity".to_string());
                                }
                            }
                        } else if name == "fakenet_requests.jsonl" {
                            if let Ok(text) = fs::read_to_string(&p) {
                                extract_iocs_from_text(&text, &mut ips, &mut urls);
                                for line in text.lines() {
                                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                                        let proto = v.get("protocol").and_then(|d| d.as_str()).unwrap_or("FAKENET");
                                        let summary = v.get("summary").and_then(|d| d.as_str()).unwrap_or("");
                                        let ts = v.get("timestamp").and_then(|d| d.as_str()).unwrap_or("");
                                        if timeline.len() < 150 {
                                            timeline.push(TimelineEvent {
                                                timestamp: ts.to_string(),
                                                source: "fakenet".to_string(),
                                                category: proto.to_string(),
                                                summary: summary.to_string(),
                                            });
                                        }
                                    }
                                    if line.contains("SNI=") {
                                        if let Some(sni_part) = line.split("SNI=").nth(1) {
                                            let sni = sni_part
                                                .split_whitespace()
                                                .next()
                                                .unwrap_or("-");
                                            if sni != "-" && !sni.is_empty() {
                                                domains.insert(sni.to_string());
                                            }
                                        }
                                    }
                                }
                                if text.contains("HTTPS_TLS") {
                                    findings.insert("network:c2_https_beacon_captured".to_string());
                                } else if !text.trim().is_empty() {
                                    findings.insert("network:fakenet_beacon_captured".to_string());
                                }
                            }
                        } else if name == "file_changes.jsonl" {
                            if let Ok(text) = fs::read_to_string(&p) {
                                for line in text.lines().take(50) {
                                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                                        let ts = v.get("timestamp").and_then(|d| d.as_str()).unwrap_or("");
                                        let act = v.get("change_type").or_else(|| v.get("action")).and_then(|d| d.as_str()).unwrap_or("modified");
                                        let path_s = v.get("path").and_then(|d| d.as_str()).unwrap_or("");
                                        if !path_s.is_empty() && timeline.len() < 180 {
                                            timeline.push(TimelineEvent {
                                                timestamp: ts.to_string(),
                                                source: "filesystem".to_string(),
                                                category: act.to_string(),
                                                summary: path_s.to_string(),
                                            });
                                        }
                                    }
                                }
                            }
                        } else if name == "chain.jsonl" {
                            if let Ok(text) = fs::read_to_string(&p) {
                                for line in text.lines().take(40) {
                                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                                        let ts = v.get("timestamp").and_then(|d| d.as_str()).unwrap_or("");
                                        let et = v.get("event_type").and_then(|d| d.as_str()).unwrap_or("");
                                        if matches!(et, "SESSION_START" | "SESSION_END" | "MEMDUMP_QMP" | "SCREENSHOT_QMP") {
                                            timeline.push(TimelineEvent {
                                                timestamp: ts.to_string(),
                                                source: "hash_chain".to_string(),
                                                category: et.to_string(),
                                                summary: format!("Chain block #{}", v.get("index").and_then(|x| x.as_u64()).unwrap_or(0)),
                                            });
                                        }
                                    }
                                }
                            }
                        } else if name.starts_with("memdump_") && name.ends_with(".elf") {
                            let size = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                            let sha = sha256_file(&p).unwrap_or_default();
                            let (hits, ram_iocs) = analyze_elf_ram_dump(
                                &p,
                                yara_rules,
                                &mut ips,
                                &mut urls,
                                &mut findings,
                            );
                            artifacts.push(TriagedArtifact {
                                path: format!("evidence/{}", name),
                                size_bytes: size,
                                sha256: sha,
                                file_type: "QEMU Guest RAM ELF Core".to_string(),
                                shannon_entropy: 0.0,
                                packed_or_encrypted_suspect: false,
                                yara_hits: hits,
                                binary_arch: Some("x86_64 ELF Core".to_string()),
                                suspicious_imports: Vec::new(),
                                packed_sections: Vec::new(),
                                decoded_obfuscated_iocs: ram_iocs,
                            });
                        }
                    }
                }
            }
        }

        // Analyze optional strace syscall log (`logs/syscalls.trace`)
        let trace_file = case.dir.join("logs/syscalls.trace");
        if trace_file.exists() {
            analyze_syscall_trace(&trace_file, &mut executed, &mut ips, &mut findings);
        }

        // Deep pure-Rust libpcap packet, DNS, HTTP, TLS JA3, and C2 beacon analysis
        let mut pcap_summary: Option<PcapFlowSummary> = None;
        let pcaps_dir = case.pcaps_dir();
        if pcaps_dir.exists() {
            if let Ok(entries) = fs::read_dir(&pcaps_dir) {
                let mut total_pkts = 0usize;
                let mut all_flows = BTreeSet::new();
                let mut all_dns = BTreeSet::new();
                let mut all_ja3 = BTreeSet::new();
                let mut all_beacons = BTreeSet::new();

                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_file() {
                        if let Some(ps) = analyze_pcap_file(&p, &mut ips, &mut urls, &mut domains) {
                            total_pkts += ps.total_packets;
                            all_flows.extend(ps.unique_flows);
                            all_dns.extend(ps.dns_queries);
                            all_ja3.extend(ps.tls_ja3_fingerprints);
                            all_beacons.extend(ps.beacon_suspects);
                        } else if let Ok(bytes) = fs::read(&p) {
                            let lossy = extract_ascii_strings(&bytes, 6);
                            extract_iocs_from_text(&lossy, &mut ips, &mut urls);
                        }
                    }
                }
                if total_pkts > 0 {
                    if !all_beacons.is_empty() {
                        findings.insert(format!("network:periodic_c2_beaconing ({})", all_beacons.len()));
                    }
                    if !all_ja3.is_empty() {
                        findings.insert("network:tls_client_hello_ja3_captured".to_string());
                    }
                    pcap_summary = Some(PcapFlowSummary {
                        total_packets: total_pkts,
                        unique_flows: all_flows.into_iter().take(50).collect(),
                        dns_queries: all_dns.into_iter().collect(),
                        tls_ja3_fingerprints: all_ja3.into_iter().collect(),
                        beacon_suspects: all_beacons.into_iter().collect(),
                    });
                }
            }
        }

        let high_entropy_alerts = artifacts
            .iter()
            .filter(|a| a.packed_or_encrypted_suspect)
            .count();
        let yara_matches: usize = artifacts.iter().map(|a| a.yara_hits.len()).sum();

        for a in &artifacts {
            if a.packed_or_encrypted_suspect || !a.packed_sections.is_empty() {
                findings.insert(format!("binary:high_entropy_packed ({})", a.path));
            }
            if a.file_type.starts_with("ELF") || a.file_type.starts_with("PE/MZ") {
                findings.insert(format!("binary:executable_dropped ({})", a.path));
            }
            if !a.suspicious_imports.is_empty() {
                findings.insert(format!(
                    "binary:suspicious_apis ({} -> {})",
                    a.path,
                    a.suspicious_imports.join(",")
                ));
            }
            if !a.decoded_obfuscated_iocs.is_empty() {
                findings.insert(format!(
                    "obfuscation:xor_or_b64_iocs_decoded ({})",
                    a.path
                ));
            }
            for hit in &a.yara_hits {
                findings.insert(format!("signature:{}", hit));
            }
        }

        timeline.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));

        // Build MITRE ATT&CK technique mapping
        let mitre_techniques = build_mitre_mapping(
            &findings,
            &executed,
            &artifacts,
            pcap_summary.as_ref(),
            carved_payload_count,
        );

        // Compute deterministic risk score (0..=100)
        let mut score: u32 = 0;
        score += (high_entropy_alerts as u32) * 20;
        score += (yara_matches as u32) * 30;
        if findings.iter().any(|f| f.contains("syscall:memfd_exec")) {
            score += 30;
        }
        if findings.iter().any(|f| f.contains("syscall:ptrace")) || findings.iter().any(|f| f.contains("AntiVM") || f.contains("AntiDebug")) {
            score += 15;
        }
        if findings.iter().any(|f| f.contains("binary:suspicious_apis")) {
            score += 20;
        }
        if findings.iter().any(|f| f.contains("obfuscation:xor_or_b64")) {
            score += 25;
        }
        if findings.iter().any(|f| f.contains("network:c2_https_beacon_captured")) {
            score += 25;
        } else if findings.iter().any(|f| f.contains("network:fakenet_beacon_captured")) {
            score += 15;
        }
        if findings.iter().any(|f| f.contains("network:periodic_c2_beaconing")) {
            score += 25;
        }
        if !urls.is_empty() || !ips.is_empty() {
            score += 10;
        }
        let risk_score = score.min(100) as u8;
        let verdict = if risk_score >= 60 {
            "MALICIOUS"
        } else if risk_score >= 25 {
            "SUSPICIOUS"
        } else {
            "BENIGN"
        }
        .to_string();

        Ok(Self {
            case_name: case.metadata.case_name.clone(),
            generated_at: now_rfc3339(),
            risk_score,
            verdict,
            behavioral_findings: findings.into_iter().collect(),
            executed_commands: executed.into_iter().collect(),
            artifacts,
            extracted_ips: ips.into_iter().collect(),
            extracted_urls: urls.into_iter().collect(),
            extracted_domains: domains.into_iter().collect(),
            high_entropy_alerts,
            yara_matches,
            mitre_techniques,
            pcap_summary,
            attack_timeline: timeline,
            stix_bundle_path: None,
        })
    }

    pub fn analyze_case(case: &Case) -> Result<Self> {
        Self::analyze_case_with_yara(case, None)
    }

    /// Save triage JSON + STIX 2.1 IOC Bundle under `<case>/reports/`.
    pub fn save(&mut self, case: &Case) -> Result<PathBuf> {
        let reports_dir = case.reports_dir();
        fs::create_dir_all(&reports_dir)?;
        let stix_path = reports_dir.join(format!("{}_stix2.json", case.metadata.case_name));
        let stix_bundle = build_stix2_bundle(self);
        fs::write(&stix_path, serde_json::to_string_pretty(&stix_bundle)?)?;
        self.stix_bundle_path = Some(stix_path.to_string_lossy().to_string());

        let out_path = reports_dir.join(format!("{}_triage.json", case.metadata.case_name));
        let json = serde_json::to_string_pretty(self)?;
        fs::write(&out_path, json)?;
        Ok(out_path)
    }
}

/// Pure-Rust ELF64 `PT_LOAD` RAM segment scanner (+ optional `volatility3` CLI invocation).
fn analyze_elf_ram_dump(
    path: &Path,
    yara_rules: Option<&Path>,
    ips: &mut BTreeSet<String>,
    urls: &mut BTreeSet<String>,
    findings: &mut BTreeSet<String>,
) -> (Vec<String>, Vec<String>) {
    let mut hits = Vec::new();
    let mut obfuscated = BTreeSet::new();
    if let Some(rules) = yara_rules {
        hits.extend(run_yara_cli(path, rules));
    }

    if let Ok(out) = Command::new("volatility3")
        .args(["-q", "-f"])
        .arg(path)
        .arg("linux.pslist")
        .output()
    {
        if out.status.success() {
            findings.insert("memory:volatility3_linux_pslist_succeeded".to_string());
        }
    }

    if let Ok(mut f) = File::open(path) {
        let mut ehdr = [0u8; 64];
        if f.read_exact(&mut ehdr).is_ok() && ehdr.starts_with(b"\x7fELF") && ehdr[4] == 2 {
            let e_phoff = u64::from_le_bytes(ehdr[32..40].try_into().unwrap_or([0; 8]));
            let e_phentsize = u16::from_le_bytes(ehdr[54..56].try_into().unwrap_or([0; 2])) as u64;
            let e_phnum = u16::from_le_bytes(ehdr[56..58].try_into().unwrap_or([0; 2])) as u64;

            for i in 0..e_phnum.min(64) {
                let off = e_phoff + i * e_phentsize;
                if f.seek(SeekFrom::Start(off)).is_err() {
                    break;
                }
                let mut phdr = [0u8; 56];
                if f.read_exact(&mut phdr).is_err() {
                    break;
                }
                let p_type = u32::from_le_bytes(phdr[0..4].try_into().unwrap_or([0; 4]));
                if p_type == 1 {
                    let p_offset = u64::from_le_bytes(phdr[8..16].try_into().unwrap_or([0; 8]));
                    let p_filesz = u64::from_le_bytes(phdr[32..40].try_into().unwrap_or([0; 8]));
                    let read_len = (p_filesz as usize).min(16 * 1024 * 1024);
                    if read_len > 0 && f.seek(SeekFrom::Start(p_offset)).is_ok() {
                        let mut seg = vec![0u8; read_len];
                        if let Ok(n) = f.read(&mut seg) {
                            seg.truncate(n);
                            hits.extend(scan_bytes_builtin_signatures(&seg));
                            let ascii = extract_ascii_strings(&seg, 8);
                            extract_iocs_from_text(&ascii, ips, urls);
                            for d in decode_obfuscated_iocs(&seg, ips, urls) {
                                obfuscated.insert(d);
                            }
                        }
                    }
                }
            }
        } else {
            let mut buf = vec![0u8; 4 * 1024 * 1024];
            let _ = f.seek(SeekFrom::Start(0));
            if let Ok(n) = f.read(&mut buf) {
                buf.truncate(n);
                hits.extend(scan_bytes_builtin_signatures(&buf));
            }
        }
    }

    hits.sort();
    hits.dedup();
    (hits, obfuscated.into_iter().collect())
}

/// Extract process launches (`execve`), network connects (`connect`), fileless `memfd_create`,
/// and `ptrace` anti-debug indicators from `logs/syscalls.trace`.
pub fn analyze_syscall_trace(
    trace_path: &Path,
    executed: &mut BTreeSet<String>,
    ips: &mut BTreeSet<String>,
    findings: &mut BTreeSet<String>,
) {
    let Ok(content) = fs::read_to_string(trace_path) else {
        return;
    };
    for line in content.lines() {
        if line.contains("execve(") {
            if let Some(start) = line.find("execve(\"") {
                let rest = &line[start + 8..];
                if let Some(end) = rest.find('"') {
                    executed.insert(rest[..end].to_string());
                }
            }
        } else if line.contains("memfd_create(") {
            findings.insert("syscall:memfd_exec_or_anonymous_file".to_string());
        } else if line.contains("ptrace(") {
            findings.insert("syscall:ptrace_attempted".to_string());
        } else if line.contains("connect(") && line.contains("sin_addr=inet_addr(\"") {
            if let Some(s) = line.split("sin_addr=inet_addr(\"").nth(1) {
                if let Some(end) = s.find('"') {
                    let ip_str = &s[..end];
                    if let Ok(ip) = ip_str.parse::<std::net::Ipv4Addr>() {
                        if !ip.is_loopback() && !ip.is_unspecified() {
                            ips.insert(ip_str.to_string());
                            findings.insert(format!("syscall:outbound_connect ({})", ip_str));
                        }
                    }
                }
            }
        }
    }
}

fn scan_payload_dir(
    label: &str,
    root: &Path,
    current: &Path,
    out: &mut Vec<TriagedArtifact>,
    yara_rules: Option<&Path>,
    ips: &mut BTreeSet<String>,
    urls: &mut BTreeSet<String>,
) -> Result<()> {
    for entry in fs::read_dir(current)?.flatten() {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if p.is_symlink() {
            continue;
        }
        if p.is_dir() {
            scan_payload_dir(label, root, &p, out, yara_rules, ips, urls)?;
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
            let (binary_arch, suspicious_imports, packed_sections) = inspect_pe_or_elf(&buf);
            let ascii = extract_ascii_strings(&buf, 8);
            extract_iocs_from_text(&ascii, ips, urls);
            let decoded_obfuscated_iocs = decode_obfuscated_iocs(&buf, ips, urls);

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
                binary_arch,
                suspicious_imports,
                packed_sections,
                decoded_obfuscated_iocs,
            });
        }
    }
    Ok(())
}

/// Inspect PE/COFF (MZ) or ELF headers, per-section entropy, and suspicious API imports.
fn inspect_pe_or_elf(bytes: &[u8]) -> (Option<String>, Vec<String>, Vec<String>) {
    let mut imports = BTreeSet::new();
    let mut packed_sections = Vec::new();
    let mut arch: Option<String> = None;

    if bytes.starts_with(b"MZ") && bytes.len() > 0x44 {
        let pe_off = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap_or([0; 4])) as usize;
        if pe_off + 24 <= bytes.len() && &bytes[pe_off..pe_off + 4] == b"PE\x00\x00" {
            let machine = u16::from_le_bytes([bytes[pe_off + 4], bytes[pe_off + 5]]);
            let num_sec = u16::from_le_bytes([bytes[pe_off + 6], bytes[pe_off + 7]]) as usize;
            let opt_size = u16::from_le_bytes([bytes[pe_off + 20], bytes[pe_off + 21]]) as usize;
            arch = Some(match machine {
                0x8664 => "PE32+ (x86_64)".to_string(),
                0x014c => "PE32 (x86)".to_string(),
                0xaa64 => "PE32+ (ARM64)".to_string(),
                other => format!("PE (0x{:04x})", other),
            });
            let mut sec_off = pe_off + 24 + opt_size;
            for _ in 0..num_sec.min(32) {
                if sec_off + 40 > bytes.len() {
                    break;
                }
                let raw_name = &bytes[sec_off..sec_off + 8];
                let sname = String::from_utf8_lossy(raw_name).trim_end_matches('\0').to_string();
                let raw_size = u32::from_le_bytes(bytes[sec_off + 16..sec_off + 20].try_into().unwrap_or([0; 4])) as usize;
                let raw_ptr = u32::from_le_bytes(bytes[sec_off + 20..sec_off + 24].try_into().unwrap_or([0; 4])) as usize;
                if sname.to_ascii_uppercase().contains("UPX") || sname.contains("vmp") || sname.contains("themida") {
                    packed_sections.push(format!("{} (packer section)", sname));
                } else if raw_size > 256 && raw_ptr + raw_size <= bytes.len() {
                    let ent = shannon_entropy(&bytes[raw_ptr..raw_ptr + raw_size]);
                    if ent >= 7.0 {
                        packed_sections.push(format!("{} (entropy={:.2})", sname, ent));
                    }
                }
                sec_off += 40;
            }
        }
        let win_apis = [
            "VirtualAllocEx", "VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread",
            "NtUnmapViewOfSection", "SetWindowsHookEx", "URLDownloadToFile",
            "InternetOpen", "WinHttpConnect", "IsDebuggerPresent",
            "CheckRemoteDebuggerPresent", "CryptEncrypt", "BCryptEncrypt",
            "WinExec", "ShellExecute", "RegSetValueEx",
        ];
        for api in &win_apis {
            if bytes.windows(api.len()).any(|w| w == api.as_bytes()) {
                imports.insert((*api).to_string());
            }
        }
    } else if bytes.starts_with(b"\x7fELF") && bytes.len() >= 64 {
        let class = if bytes[4] == 2 { "ELF64" } else { "ELF32" };
        let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
        let march = match e_machine {
            62 => "x86_64",
            183 => "aarch64",
            3 => "x86",
            40 => "ARM",
            _ => "other",
        };
        arch = Some(format!("{} ({})", class, march));
        if bytes[4] == 2 {
            let e_shoff = u64::from_le_bytes(bytes[40..48].try_into().unwrap_or([0; 8])) as usize;
            let e_shentsize = u16::from_le_bytes([bytes[58], bytes[59]]) as usize;
            let e_shnum = u16::from_le_bytes([bytes[60], bytes[61]]) as usize;
            for i in 0..e_shnum.min(48) {
                let off = e_shoff.saturating_add(i * e_shentsize);
                if off + 40 > bytes.len() {
                    break;
                }
                let sh_offset = u64::from_le_bytes(bytes[off + 24..off + 32].try_into().unwrap_or([0; 8])) as usize;
                let sh_size = u64::from_le_bytes(bytes[off + 32..off + 40].try_into().unwrap_or([0; 8])) as usize;
                if sh_size > 256 && sh_offset.saturating_add(sh_size) <= bytes.len() {
                    let ent = shannon_entropy(&bytes[sh_offset..sh_offset + sh_size]);
                    if ent >= 7.1 {
                        packed_sections.push(format!("sh[{}] (entropy={:.2})", i, ent));
                    }
                }
            }
        }
        let elf_syms = [
            "ptrace", "memfd_create", "dlopen", "execveat", "init_module",
            "finit_module", "mprotect", "process_vm_writev", "LD_PRELOAD",
        ];
        for sym in &elf_syms {
            if bytes.windows(sym.len()).any(|w| w == sym.as_bytes()) {
                imports.insert((*sym).to_string());
            }
        }
    }

    (arch, imports.into_iter().collect(), packed_sections)
}

/// Single-pass O(N) differential single-byte XOR bruteforce (keys 1..=255) + Base64 URL decoder.
pub fn decode_obfuscated_iocs(
    bytes: &[u8],
    ips: &mut BTreeSet<String>,
    urls: &mut BTreeSet<String>,
) -> Vec<String> {
    let mut results = BTreeSet::new();
    let scan = &bytes[..bytes.len().min(256 * 1024)];

    let anchors: &[&[u8]] = &[b"http://", b"https://", b"/bin/sh"];
    for anchor in anchors {
        if scan.len() < anchor.len() {
            continue;
        }
        for i in 0..=scan.len() - anchor.len() {
            let key = scan[i] ^ anchor[0];
            if key == 0 {
                continue;
            }
            if anchor
                .iter()
                .enumerate()
                .all(|(j, &expected)| (scan[i + j] ^ key) == expected)
            {
                let mut dec = Vec::new();
                for &b in &scan[i..(i + 96).min(scan.len())] {
                    let ch = b ^ key;
                    if (0x20..=0x7e).contains(&ch) {
                        dec.push(ch);
                    } else {
                        break;
                    }
                }
                if dec.len() >= anchor.len() {
                    let decoded_str = String::from_utf8_lossy(&dec).to_string();
                    extract_iocs_from_text(&decoded_str, ips, urls);
                    results.insert(format!("xor(0x{:02x}): {}", key, decoded_str));
                    if results.len() >= 16 {
                        return results.into_iter().collect();
                    }
                }
            }
        }
    }

    // Also scan for Base64-encoded http:// ("aHR0cDov") or https:// ("aHR0cHM6")
    for pat in &[b"aHR0cDov" as &[u8], b"aHR0cHM6"] {
        if let Some(pos) = scan.windows(pat.len()).position(|w| w == *pat) {
            let b64_slice = &scan[pos..(pos + 128).min(scan.len())];
            let b64_chars: Vec<u8> = b64_slice
                .iter()
                .copied()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/' || *c == b'=')
                .collect();
            if let Some(decoded) = decode_base64_ascii(&b64_chars) {
                let s = String::from_utf8_lossy(&decoded).to_string();
                extract_iocs_from_text(&s, ips, urls);
                results.insert(format!("base64: {}", s));
            }
        }
    }

    results.into_iter().collect()
}

fn decode_base64_ascii(input: &[u8]) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let trimmed: Vec<u8> = input.iter().copied().filter(|&b| b != b'=').collect();
    if trimmed.len() < 4 {
        return None;
    }
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in trimmed {
        let v = val(b)? as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

/// Pure-Rust libpcap analyzer extracting unique flows, DNS queries, TLS ClientHello SNI & JA3,
/// HTTP hosts/URIs, and low-jitter periodic C2 beaconing intervals.
pub fn analyze_pcap_file(
    path: &Path,
    ips: &mut BTreeSet<String>,
    urls: &mut BTreeSet<String>,
    domains: &mut BTreeSet<String>,
) -> Option<PcapFlowSummary> {
    let bytes = fs::read(path).ok()?;
    if bytes.len() < 24 {
        return None;
    }
    let magic_le = u32::from_le_bytes(bytes[0..4].try_into().ok()?);
    let little = match magic_le {
        0xa1b2_c3d4 | 0xa1b2_3c4d => true,
        0xd4c3_b2a1 | 0x4d3c_b2a1 => false,
        _ => return None,
    };
    let read_u32 = |s: &[u8]| -> u32 {
        let arr: [u8; 4] = s.try_into().unwrap_or([0; 4]);
        if little { u32::from_le_bytes(arr) } else { u32::from_be_bytes(arr) }
    };
    let link_type = read_u32(&bytes[20..24]);

    let mut pos = 24usize;
    let mut total_packets = 0usize;
    let mut unique_flows = BTreeSet::new();
    let mut dns_queries = BTreeSet::new();
    let mut tls_ja3 = BTreeSet::new();
    let mut dst_timestamps: BTreeMap<String, Vec<f64>> = BTreeMap::new();

    while pos + 16 <= bytes.len() {
        let ts_sec = read_u32(&bytes[pos..pos + 4]) as f64;
        let ts_usec = read_u32(&bytes[pos + 4..pos + 8]) as f64;
        let incl_len = read_u32(&bytes[pos + 8..pos + 12]) as usize;
        pos += 16;
        if pos + incl_len > bytes.len() {
            break;
        }
        let pkt = &bytes[pos..pos + incl_len];
        pos += incl_len;
        total_packets += 1;

        let (ethertype, l3_off) = match link_type {
            1 if pkt.len() >= 14 => (u16::from_be_bytes([pkt[12], pkt[13]]), 14usize),
            113 if pkt.len() >= 16 => (u16::from_be_bytes([pkt[14], pkt[15]]), 16usize),
            _ => continue,
        };
        if ethertype != 0x0800 || pkt.len() < l3_off + 20 {
            continue;
        }
        let ip = &pkt[l3_off..];
        let ihl = ((ip[0] & 0x0f) as usize) * 4;
        if ihl < 20 || ip.len() < ihl {
            continue;
        }
        let proto = ip[9];
        let src_ip = std::net::Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
        let dst_ip = std::net::Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
        if !dst_ip.is_loopback() && !dst_ip.is_unspecified() && ip[16] != 255 {
            ips.insert(dst_ip.to_string());
        }
        let l4 = &ip[ihl..];
        let ts = ts_sec + ts_usec / 1_000_000.0;

        if proto == 6 && l4.len() >= 20 {
            let sport = u16::from_be_bytes([l4[0], l4[1]]);
            let dport = u16::from_be_bytes([l4[2], l4[3]]);
            let doff = ((l4[12] >> 4) as usize) * 4;
            let flags = l4[13];
            unique_flows.insert(format!("TCP {}:{} -> {}:{}", src_ip, sport, dst_ip, dport));
            if (flags & 0x02) != 0 && (flags & 0x10) == 0 {
                dst_timestamps
                    .entry(format!("{}:{}", dst_ip, dport))
                    .or_default()
                    .push(ts);
            }
            if doff >= 20 && l4.len() > doff {
                let app = &l4[doff..];
                if let Some((sni_opt, ja3)) = extract_tls_client_hello(app) {
                    let host = sni_opt.clone().unwrap_or_else(|| dst_ip.to_string());
                    if let Some(ref sni) = sni_opt {
                        domains.insert(sni.clone());
                    }
                    tls_ja3.insert(format!("{} [ja3:{}]", host, ja3));
                } else {
                    let app_str = String::from_utf8_lossy(app);
                    if app_str.starts_with("GET ") || app_str.starts_with("POST ") || app_str.starts_with("PUT ") || app_str.starts_with("HEAD ") {
                        let uri = app_str.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("/");
                        if let Some(host_line) = app_str.lines().find(|l| l.to_ascii_lowercase().starts_with("host:")) {
                            if let Some((_, host_val)) = host_line.split_once(':') {
                                let h = host_val.trim();
                                domains.insert(h.to_string());
                                urls.insert(format!("http://{}{}", h, uri));
                            }
                        }
                    }
                }
            }
        } else if proto == 17 && l4.len() >= 8 {
            let sport = u16::from_be_bytes([l4[0], l4[1]]);
            let dport = u16::from_be_bytes([l4[2], l4[3]]);
            unique_flows.insert(format!("UDP {}:{} -> {}:{}", src_ip, sport, dst_ip, dport));
            if dport == 53 && l4.len() > 20 && (l4[10] & 0x80) == 0 {
                if let Some(qname) = parse_dns_qname(&l4[8..]) {
                    domains.insert(qname.clone());
                    dns_queries.insert(qname);
                }
            }
        }
    }

    // Periodicity / Beaconing detector (low-jitter regular intervals)
    let mut beacon_suspects = Vec::new();
    for (target, mut times) in dst_timestamps {
        if times.len() >= 5 {
            times.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            let deltas: Vec<f64> = times.windows(2).map(|w| w[1] - w[0]).filter(|&d| d > 0.05).collect();
            if deltas.len() >= 4 {
                let mean = deltas.iter().sum::<f64>() / deltas.len() as f64;
                if mean >= 0.25 {
                    let var = deltas.iter().map(|d| (d - mean).powi(2)).sum::<f64>() / deltas.len() as f64;
                    let cv = var.sqrt() / mean;
                    if cv < 0.25 {
                        beacon_suspects.push(format!("{} (interval={:.2}s, cv={:.2}, count={})", target, mean, cv, times.len()));
                    }
                }
            }
        }
    }

    Some(PcapFlowSummary {
        total_packets,
        unique_flows: unique_flows.into_iter().collect(),
        dns_queries: dns_queries.into_iter().collect(),
        tls_ja3_fingerprints: tls_ja3.into_iter().collect(),
        beacon_suspects,
    })
}

fn parse_dns_qname(dns: &[u8]) -> Option<String> {
    if dns.len() < 13 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels = Vec::new();
    while pos < dns.len() {
        let len = dns[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len >= 64 || pos + len > dns.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&dns[pos..pos + len]).to_string());
        pos += len;
    }
    if labels.is_empty() {
        None
    } else {
        Some(labels.join("."))
    }
}

fn build_mitre_mapping(
    findings: &BTreeSet<String>,
    executed: &BTreeSet<String>,
    artifacts: &[TriagedArtifact],
    pcap: Option<&PcapFlowSummary>,
    carved_count: usize,
) -> Vec<MitreTechnique> {
    let mut out = Vec::new();
    if !executed.is_empty() {
        out.push(MitreTechnique {
            id: "T1059".to_string(),
            tactic: "Execution".to_string(),
            name: "Command and Scripting Interpreter".to_string(),
            evidence: format!("{} executed process(es) traced", executed.len()),
        });
    }
    if findings.iter().any(|f| f.contains("network:c2_https_beacon") || f.contains("network:fakenet_beacon") || f.contains("tls_client_hello_ja3")) {
        out.push(MitreTechnique {
            id: "T1071.001".to_string(),
            tactic: "Command and Control".to_string(),
            name: "Application Layer Protocol: Web Protocols".to_string(),
            evidence: "HTTP/HTTPS C2 or TLS ClientHello observed".to_string(),
        });
    }
    if pcap.map(|p| !p.dns_queries.is_empty()).unwrap_or(false) || findings.iter().any(|f| f.contains("dns")) {
        out.push(MitreTechnique {
            id: "T1071.004".to_string(),
            tactic: "Command and Control".to_string(),
            name: "Application Layer Protocol: DNS".to_string(),
            evidence: "DNS lookup activity recorded".to_string(),
        });
    }
    if artifacts.iter().any(|a| a.packed_or_encrypted_suspect || !a.packed_sections.is_empty() || !a.decoded_obfuscated_iocs.is_empty()) {
        out.push(MitreTechnique {
            id: "T1027".to_string(),
            tactic: "Defense Evasion".to_string(),
            name: "Obfuscated Files or Information".to_string(),
            evidence: "High-entropy packed section or XOR/Base64 hidden IOC".to_string(),
        });
    }
    if findings.iter().any(|f| f.contains("memfd_exec") || f.contains("VirtualAllocEx") || f.contains("CreateRemoteThread") || f.contains("WriteProcessMemory")) {
        out.push(MitreTechnique {
            id: "T1055".to_string(),
            tactic: "Defense Evasion / Privilege Escalation".to_string(),
            name: "Process Injection".to_string(),
            evidence: "memfd_create or Win32 process injection APIs detected".to_string(),
        });
    }
    if findings.iter().any(|f| f.contains("ptrace") || f.contains("AntiVM") || f.contains("AntiDebug") || f.contains("IsDebuggerPresent")) {
        out.push(MitreTechnique {
            id: "T1497".to_string(),
            tactic: "Defense Evasion / Discovery".to_string(),
            name: "Virtualization/Sandbox Evasion".to_string(),
            evidence: "Anti-debug (ptrace/IsDebuggerPresent) or hypervisor check".to_string(),
        });
    }
    if carved_count > 0 || pcap.map(|p| !p.beacon_suspects.is_empty()).unwrap_or(false) {
        out.push(MitreTechnique {
            id: "T1041".to_string(),
            tactic: "Exfiltration".to_string(),
            name: "Exfiltration Over C2 Channel".to_string(),
            evidence: format!("{} carved payload(s) or periodic C2 beacon flows", carved_count),
        });
    }
    out
}

fn build_stix2_bundle(report: &TriageReport) -> serde_json::Value {
    let mut objects = Vec::new();
    for ip in &report.extracted_ips {
        objects.push(serde_json::json!({
            "type": "indicator",
            "spec_version": "2.1",
            "id": format!("indicator--{}", uuid::Uuid::new_v4()),
            "created": report.generated_at,
            "modified": report.generated_at,
            "name": format!("Observed IPv4: {}", ip),
            "pattern": format!("[ipv4-addr:value = '{}']", ip),
            "pattern_type": "stix",
            "valid_from": report.generated_at,
        }));
    }
    for dom in &report.extracted_domains {
        objects.push(serde_json::json!({
            "type": "indicator",
            "spec_version": "2.1",
            "id": format!("indicator--{}", uuid::Uuid::new_v4()),
            "created": report.generated_at,
            "modified": report.generated_at,
            "name": format!("Observed Domain: {}", dom),
            "pattern": format!("[domain-name:value = '{}']", dom),
            "pattern_type": "stix",
            "valid_from": report.generated_at,
        }));
    }
    for url in &report.extracted_urls {
        objects.push(serde_json::json!({
            "type": "indicator",
            "spec_version": "2.1",
            "id": format!("indicator--{}", uuid::Uuid::new_v4()),
            "created": report.generated_at,
            "modified": report.generated_at,
            "name": format!("Observed URL: {}", url),
            "pattern": format!("[url:value = '{}']", url),
            "pattern_type": "stix",
            "valid_from": report.generated_at,
        }));
    }
    for art in &report.artifacts {
        if art.packed_or_encrypted_suspect || !art.yara_hits.is_empty() || !art.suspicious_imports.is_empty() {
            objects.push(serde_json::json!({
                "type": "indicator",
                "spec_version": "2.1",
                "id": format!("indicator--{}", uuid::Uuid::new_v4()),
                "created": report.generated_at,
                "modified": report.generated_at,
                "name": format!("Suspicious Artifact: {}", art.path),
                "pattern": format!("[file:hashes.'SHA-256' = '{}']", art.sha256),
                "pattern_type": "stix",
                "valid_from": report.generated_at,
            }));
        }
    }
    for m in &report.mitre_techniques {
        objects.push(serde_json::json!({
            "type": "attack-pattern",
            "spec_version": "2.1",
            "id": format!("attack-pattern--{}", uuid::Uuid::new_v4()),
            "name": format!("{} ({})", m.name, m.id),
            "description": m.evidence,
            "external_references": [{"source_name": "mitre-attack", "external_id": m.id}],
        }));
    }
    serde_json::json!({
        "type": "bundle",
        "id": format!("bundle--{}", uuid::Uuid::new_v4()),
        "objects": objects,
    })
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
    } else if bytes
        .iter()
        .all(|&b| b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7e).contains(&b))
    {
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
    for token in text.split(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']' | ',' | ';')
    }) {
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
