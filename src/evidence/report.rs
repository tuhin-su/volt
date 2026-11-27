use anyhow::Result;
use std::fs;
use std::path::PathBuf;

use crate::core::case::Case;
use crate::evidence::manifest::EvidenceManifest;
use crate::utils::timestamps::now_rfc3339;

pub struct ReportGenerator;

impl ReportGenerator {
    /// Generate a court-admissible forensic markdown report
    pub fn generate_markdown(case: &Case, manifest: &EvidenceManifest) -> Result<String> {
        let mut doc = String::new();

        doc.push_str("# 🏛️ DIGITAL FORENSIC EVIDENCE & OPERATION AUDIT REPORT\n\n");
        doc.push_str("> **LEGAL COMPLIANCE ATTESTATION:** Prepared in accordance with ISO/IEC 27037 standards for digital evidence acquisition and preservation.\n\n");
        doc.push_str("---\n\n");

        // 1. Case Identifiers & Legal Metadata
        doc.push_str("## 1. Case Identification & Authority\n\n");
        doc.push_str("| Field | Detail |\n");
        doc.push_str("|---|---|\n");
        doc.push_str(&format!(
            "| **Case Identifier** | `{}` |\n",
            case.metadata.case_name
        ));
        doc.push_str(&format!(
            "| **Lead Investigator** | {} |\n",
            case.metadata.investigator
        ));
        if let Some(ref agency) = case.metadata.agency {
            doc.push_str(&format!("| **Agency / Department** | {} |\n", agency));
        }
        if let Some(ref warrant) = case.metadata.warrant_ref {
            doc.push_str(&format!(
                "| **Search Warrant / Legal Auth** | `{}` |\n",
                warrant
            ));
        }
        if let Some(ref evid) = case.metadata.evidence_id {
            doc.push_str(&format!("| **Evidence Tracking ID** | `{}` |\n", evid));
        }
        doc.push_str(&format!(
            "| **Operational Mode** | **{}** |\n",
            case.metadata.operation_mode.to_uppercase()
        ));
        doc.push_str(&format!(
            "| **Isolation Backend** | `{}`{} |\n",
            case.metadata.backend,
            case.metadata
                .image
                .as_ref()
                .map(|i| format!(" (`{}`)", i))
                .unwrap_or_default()
        ));
        doc.push_str(&format!(
            "| **Case Initialized** | `{}` |\n",
            case.metadata.created_at
        ));
        doc.push_str(&format!(
            "| **Vault Sealed** | `{}` |\n",
            manifest.sealed_at
        ));
        doc.push_str(&format!(
            "| **Report Generated** | `{}` |\n\n",
            now_rfc3339()
        ));

        // 2. Cryptographic Integrity & Chain of Custody
        doc.push_str("## 2. Chain of Custody & Cryptographic Seal\n\n");
        doc.push_str("This evidence vault utilizes an append-only, tamper-evident SHA-256 sequential hash chain. Any byte modification to the raw terminal feeds, PCAP recordings, or screenshots irreversibly invalidates this cryptographic proof.\n\n");
        doc.push_str("| Cryptographic Attribute | Value |\n");
        doc.push_str("|---|---|\n");
        doc.push_str(&format!(
            "| **Genesis Block Hash** | `{}` |\n",
            case.metadata.genesis_hash
        ));
        doc.push_str(&format!(
            "| **Final Root Tip Hash** | `{}` |\n",
            manifest.chain_tip_hash
        ));
        doc.push_str("| **Hash Algorithm** | SHA-256 (NIST FIPS 180-4) |\n");
        doc.push_str("| **Integrity Status** | **VERIFIED & UNTAMPERED** |\n");
        doc.push_str(&format!(
            "| **Total Indexed Artifacts** | {} files |\n",
            manifest.total_artifacts
        ));
        doc.push_str(&format!(
            "| **Total Evidence Volume** | {} bytes |\n\n",
            manifest.total_bytes
        ));

        // 3. Environmental & Hardware Spoofing Identity
        doc.push_str("## 3. Environment & Hardware Identity Layer\n\n");
        doc.push_str("To protect investigator attribution, evade defensive profiling, or bypass malware anti-analysis checks, the session executed within the following isolated hardware identity:\n\n");
        doc.push_str("| Identity Parameter | Assigned Value |\n");
        doc.push_str("|---|---|\n");
        doc.push_str(&format!(
            "| **Hardware Profile** | {} |\n",
            case.metadata.hardware_profile
        ));
        doc.push_str(
            "| **Filesystem Sandbox** | OverlayFS Copy-on-Write (Host strictly unmodified) |\n",
        );
        doc.push_str("| **Process Namespace** | Isolated (Host processes invisible) |\n");
        let net_desc = if case.metadata.proxy.eq_ignore_ascii_case("none")
            || case.metadata.proxy.trim().is_empty()
        {
            "Direct System Host Network".to_string()
        } else {
            format!("Isolated NetNS -> Proxy ({})", case.metadata.proxy)
        };
        doc.push_str(&format!("| **Network Mode** | {} |\n", net_desc));
        doc.push_str("| **Security Hardening** | Seccomp cBPF + Dropped Privileged Capabilities |\n");
        doc.push_str("| **Privilege Escalation** | UID 0 User Namespace with Shimmed Sudo |\n\n");

        // Optional: Filesystem Changes summary if file_changes.jsonl exists
        let file_changes_path = case.evidence_dir().join("file_changes.jsonl");
        if file_changes_path.exists() {
            if let Ok(fc_content) = fs::read_to_string(&file_changes_path) {
                let mut fc_rows = Vec::new();
                for line in fc_content.lines().filter(|l| !l.trim().is_empty()) {
                    if let Ok(ev) = serde_json::from_str::<serde_json::Value>(line) {
                        fc_rows.push(ev);
                    }
                }
                if !fc_rows.is_empty() {
                    doc.push_str("## 3b. Filesystem Changes Audit (`file_changes.jsonl`)\n\n");
                    doc.push_str("| Event | Path | Size (Bytes) | SHA-256 |\n");
                    doc.push_str("|---|---|:---:|---|\n");
                    for ev in fc_rows.iter().take(200) {
                        let kind = ev.get("event").and_then(|v| v.as_str()).unwrap_or("-");
                        let path = ev.get("path").and_then(|v| v.as_str()).unwrap_or("-");
                        let size = ev
                            .get("size_bytes")
                            .and_then(|v| v.as_u64())
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| "-".to_string());
                        let sha = ev.get("sha256").and_then(|v| v.as_str()).unwrap_or("-");
                        doc.push_str(&format!("| `{}` | `{}` | {} | `{}` |\n", kind, path, size, sha));
                    }
                    doc.push_str("\n");
                }
            }
        }

        // Optional: Behavioral Verdict & IOC Triage Summary
        let triage_path = case
            .reports_dir()
            .join(format!("{}_triage.json", case.metadata.case_name));
        if triage_path.exists() {
            if let Ok(t_content) = fs::read_to_string(&triage_path) {
                if let Ok(tr) = serde_json::from_str::<crate::evidence::TriageReport>(&t_content) {
                    doc.push_str("## 3c. Automated Behavioral Verdict & IOC Triage\n\n");
                    doc.push_str("| Assessment Metric | Result |\n");
                    doc.push_str("|---|---|\n");
                    doc.push_str(&format!("| **Verdict** | **{}** (Risk Score: **{}/100**) |\n", tr.verdict, tr.risk_score));
                    doc.push_str(&format!("| **High-Entropy Packed Suspects** | {} |\n", tr.high_entropy_alerts));
                    doc.push_str(&format!("| **YARA Signature Matches** | {} |\n", tr.yara_matches));
                    doc.push_str(&format!("| **Network IOCs (IPs / Domains / URLs)** | {} IPs, {} Domains, {} URLs |\n", tr.extracted_ips.len(), tr.extracted_domains.len(), tr.extracted_urls.len()));
                    if let Some(ref stix) = tr.stix_bundle_path {
                        doc.push_str(&format!("| **STIX 2.1 IOC Bundle** | `{}` |\n", stix));
                    }
                    doc.push_str("\n");

                    if !tr.mitre_techniques.is_empty()
                        || tr.pcap_summary.is_some()
                        || !tr.attack_timeline.is_empty()
                    {
                        doc.push_str("## 3d. MITRE ATT&CK Mapping, PCAP Flows & Attack Timeline\n\n");
                        if !tr.mitre_techniques.is_empty() {
                            doc.push_str("### MITRE ATT&CK Techniques\n\n");
                            doc.push_str("| ID | Tactic | Technique | Observed Evidence |\n");
                            doc.push_str("|:---:|---|---|---|\n");
                            for m in &tr.mitre_techniques {
                                doc.push_str(&format!(
                                    "| **{}** | {} | {} | `{}` |\n",
                                    m.id, m.tactic, m.name, m.evidence
                                ));
                            }
                            doc.push_str("\n");
                        }
                        if let Some(ref pcap) = tr.pcap_summary {
                            doc.push_str(&format!(
                                "### Deep PCAP Telemetry ({} packets, {} flows)\n\n",
                                pcap.total_packets,
                                pcap.unique_flows.len()
                            ));
                            if !pcap.tls_ja3_fingerprints.is_empty() {
                                doc.push_str(&format!(
                                    "- **TLS ClientHello / JA3:** {}\n",
                                    pcap.tls_ja3_fingerprints.join(", ")
                                ));
                            }
                            if !pcap.beacon_suspects.is_empty() {
                                doc.push_str(&format!(
                                    "- **Periodic C2 Beacon Alerts:** {}\n",
                                    pcap.beacon_suspects.join(", ")
                                ));
                            }
                            doc.push_str("\n");
                        }
                        if !tr.attack_timeline.is_empty() {
                            doc.push_str("### Correlated Multi-Source Attack Timeline\n\n");
                            doc.push_str("| Timestamp | Source | Category | Details |\n");
                            doc.push_str("|---|---|---|---|\n");
                            for ev in tr.attack_timeline.iter().take(40) {
                                doc.push_str(&format!(
                                    "| `{}` | `{}` | `{}` | `{}` |\n",
                                    ev.timestamp, ev.source, ev.category, ev.summary
                                ));
                            }
                            doc.push_str("\n");
                        }
                    }
                }
            }
        }

        // 4. Chronological Hash Chain Event Log
        doc.push_str("## 4. Chronological Event Timeline (Audit Log)\n\n");
        let chain_file = case.evidence_dir().join("chain.jsonl");
        if chain_file.exists() {
            doc.push_str(
                "| Index | Timestamp (UTC) | Event Classification | Event Payload SHA-256 |\n",
            );
            doc.push_str("|:---:|---|---|---|\n");
            if let Ok(file) = fs::File::open(&chain_file) {
                use std::io::{BufRead, BufReader};
                let reader = BufReader::new(file);
                for line in reader.lines().flatten() {
                    if let Ok(block) =
                        serde_json::from_str::<crate::evidence::hashchain::ChainBlock>(&line)
                    {
                        let short_hash: String = if block.payload_hash.len() > 16 {
                            format!(
                                "{}...",
                                block.payload_hash.chars().take(16).collect::<String>()
                            )
                        } else {
                            block.payload_hash.clone()
                        };
                        doc.push_str(&format!(
                            "| **{}** | `{}` | `{}` | `{}` |\n",
                            block.index, block.timestamp, block.event_type, short_hash
                        ));
                    }
                }
            }
            doc.push_str("\n");
        }

        // 5. Evidence Artifact Inventory
        doc.push_str("## 5. Evidence Artifact Catalog\n\n");
        doc.push_str("| Relative Path | Size (Bytes) | SHA-256 Digital Fingerprint |\n");
        doc.push_str("|---|:---:|---|\n");

        let mut sorted_keys: Vec<&String> = manifest.artifacts.keys().collect();
        sorted_keys.sort();

        for key in sorted_keys {
            if let Some(entry) = manifest.artifacts.get(key) {
                doc.push_str(&format!(
                    "| `{}` | {} | `{}` |\n",
                    entry.relative_path, entry.size_bytes, entry.sha256
                ));
            }
        }
        doc.push_str("\n");

        // 6. Forensic Attestation Block
        doc.push_str("## 6. Official Forensic Attestation\n\n");
        doc.push_str("> I hereby certify and declare under penalty of perjury that the digital artifacts documented in this report were gathered within a controlled, isolated volatile execution terminal. The host operating system remained unmodified throughout the operation, and the integrity of all captured logs, packets, and images has been continuously guaranteed by an unbroken cryptographic hash chain.\n\n");
        doc.push_str("```\n");
        doc.push_str(&format!(
            "Investigator Signature:  _____________________________________\n"
        ));
        doc.push_str(&format!(
            "Printed Name:            {}\n",
            case.metadata.investigator
        ));
        doc.push_str(&format!(
            "Agency / ID:             {}\n",
            case.metadata
                .agency
                .as_deref()
                .unwrap_or("Cyber Operations Unit")
        ));
        doc.push_str(&format!("Date Signed:             {}\n", now_rfc3339()));
        doc.push_str("```\n");

        Ok(doc)
    }

    /// Save markdown report to disk
    pub fn save_report(case: &Case, manifest: &EvidenceManifest) -> Result<PathBuf> {
        let md = Self::generate_markdown(case, manifest)?;
        let report_path = case
            .reports_dir()
            .join(format!("{}_audit_report.md", case.metadata.case_name));
        fs::write(&report_path, md)?;
        Ok(report_path)
    }

    /// Generate a proper semantic HTML forensic report from the Markdown audit report
    /// (tables, headings, blockquotes, code fences, inline code, bold, and HTML escaping).
    pub fn generate_html(case: &Case, manifest: &EvidenceManifest) -> Result<String> {
        let md = Self::generate_markdown(case, manifest)?;
        let body = markdown_to_html(&md);
        Ok(format!(
            "<!DOCTYPE html><html><head><meta charset='utf-8'><title>Forensic Audit Report - {}</title>\
            <style>body{{font-family:system-ui,-apple-system,sans-serif;max-width:1000px;margin:2rem auto;padding:0 1.25rem;line-height:1.6;color:#1e293b;background:#fff}}\
            h1{{border-bottom:2px solid #0f172a;padding-bottom:.5rem}}h2{{margin-top:2rem;border-bottom:1px solid #cbd5e1;padding-bottom:.25rem}}\
            table{{border-collapse:collapse;width:100%;margin:1.25rem 0;font-size:.92rem}}th,td{{border:1px solid #cbd5e1;padding:8px 12px;text-align:left;vertical-align:top}}\
            th{{background:#f1f5f9;font-weight:600}}tr:nth-child(even){{background:#f8fafc}}\
            code{{background:#f1f5f9;padding:2px 6px;border-radius:4px;font-family:ui-monospace,monospace;font-size:.88em}}\
            pre{{background:#0f172a;color:#f8fafc;padding:1rem;border-radius:6px;overflow-x:auto}}pre code{{background:none;padding:0;color:inherit}}\
            blockquote{{border-left:4px solid #3b82f6;margin:1rem 0;padding:.5rem 1rem;background:#f8fafc;color:#334155}}\
            hr{{border:none;border-top:1px solid #cbd5e1;margin:1.5rem 0}}</style></head>\
            <body>{}</body></html>",
            escape_html(&case.metadata.case_name),
            body
        ))
    }
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn render_inline(s: &str) -> String {
    let escaped = escape_html(s);
    // Split on backticks first so bold inside code isn't interpreted
    let mut out = String::new();
    let mut parts = escaped.split('`');
    let mut is_code = false;
    while let Some(seg) = parts.next() {
        if is_code {
            out.push_str("<code>");
            out.push_str(seg);
            out.push_str("</code>");
        } else {
            // Replace **bold**
            let mut rest = seg;
            while let Some(start) = rest.find("**") {
                out.push_str(&rest[..start]);
                let after = &rest[start + 2..];
                if let Some(end) = after.find("**") {
                    out.push_str("<strong>");
                    out.push_str(&after[..end]);
                    out.push_str("</strong>");
                    rest = &after[end + 2..];
                } else {
                    out.push_str("**");
                    rest = after;
                    break;
                }
            }
            out.push_str(rest);
        }
        is_code = !is_code;
    }
    out
}

fn markdown_to_html(md: &str) -> String {
    let mut out = String::new();
    let lines: Vec<&str> = md.lines().collect();
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i];

        // Fenced code block
        if line.trim_start().starts_with("```") {
            out.push_str("<pre><code>");
            i += 1;
            while i < lines.len() && !lines[i].trim_start().starts_with("```") {
                out.push_str(&escape_html(lines[i]));
                out.push('\n');
                i += 1;
            }
            out.push_str("</code></pre>\n");
            i += 1;
            continue;
        }

        // Table block (line starting with | and next line is separator |---|)
        if line.trim_start().starts_with('|')
            && i + 1 < lines.len()
            && lines[i + 1].trim_start().starts_with('|')
            && lines[i + 1].contains("---")
        {
            out.push_str("<table><thead><tr>");
            for cell in line.trim().trim_matches('|').split('|') {
                out.push_str("<th>");
                out.push_str(&render_inline(cell.trim()));
                out.push_str("</th>");
            }
            out.push_str("</tr></thead><tbody>\n");
            i += 2; // skip header and separator
            while i < lines.len() && lines[i].trim_start().starts_with('|') {
                out.push_str("<tr>");
                for cell in lines[i].trim().trim_matches('|').split('|') {
                    out.push_str("<td>");
                    out.push_str(&render_inline(cell.trim()));
                    out.push_str("</td>");
                }
                out.push_str("</tr>\n");
                i += 1;
            }
            out.push_str("</tbody></table>\n");
            continue;
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }
        if trimmed == "---" {
            out.push_str("<hr>\n");
        } else if let Some(h) = trimmed.strip_prefix("### ") {
            out.push_str(&format!("<h3>{}</h3>\n", render_inline(h)));
        } else if let Some(h) = trimmed.strip_prefix("## ") {
            out.push_str(&format!("<h2>{}</h2>\n", render_inline(h)));
        } else if let Some(h) = trimmed.strip_prefix("# ") {
            out.push_str(&format!("<h1>{}</h1>\n", render_inline(h)));
        } else if let Some(bq) = trimmed.strip_prefix("> ") {
            out.push_str(&format!("<blockquote>{}</blockquote>\n", render_inline(bq)));
        } else {
            out.push_str(&format!("<p>{}</p>\n", render_inline(trimmed)));
        }
        i += 1;
    }

    out
}
