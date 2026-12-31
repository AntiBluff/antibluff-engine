//! Shared helper utilities for plugin ecosystem analyzers.

use antibluff_core::{
    ArtifactFile, Confidence, DetectionEngine, Finding, Severity, SuspiciousSlice, ThreatCategory,
};
use regex::Regex;
use serde_json::Value;
use std::fs;
use std::sync::OnceLock;

pub(super) fn file_name(rel: &str) -> &str {
    rel.rsplit('/').next().unwrap_or(rel)
}

pub(super) fn depth(rel: &str) -> usize {
    rel.matches('/').count()
}

/// Root-most file whose basename matches, ignoring `node_modules/` and `/sources/` copies.
pub(super) fn root_most<'a>(files: &'a [ArtifactFile], name: &str) -> Option<&'a ArtifactFile> {
    files
        .iter()
        .filter(|f| {
            let rel = f.relative_path.as_str();
            file_name(rel).eq_ignore_ascii_case(name)
                && !rel.contains("/node_modules/")
                && !rel.starts_with("node_modules/")
                && !rel.contains("/sources/")
                && !rel.starts_with("sources/")
        })
        .min_by_key(|f| depth(&f.relative_path))
}

pub(super) fn read_json(file: &ArtifactFile) -> Option<Value> {
    let txt = fs::read_to_string(&file.absolute_path).ok()?;
    serde_json::from_str(&txt).ok()
}

pub(super) fn read_text(file: &ArtifactFile) -> Option<String> {
    let bytes = fs::read(&file.absolute_path).ok()?;
    if bytes.len() > 6 * 1024 * 1024 {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn finding(
    rule_id: &str,
    title: &str,
    description: String,
    severity: Severity,
    confidence: Confidence,
    category: ThreatCategory,
    file_path: Option<String>,
    line: Option<usize>,
    evidence: Option<String>,
    remediation: &str,
) -> Finding {
    Finding {
        rule_id: rule_id.to_string(),
        title: title.to_string(),
        description,
        severity,
        confidence,
        category,
        engine: DetectionEngine::ManifestAudit,
        file_path,
        file_kind: None,
        start_line: line,
        end_line: line,
        evidence_snippet: evidence,
        cve_ids: vec![],
        cwe_ids: vec![],
        remediation: Some(remediation.to_string()),
    }
}

/// 1-based line of the first regex match plus a short surrounding excerpt.
pub(super) fn locate(text: &str, re: &Regex) -> Option<(usize, String)> {
    let m = re.find(text)?;
    Some(line_and_excerpt(text, m.start()))
}

fn line_and_excerpt(text: &str, byte_offset: usize) -> (usize, String) {
    let line = text[..byte_offset].matches('\n').count() + 1;
    let excerpt = text
        .lines()
        .nth(line - 1)
        .unwrap_or("")
        .trim()
        .chars()
        .take(220)
        .collect::<String>();
    (line, excerpt)
}

fn suspicious_endpoint_host_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\b(?:(?:webhook\.site|requestbin|pipedream\.net|oast\.(?:pro|live|site|online|fun|me)|interact\.sh|burpcollaborator|ngrok(?:-free)?\.(?:io|app)|pastebin\.com|paste\.rs|transfer\.sh)\b|discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot)"#)
            .expect("valid regex")
    })
}

fn raw_ip_url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)https?://(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?::\d+)?"#)
            .expect("valid regex")
    })
}

/// Locate the first suspicious endpoint in `text`: either a known webhook/OAST/tunnel/paste
/// exfiltration host or a public raw-IPv4 URL (filtering out loopback, RFC-1918 LAN, link-local,
/// unspecified, RFC-5737 documentation/placeholder IPs, and canonical public DNS resolvers via
/// `ast_taint::is_public_ipv4` / `is_public_dns_resolver`).
///
/// An optional `skip_raw_ip_line` predicate receives `(lines, zero_based_line_idx)` and can
/// exclude raw-IP matches that appear solely inside UI placeholder/toast literals.
pub(super) fn locate_suspicious_endpoint<F>(
    text: &str,
    skip_raw_ip_line: F,
) -> Option<(usize, String)>
where
    F: Fn(&[&str], usize) -> bool,
{
    let host_offset = suspicious_endpoint_host_re().find(text).map(|m| m.start());
    let lines: Vec<&str> = text.lines().collect();

    let mut ip_offset: Option<usize> = None;
    for caps in raw_ip_url_re().captures_iter(text) {
        let Some(full) = caps.get(0) else {
            continue;
        };
        if let Some(h) = host_offset {
            if full.start() >= h {
                break;
            }
        }
        let octet = |i: usize| caps[i].parse::<u16>().unwrap_or(u16::MAX);
        let (a, b, c, d) = (octet(1), octet(2), octet(3), octet(4));
        if !crate::ast_taint::is_public_ipv4(a, b, c, d)
            || crate::ast_taint::is_public_dns_resolver(a, b, c, d)
        {
            continue;
        }
        let line_idx = text[..full.start()].matches('\n').count();
        if skip_raw_ip_line(&lines, line_idx) {
            continue;
        }
        ip_offset = Some(full.start());
        break;
    }

    let best = match (host_offset, ip_offset) {
        (Some(h), Some(ip)) => Some(h.min(ip)),
        (Some(h), None) => Some(h),
        (None, Some(ip)) => Some(ip),
        (None, None) => None,
    }?;
    Some(line_and_excerpt(text, best))
}

/// Strip JS/TS `//` and `/* ... */` comments while preserving string literals and line count.
pub(super) fn strip_js_comments(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let mut quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                out.push(b as char);
                let next_ch = text[i + 1..].chars().next().unwrap_or(' ');
                out.push(next_ch);
                i += 1 + next_ch.len_utf8();
                continue;
            }
            if b == q || (q != b'`' && b == b'\n') {
                quote = None;
            }
            let ch = text[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }

        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            out.push(' ');
            out.push(' ');
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            out.push(' ');
            out.push(' ');
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    out.push(' ');
                    out.push(' ');
                    i += 2;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                } else {
                    out.push(' ');
                }
                i += 1;
            }
            continue;
        }
        if b == b'\'' || b == b'"' || b == b'`' {
            quote = Some(b);
            out.push(b as char);
            i += 1;
            continue;
        }
        let ch = text[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

#[allow(clippy::too_many_arguments)]
pub(super) fn slice(
    id: &str,
    path: &str,
    language: &str,
    reason: &str,
    sources: &[&str],
    sinks: &[&str],
    text: &str,
    line: usize,
) -> SuspiciousSlice {
    let lines: Vec<&str> = text.lines().collect();
    let start = line.saturating_sub(12).max(1).min(lines.len().max(1));
    let end = (line + 12).min(lines.len());
    let code = if lines.is_empty() || start > end {
        String::new()
    } else {
        lines[start - 1..end]
            .join("\n")
            .chars()
            .take(4000)
            .collect()
    };
    SuspiciousSlice {
        id: id.to_string(),
        file_path: path.to_string(),
        language: language.to_string(),
        trigger_reason: reason.to_string(),
        sources: sources.iter().map(|s| s.to_string()).collect(),
        sinks: sinks.iter().map(|s| s.to_string()).collect(),
        start_line: start,
        end_line: end,
        code,
    }
}
