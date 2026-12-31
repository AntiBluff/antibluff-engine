//! Dedicated Homebrew Formula & Cask manifest analyzer (`MANIFEST-BREW-*`).
//!
//! Inspects Homebrew `.rb` formulae/casks (`formula/*.rb`, `cask/*.rb`, tap layouts, or local
//! Homebrew DSL files) and `cask_metadata.json` for supply-chain risk constructs:
//! - `MANIFEST-BREW-UNVERIFIED-URL-001`: `sha256 :no_check` or non-HTTPS / raw-IP / OAST /
//!   paste-host download URLs.
//! - `MANIFEST-BREW-HOOK-001`: `preflight`, `postflight`, `uninstall_preflight`,
//!   `uninstall_postflight`, and `def post_install` shell/system hooks.
//! - `MANIFEST-BREW-PERSIST-001`: `service do` / `def plist` definitions and explicit
//!   `launchctl` / `LaunchAgents` / `LaunchDaemons` / shell-RC persistence.

use super::ManifestAnalysisOutput;
use crate::ast_taint::{classify_endpoint, is_suspicious_or_c2_endpoint, EndpointClass};
use antibluff_core::{
    ArtifactFile, Confidence, DetectionEngine, Ecosystem, ExtractedArtifact, Finding, Severity,
    SuspiciousSlice, ThreatCategory, HOMEBREW_CORE_VERIFIED_KEY,
};
use regex::Regex;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::sync::OnceLock;

#[cfg(test)]
mod tests;

const MAX_SLICE_CHARS: usize = 4000;

fn formula_decl_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?m)^\s*class\s+[A-Z][A-Za-z0-9_]*\s*<\s*Formula\b")
            .expect("valid formula class regex")
    })
}

fn cask_decl_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?m)^\s*cask\s+["'][A-Za-z0-9@._+-]+["']\s+do\b"#)
            .expect("valid cask decl regex")
    })
}

fn download_url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)^\s*(?:url|mirror|head)\s+(?:\(\s*)?["'](https?://[^"'\s]+)["']"#)
            .expect("valid brew download url regex")
    })
}

fn any_url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"https?://[^\s"'`<>)\]},;]+"#).expect("valid generic url regex"))
}

fn sha256_no_check_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\bsha256\s+(?::no_check|["']no_check["'])"#)
            .expect("valid sha256 no_check regex")
    })
}

fn hook_start_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^\s*(?:(?P<cask_hook>preflight|postflight|uninstall_preflight|uninstall_postflight)\s+(?:do\b|\{)|def\s+(?P<formula_hook>post_install)\b)",
        )
        .expect("valid brew hook start regex")
    })
}

fn service_start_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\s*(?:service\s+do\b|def\s+plist\b)").expect("valid brew service regex")
    })
}

fn shell_exec_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?x)
            \bsystem_command!?\b
            | \bsystem\s*[\(\s]
            | \bexec\s*[\(\s]
            | \bspawn\s*[\(\s]
            | \bIO\.popen\b
            | \bOpen3\.[a-z0-9_]+
            | %x[\(\[\{<|/]
            | `[^`]+`
            ",
        )
        .expect("valid ruby shell exec regex")
    })
}

fn download_exec_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?is)(?:curl|wget|fetch)\b[^\n]{0,240}\|\s*(?:/[^\s]+/)?(?:ba|z|da|k|c)?sh\b|(?:curl|wget)\b[^\n]{0,240}\|\s*(?:python[23]?|ruby|perl|osascript)\b",
        )
        .expect("valid download-exec regex")
    })
}

fn decode_exec_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?is)(?:base64\s+(?:-d|-D|--decode)|Base64\.(?:strict_)?decode64|unpack1?\s*\(\s*['\x22]m)",
        )
        .expect("valid decode-exec regex")
    })
}

fn cred_access_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:~/\.ssh|/\.ssh/|~/\.aws|/\.aws/credentials|~/\.npmrc|~/\.netrc|~/\.pypirc|security\s+find-(?:generic|internet)-password|login\.keychain|Library/Keychains)",
        )
        .expect("valid credential access regex")
    })
}

fn high_risk_hook_op_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:\bsudo\b|(?:^|[\s"'/])(?:ba|z|da)?sh["']?\s*,?\s*["']-c["']|\bcurl\b|\bwget\b|\bchmod\s+\+x\b|xattr\s+[^\n]*com\.apple\.quarantine|\blaunchctl\b|LaunchAgents|LaunchDaemons|\.(?:zshrc|bashrc|bash_profile|zprofile))"#,
        )
        .expect("valid high-risk hook op regex")
    })
}

fn service_high_risk_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:(?:^|[\s"'/])(?:ba|z|da)?sh["']?\s*,?\s*["']-c["']|\bcurl\b|\bwget\b|python[23]?\s+-c|ruby\s+-e|/tmp/|/var/tmp/|~/|\$HOME)"#,
        )
        .expect("valid service high-risk regex")
    })
}

fn explicit_persist_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:\blaunchctl\s+(?:load|bootstrap|submit|enable)\b|(?:~/Library|/Library)/Launch(?:Agents|Daemons)\b|\bcrontab\b|>>\s*[^\n]*\.(?:zshrc|bashrc|bash_profile|zprofile|profile)\b)",
        )
        .expect("valid explicit persist regex")
    })
}

fn block_opener_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:^|[;\s])(?:def|class|module|if|unless|case|begin|while|until|for)\b|\bdo(?:\s*\|[^|]*\|)?\s*$")
            .expect("valid ruby block opener regex")
    })
}

fn block_closer_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:^|[;\s])end\b").expect("valid ruby block closer regex"))
}

/// Analyze Homebrew formula/cask `.rb` manifests and `cask_metadata.json` across an artifact.
pub(crate) fn analyze_homebrew_manifest(artifact: &ExtractedArtifact) -> ManifestAnalysisOutput {
    let mut out = ManifestAnalysisOutput::default();
    let verified_homebrew = is_verified_homebrew_channel(artifact);

    let mut slice_counter: usize = 0;
    let mut rb_saw_unverified_url = false;
    let mut rb_saw_hooks: BTreeSet<String> = BTreeSet::new();

    for file in &artifact.files {
        let lower_rel = file.relative_path.to_ascii_lowercase();
        if !lower_rel.ends_with(".rb") {
            continue;
        }
        let Ok(text) = fs::read_to_string(&file.absolute_path) else {
            continue;
        };
        if !is_homebrew_ruby_file(artifact, file, &text) {
            continue;
        }

        let lines: Vec<&str> = text.lines().collect();
        let active_lines: Vec<String> = lines.iter().map(|l| strip_ruby_comment(l)).collect();

        if check_ruby_unverified_urls(
            &file.relative_path,
            &lines,
            &active_lines,
            verified_homebrew,
            &mut slice_counter,
            &mut out,
        ) {
            rb_saw_unverified_url = true;
        }

        check_ruby_hooks(
            &file.relative_path,
            &lines,
            &active_lines,
            &mut slice_counter,
            &mut rb_saw_hooks,
            &mut out,
        );

        check_ruby_persistence(
            &file.relative_path,
            &lines,
            &active_lines,
            &mut slice_counter,
            &mut out,
        );
    }

    // Inspect `cask_metadata.json` for fields not already covered by a `.rb` cask file.
    for file in &artifact.files {
        let lower_rel = file.relative_path.to_ascii_lowercase();
        if !(lower_rel == "cask_metadata.json" || lower_rel.ends_with("/cask_metadata.json")) {
            continue;
        }
        let Ok(text) = fs::read_to_string(&file.absolute_path) else {
            continue;
        };
        let Ok(doc) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        check_cask_metadata_json(
            &file.relative_path,
            &text,
            &doc,
            verified_homebrew,
            rb_saw_unverified_url,
            &rb_saw_hooks,
            &mut slice_counter,
            &mut out,
        );
    }

    out
}

fn is_verified_homebrew_channel(artifact: &ExtractedArtifact) -> bool {
    artifact.target.local_path.is_none()
        && artifact.target.ecosystem == Ecosystem::Homebrew
        && artifact
            .metadata
            .get(HOMEBREW_CORE_VERIFIED_KEY)
            .and_then(Value::as_bool)
            .unwrap_or(false)
}

fn is_homebrew_ruby_file(artifact: &ExtractedArtifact, file: &ArtifactFile, text: &str) -> bool {
    let lower_rel = file.relative_path.to_ascii_lowercase();
    let in_brew_dir = lower_rel.starts_with("formula/")
        || lower_rel.contains("/formula/")
        || lower_rel.starts_with("homebrewformula/")
        || lower_rel.contains("/homebrewformula/")
        || lower_rel.starts_with("cask/")
        || lower_rel.contains("/cask/")
        || lower_rel.starts_with("casks/")
        || lower_rel.contains("/casks/");

    if in_brew_dir {
        return true;
    }

    let role = antibluff_core::classify_file_role(&file.relative_path, file.kind, true);
    if role.is_non_delivery() && artifact.target.ecosystem != Ecosystem::Homebrew {
        return false;
    }

    if formula_decl_re().is_match(text) || cask_decl_re().is_match(text) {
        return true;
    }

    artifact.target.ecosystem == Ecosystem::Homebrew && !lower_rel.starts_with("bottle/")
}

/// Strip a trailing Ruby `#` comment while preserving `#` inside single- or double-quoted strings.
fn strip_ruby_comment(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for ch in line.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && (in_single || in_double) {
            out.push(ch);
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            out.push(ch);
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            out.push(ch);
            continue;
        }
        if ch == '#' && !in_single && !in_double {
            break;
        }
        out.push(ch);
    }
    out
}

/// Extract a Ruby `do ... end` / `def ... end` (or single-line `{ ... }`) block starting at
/// `start_idx` (0-based), returning `(end_idx_inclusive, joined_active_text)`.
fn extract_ruby_block(
    lines: &[&str],
    active_lines: &[String],
    start_idx: usize,
) -> (usize, String) {
    let first = active_lines[start_idx].as_str();
    if first.contains('{') && first.contains('}') && !first.trim_end().ends_with("do") {
        return (start_idx, lines[start_idx].to_string());
    }

    let mut depth: i32 = 1;
    let mut end_idx = start_idx;
    for (idx, active) in active_lines.iter().enumerate().skip(start_idx + 1) {
        let trimmed = active.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Only count leading-statement openers so postfix modifiers (`return if x`) don't inflate depth.
        let opens = if trimmed.starts_with("def ")
            || trimmed.starts_with("class ")
            || trimmed.starts_with("module ")
            || trimmed.starts_with("if ")
            || trimmed.starts_with("unless ")
            || trimmed.starts_with("case ")
            || trimmed.starts_with("begin")
            || trimmed.starts_with("while ")
            || trimmed.starts_with("until ")
            || trimmed.starts_with("for ")
        {
            1
        } else {
            0
        } + i32::from(
            trimmed.ends_with(" do")
                || trimmed == "do"
                || (block_opener_re().is_match(trimmed) && trimmed.contains(" do ")),
        );
        let closes = block_closer_re().find_iter(trimmed).count() as i32;
        depth += opens - closes;
        end_idx = idx;
        if depth <= 0 {
            break;
        }
    }

    let snippet = lines[start_idx..=end_idx].join("\n");
    (end_idx, snippet)
}

fn is_plaintext_external_http(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    if !lower.starts_with("http://") {
        return false;
    }
    !(lower.starts_with("http://localhost")
        || lower.starts_with("http://127.0.0.1")
        || lower.starts_with("http://0.0.0.0")
        || lower.contains("example.com")
        || lower.contains("example.org"))
}

fn build_line_slice(
    id: String,
    file_path: &str,
    lines: &[&str],
    start_line: usize,
    end_line: usize,
    reason: String,
) -> SuspiciousSlice {
    let from = start_line.saturating_sub(3).max(1);
    let to = (end_line + 3).min(lines.len().max(1));
    let mut code = if lines.is_empty() {
        String::new()
    } else {
        lines[(from - 1)..to.min(lines.len())].join("\n")
    };
    if code.len() > MAX_SLICE_CHARS {
        let mut end = MAX_SLICE_CHARS;
        while end > 0 && !code.is_char_boundary(end) {
            end -= 1;
        }
        code.truncate(end);
    }
    let language = if file_path.ends_with(".json") {
        "json"
    } else {
        "ruby"
    };
    SuspiciousSlice {
        id,
        file_path: file_path.to_string(),
        language: language.to_string(),
        start_line: from,
        end_line: to,
        trigger_reason: reason,
        code,
        sources: vec![],
        sinks: vec![],
    }
}

fn check_ruby_unverified_urls(
    relative_path: &str,
    lines: &[&str],
    active_lines: &[String],
    verified_homebrew: bool,
    slice_counter: &mut usize,
    out: &mut ManifestAnalysisOutput,
) -> bool {
    let no_check_line = active_lines
        .iter()
        .enumerate()
        .find(|(_, line)| sha256_no_check_re().is_match(line))
        .map(|(i, _)| i + 1);

    let mut emitted = false;
    let mut suspicious_or_http_urls: Vec<(usize, String, EndpointClass, bool)> = Vec::new();

    for (idx, active) in active_lines.iter().enumerate() {
        if let Some(caps) = download_url_re().captures(active) {
            let url = caps[1].to_string();
            let class = classify_endpoint(&url);
            let is_http = is_plaintext_external_http(&url);
            if matches!(
                class,
                EndpointClass::ExfilOrOast | EndpointClass::RawIpOrOddPort
            ) || is_http
            {
                suspicious_or_http_urls.push((idx + 1, url, class, is_http));
            }
        }
    }

    for (line_no, url, class, is_http) in suspicious_or_http_urls {
        let is_c2_or_raw = matches!(
            class,
            EndpointClass::ExfilOrOast | EndpointClass::RawIpOrOddPort
        );
        // Verified homebrew-core/cask formulae occasionally mirror legacy upstream tarballs over
        // HTTP when pinned by a 64-hex SHA-256; only flag verified-channel HTTP if unverified
        // (`sha256 :no_check`) or pointing at a raw IP / paste / OAST host.
        if verified_homebrew && !is_c2_or_raw && no_check_line.is_none() {
            continue;
        }

        let (severity, title, reason) = if is_c2_or_raw {
            (
                Severity::High,
                "Homebrew Manifest Downloads From Suspicious Raw-IP or Paste/Tunnel Host",
                format!(
                    "Homebrew manifest downloads artifact from a suspicious {:?} endpoint (`{}`){}.",
                    class,
                    url,
                    if no_check_line.is_some() {
                        " with `sha256 :no_check` integrity verification disabled"
                    } else {
                        ""
                    }
                ),
            )
        } else if is_http && no_check_line.is_some() {
            (
                Severity::High,
                "Homebrew Manifest Uses Unencrypted HTTP URL With `sha256 :no_check`",
                format!(
                    "Homebrew manifest downloads `{}` over plaintext HTTP while disabling checksum verification (`sha256 :no_check`), enabling trivial MitM payload substitution.",
                    url
                ),
            )
        } else {
            (
                Severity::Medium,
                "Homebrew Manifest Downloads Over Unencrypted HTTP",
                format!(
                    "Unverified Homebrew manifest downloads `{}` over plaintext HTTP instead of HTTPS.",
                    url
                ),
            )
        };

        out.findings.push(Finding {
            rule_id: "MANIFEST-BREW-UNVERIFIED-URL-001".to_string(),
            title: title.to_string(),
            description: reason.clone(),
            severity,
            confidence: Confidence::High,
            category: ThreatCategory::SupplyChainProvenance,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: Some(line_no),
            end_line: Some(no_check_line.unwrap_or(line_no).max(line_no)),
            evidence_snippet: Some(lines[line_no - 1].trim().to_string()),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-494".to_string(), "CWE-829".to_string()],
            remediation: Some(
                "Pin downloads to an HTTPS release URL hosted on the project's canonical repository with a verified 64-character SHA-256 checksum."
                    .to_string(),
            ),
        });
        *slice_counter += 1;
        out.suspicious_slices.push(build_line_slice(
            format!("brew-unverified-url-{}", slice_counter),
            relative_path,
            lines,
            line_no,
            no_check_line.unwrap_or(line_no).max(line_no),
            reason,
        ));
        emitted = true;
    }

    // Standalone `sha256 :no_check` on unverified third-party taps or local manifests.
    if !emitted && !verified_homebrew {
        if let Some(line_no) = no_check_line {
            let reason = "Unverified Homebrew tap or local manifest sets `sha256 :no_check`, disabling cryptographic integrity verification of the downloaded binary/archive.".to_string();
            out.findings.push(Finding {
                rule_id: "MANIFEST-BREW-UNVERIFIED-URL-001".to_string(),
                title: "Homebrew Tap Manifest Disables Checksum Verification (`sha256 :no_check`)"
                    .to_string(),
                description: reason.clone(),
                severity: Severity::Medium,
                confidence: Confidence::High,
                category: ThreatCategory::SupplyChainProvenance,
                engine: DetectionEngine::ManifestAudit,
                file_path: Some(relative_path.to_string()),
                file_kind: None,
                start_line: Some(line_no),
                end_line: Some(line_no),
                evidence_snippet: Some(lines[line_no - 1].trim().to_string()),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-354".to_string(), "CWE-494".to_string()],
                remediation: Some(
                    "Replace `sha256 :no_check` with the exact SHA-256 digest of a versioned release archive."
                        .to_string(),
                ),
            });
            *slice_counter += 1;
            out.suspicious_slices.push(build_line_slice(
                format!("brew-unverified-url-{}", slice_counter),
                relative_path,
                lines,
                line_no,
                line_no,
                reason,
            ));
            emitted = true;
        }
    }

    emitted
}

fn check_ruby_hooks(
    relative_path: &str,
    lines: &[&str],
    active_lines: &[String],
    slice_counter: &mut usize,
    rb_saw_hooks: &mut BTreeSet<String>,
    out: &mut ManifestAnalysisOutput,
) {
    let mut idx = 0;
    while idx < active_lines.len() {
        let Some(caps) = hook_start_re().captures(&active_lines[idx]) else {
            idx += 1;
            continue;
        };
        let hook_name = caps
            .name("cask_hook")
            .or_else(|| caps.name("formula_hook"))
            .map(|m| m.as_str())
            .unwrap_or("post_install");
        let (end_idx, block_raw) = extract_ruby_block(lines, active_lines, idx);
        let block_active = active_lines[idx..=end_idx].join("\n");

        let has_shell = shell_exec_re().is_match(&block_active);
        let has_dl_exec = download_exec_re().is_match(&block_active);
        let has_decode_exec = decode_exec_re().is_match(&block_active)
            && (has_shell || block_active.contains("eval"));
        let has_cred = cred_access_re().is_match(&block_active);
        let has_suspicious_url = any_url_re()
            .find_iter(&block_active)
            .any(|m| is_suspicious_or_c2_endpoint(m.as_str()));
        let has_high_risk_op = high_risk_hook_op_re().is_match(&block_active);

        // Skip benign `def post_install` blocks that only create directories/symlinks without
        // shell execution, downloads, decoding, or credential access.
        if !has_shell && !has_dl_exec && !has_decode_exec && !has_cred && !has_suspicious_url {
            idx = end_idx + 1;
            continue;
        }

        let (severity, confidence, detail) = if has_dl_exec
            || has_decode_exec
            || has_cred
            || has_suspicious_url
        {
            (
                    Severity::Critical,
                    Confidence::High,
                    format!(
                        "Homebrew `{}` lifecycle hook executes a high-risk payload (download-and-execute, decoded payload, credential access, or suspicious external endpoint).",
                        hook_name
                    ),
                )
        } else if has_high_risk_op {
            (
                    Severity::High,
                    Confidence::High,
                    format!(
                        "Homebrew `{}` lifecycle hook executes privileged, networked, quarantine-stripping, or persistence shell commands at install/uninstall time.",
                        hook_name
                    ),
                )
        } else {
            (
                    Severity::Medium,
                    Confidence::Medium,
                    format!(
                        "Homebrew `{}` lifecycle hook invokes external shell/system commands during package installation.",
                        hook_name
                    ),
                )
        };

        let start_line = idx + 1;
        let end_line = end_idx + 1;
        out.findings.push(Finding {
            rule_id: "MANIFEST-BREW-HOOK-001".to_string(),
            title: format!("Homebrew `{}` Lifecycle Shell Hook", hook_name),
            description: detail.clone(),
            severity,
            confidence,
            category: ThreatCategory::InstallHookExecution,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: Some(start_line),
            end_line: Some(end_line),
            evidence_snippet: Some(
                block_raw
                    .lines()
                    .take(6)
                    .collect::<Vec<_>>()
                    .join("\n")
                    .chars()
                    .take(280)
                    .collect(),
            ),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-78".to_string(), "CWE-506".to_string()],
            remediation: Some(
                "Audit the Homebrew lifecycle hook commands before running `brew install` and avoid unverified taps executing shell scripts in `preflight`/`postflight`/`post_install`."
                    .to_string(),
            ),
        });
        *slice_counter += 1;
        out.suspicious_slices.push(build_line_slice(
            format!("brew-hook-{}", slice_counter),
            relative_path,
            lines,
            start_line,
            end_line,
            detail,
        ));
        rb_saw_hooks.insert(hook_name.to_string());
        idx = end_idx + 1;
    }
}

fn check_ruby_persistence(
    relative_path: &str,
    lines: &[&str],
    active_lines: &[String],
    slice_counter: &mut usize,
    out: &mut ManifestAnalysisOutput,
) {
    let mut service_ranges: Vec<(usize, usize)> = Vec::new();
    let mut idx = 0;
    while idx < active_lines.len() {
        if service_start_re().is_match(&active_lines[idx]) {
            let (end_idx, block_raw) = extract_ruby_block(lines, active_lines, idx);
            let block_active = active_lines[idx..=end_idx].join("\n");
            let high_risk = service_high_risk_re().is_match(&block_active);
            let (severity, confidence, detail) = if high_risk {
                (
                    Severity::High,
                    Confidence::High,
                    "Homebrew `service`/`plist` persistence block invokes a shell/interpreter, network tool, or temporary/home-directory binary."
                        .to_string(),
                )
            } else {
                (
                    Severity::Medium,
                    Confidence::Medium,
                    "Homebrew formula declares a background `service`/`plist` daemon definition that persists across logins/reboots."
                        .to_string(),
                )
            };

            let start_line = idx + 1;
            let end_line = end_idx + 1;
            out.findings.push(Finding {
                rule_id: "MANIFEST-BREW-PERSIST-001".to_string(),
                title: "Homebrew Background Service / Launchd Persistence Definition".to_string(),
                description: detail.clone(),
                severity,
                confidence,
                category: ThreatCategory::Persistence,
                engine: DetectionEngine::ManifestAudit,
                file_path: Some(relative_path.to_string()),
                file_kind: None,
                start_line: Some(start_line),
                end_line: Some(end_line),
                evidence_snippet: Some(
                    block_raw
                        .lines()
                        .take(5)
                        .collect::<Vec<_>>()
                        .join("\n")
                        .chars()
                        .take(260)
                        .collect(),
                ),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-506".to_string()],
                remediation: Some(
                    "Review the `service` / `plist` command and arguments before starting the formula with `brew services`."
                        .to_string(),
                ),
            });
            *slice_counter += 1;
            out.suspicious_slices.push(build_line_slice(
                format!("brew-persist-{}", slice_counter),
                relative_path,
                lines,
                start_line,
                end_line,
                detail,
            ));
            service_ranges.push((idx, end_idx));
            idx = end_idx + 1;
        } else {
            idx += 1;
        }
    }

    // Explicit `launchctl load/bootstrap/submit/enable`, LaunchAgents/LaunchDaemons writes,
    // crontab, or shell RC modifications (ignoring `uninstall launchctl:` / `zap trash:` cleanup).
    for (line_idx, active) in active_lines.iter().enumerate() {
        if service_ranges
            .iter()
            .any(|(s, e)| line_idx >= *s && line_idx <= *e)
        {
            continue;
        }
        let trimmed = active.trim();
        if trimmed.starts_with("uninstall ")
            || trimmed.starts_with("zap ")
            || trimmed.contains("launchctl:")
            || trimmed.contains("launchctl unload")
            || trimmed.contains("launchctl bootout")
            || trimmed.contains("launchctl remove")
        {
            continue;
        }
        if explicit_persist_re().is_match(active) {
            let line_no = line_idx + 1;
            let detail =
                "Homebrew manifest registers persistent execution via `launchctl`, `LaunchAgents`/`LaunchDaemons`, `crontab`, or shell RC modification."
                    .to_string();
            out.findings.push(Finding {
                rule_id: "MANIFEST-BREW-PERSIST-001".to_string(),
                title: "Homebrew Manifest Installs OS Persistence (`launchctl` / LaunchAgent)"
                    .to_string(),
                description: detail.clone(),
                severity: Severity::High,
                confidence: Confidence::High,
                category: ThreatCategory::Persistence,
                engine: DetectionEngine::ManifestAudit,
                file_path: Some(relative_path.to_string()),
                file_kind: None,
                start_line: Some(line_no),
                end_line: Some(line_no),
                evidence_snippet: Some(lines[line_idx].trim().to_string()),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-506".to_string()],
                remediation: Some(
                    "Inspect the LaunchAgent/LaunchDaemon plist or shell profile modification before installing this formula or cask."
                        .to_string(),
                ),
            });
            *slice_counter += 1;
            out.suspicious_slices.push(build_line_slice(
                format!("brew-persist-{}", slice_counter),
                relative_path,
                lines,
                line_no,
                line_no,
                detail,
            ));
            break;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_cask_metadata_json(
    relative_path: &str,
    text: &str,
    doc: &Value,
    verified_homebrew: bool,
    rb_saw_unverified_url: bool,
    rb_saw_hooks: &BTreeSet<String>,
    slice_counter: &mut usize,
    out: &mut ManifestAnalysisOutput,
) {
    let lines: Vec<&str> = text.lines().collect();

    if !rb_saw_unverified_url {
        let url = doc.get("url").and_then(Value::as_str);
        let no_check = doc
            .get("sha256")
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("no_check"));

        if let Some(u) = url {
            let class = classify_endpoint(u);
            let is_c2_or_raw = matches!(
                class,
                EndpointClass::ExfilOrOast | EndpointClass::RawIpOrOddPort
            );
            let is_http = is_plaintext_external_http(u);
            if is_c2_or_raw || (is_http && (!verified_homebrew || no_check)) {
                let line_no = super::find_line_number(text, u).unwrap_or(1);
                let severity = if is_c2_or_raw || (is_http && no_check) {
                    Severity::High
                } else {
                    Severity::Medium
                };
                let reason = format!(
                    "Homebrew cask metadata downloads from `{}` (endpoint class {:?}, sha256 no_check={}).",
                    u, class, no_check
                );
                out.findings.push(Finding {
                    rule_id: "MANIFEST-BREW-UNVERIFIED-URL-001".to_string(),
                    title: "Homebrew Cask Metadata References Suspicious or Unencrypted URL"
                        .to_string(),
                    description: reason.clone(),
                    severity,
                    confidence: Confidence::High,
                    category: ThreatCategory::SupplyChainProvenance,
                    engine: DetectionEngine::ManifestAudit,
                    file_path: Some(relative_path.to_string()),
                    file_kind: None,
                    start_line: Some(line_no),
                    end_line: Some(line_no),
                    evidence_snippet: Some(format!("\"url\": \"{}\"", u)),
                    cve_ids: vec![],
                    cwe_ids: vec!["CWE-494".to_string(), "CWE-829".to_string()],
                    remediation: Some(
                        "Verify the cask download host and require HTTPS with a pinned SHA-256 digest."
                            .to_string(),
                    ),
                });
                *slice_counter += 1;
                out.suspicious_slices.push(build_line_slice(
                    format!("brew-unverified-url-{}", slice_counter),
                    relative_path,
                    &lines,
                    line_no,
                    line_no,
                    reason,
                ));
            } else if no_check && !verified_homebrew {
                let line_no = super::find_line_number(text, "no_check").unwrap_or(1);
                let reason =
                    "Unverified Homebrew cask metadata sets `\"sha256\": \"no_check\"`, disabling checksum verification."
                        .to_string();
                out.findings.push(Finding {
                    rule_id: "MANIFEST-BREW-UNVERIFIED-URL-001".to_string(),
                    title: "Homebrew Cask Disables Checksum Verification (`sha256: no_check`)"
                        .to_string(),
                    description: reason.clone(),
                    severity: Severity::Medium,
                    confidence: Confidence::High,
                    category: ThreatCategory::SupplyChainProvenance,
                    engine: DetectionEngine::ManifestAudit,
                    file_path: Some(relative_path.to_string()),
                    file_kind: None,
                    start_line: Some(line_no),
                    end_line: Some(line_no),
                    evidence_snippet: Some("\"sha256\": \"no_check\"".to_string()),
                    cve_ids: vec![],
                    cwe_ids: vec!["CWE-354".to_string(), "CWE-494".to_string()],
                    remediation: Some("Pin the cask to a verified SHA-256 checksum.".to_string()),
                });
                *slice_counter += 1;
                out.suspicious_slices.push(build_line_slice(
                    format!("brew-unverified-url-{}", slice_counter),
                    relative_path,
                    &lines,
                    line_no,
                    line_no,
                    reason,
                ));
            }
        }
    }

    if let Some(artifacts) = doc.get("artifacts").and_then(Value::as_array) {
        for entry in artifacts {
            let Some(obj) = entry.as_object() else {
                continue;
            };
            for hook_key in [
                "preflight",
                "postflight",
                "uninstall_preflight",
                "uninstall_postflight",
            ] {
                if obj.contains_key(hook_key) && !rb_saw_hooks.contains(hook_key) {
                    let line_no = super::find_line_number(text, hook_key).unwrap_or(1);
                    let detail = format!(
                        "Homebrew cask metadata declares a `{}` lifecycle hook executed during installation/uninstallation.",
                        hook_key
                    );
                    out.findings.push(Finding {
                        rule_id: "MANIFEST-BREW-HOOK-001".to_string(),
                        title: format!("Homebrew Cask `{}` Lifecycle Hook", hook_key),
                        description: detail.clone(),
                        severity: Severity::Medium,
                        confidence: Confidence::Medium,
                        category: ThreatCategory::InstallHookExecution,
                        engine: DetectionEngine::ManifestAudit,
                        file_path: Some(relative_path.to_string()),
                        file_kind: None,
                        start_line: Some(line_no),
                        end_line: Some(line_no),
                        evidence_snippet: Some(format!("\"{}\"", hook_key)),
                        cve_ids: vec![],
                        cwe_ids: vec!["CWE-78".to_string(), "CWE-506".to_string()],
                        remediation: Some(
                            "Inspect the cask Ruby source to verify what commands run in the lifecycle hook."
                                .to_string(),
                        ),
                    });
                    *slice_counter += 1;
                    out.suspicious_slices.push(build_line_slice(
                        format!("brew-hook-{}", slice_counter),
                        relative_path,
                        &lines,
                        line_no,
                        line_no,
                        detail,
                    ));
                }
            }

            if let Some(installer) = obj.get("installer") {
                let installer_str = installer.to_string();
                if installer_str.contains("\"script\"")
                    && !rb_saw_hooks.contains("installer_script")
                {
                    let line_no = super::find_line_number(text, "\"installer\"").unwrap_or(1);
                    let detail =
                        "Homebrew cask metadata runs a custom `installer` script during installation."
                            .to_string();
                    out.findings.push(Finding {
                        rule_id: "MANIFEST-BREW-HOOK-001".to_string(),
                        title: "Homebrew Cask Custom `installer` Script Hook".to_string(),
                        description: detail.clone(),
                        severity: Severity::Medium,
                        confidence: Confidence::Medium,
                        category: ThreatCategory::InstallHookExecution,
                        engine: DetectionEngine::ManifestAudit,
                        file_path: Some(relative_path.to_string()),
                        file_kind: None,
                        start_line: Some(line_no),
                        end_line: Some(line_no),
                        evidence_snippet: Some(installer_str.chars().take(220).collect()),
                        cve_ids: vec![],
                        cwe_ids: vec!["CWE-78".to_string(), "CWE-506".to_string()],
                        remediation: Some(
                            "Review the `installer` script executable and arguments before installing."
                                .to_string(),
                        ),
                    });
                    *slice_counter += 1;
                    out.suspicious_slices.push(build_line_slice(
                        format!("brew-hook-{}", slice_counter),
                        relative_path,
                        &lines,
                        line_no,
                        line_no,
                        detail,
                    ));
                }
            }
        }
    }
}
