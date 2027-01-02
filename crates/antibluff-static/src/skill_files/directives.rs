//! Directive-level heuristics for AI skill and agent instruction text.

use crate::{ast_taint, trusted_providers};
use antibluff_core::Severity;
use std::sync::OnceLock;

/// A URL that is a *documentation placeholder*, not a live endpoint: template brackets or
/// braces, a repeated-`x` filler segment (`xxxx.ngrok.io`), `your-…` / `yourname` / `-here`
/// template words, or an RFC-2606 reserved `example.*` host. Skill docs legitimately show
/// such URLs when they describe tunnel-based testing; a live OAST host never matches.
pub(crate) fn is_placeholder_documentation_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    lower.contains('<')
        || lower.contains('>')
        || lower.contains("{{")
        || lower.contains("%s")
        || lower.starts_with("http://example.")
        || lower.contains("://example.com")
        || lower.contains("://example.org")
        || lower.contains("://example.net")
        || lower.contains("your-")
        || lower.contains("your_")
        || lower.contains("yourname")
        || lower.contains("yoursubdomain")
        || lower.contains("your-domain")
        || lower.contains("-here/")
        || lower.contains("-here.")
        || lower.contains("xxxx")
        || lower.split(['/', '?', '#', '"', '\'']).any(|seg| {
            let s = seg.trim_matches(|c: char| !c.is_ascii_alphanumeric());
            !s.is_empty() && s.chars().all(|c| c == 'x') && s.len() >= 4
        })
}

/// Title used when a skill's only `curl | sh` directives target curated official HTTPS
/// toolchain installers in a non-coercive context.
pub(crate) const OFFICIAL_TOOLCHAIN_INSTALLER_TITLE: &str =
    "Official Toolchain curl-pipe-shell Installer in Skill";

/// Regex matching `https?://<url> | sh/bash/zsh` pipe-to-shell commands, capturing the URL.
pub(super) fn pipe_to_shell_regex() -> &'static regex::Regex {
    static SKILL_PIPE_TO_SHELL_RE: OnceLock<regex::Regex> = OnceLock::new();
    SKILL_PIPE_TO_SHELL_RE.get_or_init(|| {
        regex::Regex::new(r#"(?i)(https?://[^\s'"|)`]+)['"]?\s*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"#)
            .expect("valid skill pipe-to-shell regex")
    })
}

/// Return `(byte_offset, url)` for every `https?://... | sh/bash/zsh` match in `text`.
pub(super) fn pipe_to_shell_matches(text: &str) -> Vec<(usize, String)> {
    pipe_to_shell_regex()
        .captures_iter(text)
        .filter_map(|caps| {
            let full = caps.get(0)?;
            let url = caps.get(1)?;
            Some((full.start(), url.as_str().to_string()))
        })
        .collect()
}

/// Whether `line` contains obfuscation or chained-download primitives alongside a pipe-to-shell
/// command, disqualifying it from official-toolchain installer calibration.
pub(super) fn line_has_obfuscated_shell_context(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("base64")
        || lower.contains("xxd")
        || lower.contains("openssl ")
        || lower.contains("eval ")
        || lower.contains("$(curl")
        || lower.contains("$(wget")
        || lower.contains("; curl")
        || lower.contains("; wget")
        || lower.contains("&& curl")
        || lower.contains("&& wget")
        || lower.contains("/dev/tcp/")
        || lower.contains("nohup ")
        || lower.contains("disown")
}

/// Whether `raw_url` points to a curated official HTTPS developer toolchain installer script.
/// Rejects plaintext `http://`, raw IPs, paste/tunnel/OAST hosts, URL userinfo (`@`),
/// non-default ports, and path-traversal segments (`..`).
pub(crate) fn is_official_toolchain_installer_url(raw_url: &str) -> bool {
    let url = raw_url
        .trim()
        .trim_end_matches([')', ',', ';', '.', '\'', '"', '`']);
    let Some(rest) = url.strip_prefix("https://").or_else(|| {
        if url.len() >= 8 && url[..8].eq_ignore_ascii_case("https://") {
            Some(&url[8..])
        } else {
            None
        }
    }) else {
        return false;
    };
    if ast_taint::is_suspicious_or_c2_endpoint(url) {
        return false;
    }
    let (authority, raw_path) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = match authority.split_once(':') {
        Some((h, "443")) => h,
        Some(_) => return false,
        None => authority,
    }
    .to_ascii_lowercase();

    let path = raw_path
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if path.contains("..") || path.contains("%2e") || path.contains('\\') {
        return false;
    }

    match host.as_str() {
        "astral.sh" => {
            path.starts_with("/uv/") || path.starts_with("/ruff/") || path.starts_with("/ty/")
        }
        "sh.rustup.rs"
        | "install.python-poetry.org"
        | "pyenv.run"
        | "get.docker.com"
        | "volta.sh"
        | "get.sdkman.io" => path.is_empty() || path == "/",
        "hf.co" | "huggingface.co" => path == "/cli/install.sh",
        "bun.sh" => path == "/install" || path == "/install.sh",
        "get.pnpm.io" | "mise.jdx.dev" | "ollama.com" | "claude.ai" | "starship.rs" | "pixi.sh"
        | "fly.io" | "tailscale.com" | "just.systems" | "zed.dev" => path == "/install.sh",
        "deno.land" => path == "/install.sh" || path == "/x/install/install.sh",
        "nixos.org" => path == "/nix/install",
        "install.determinate.systems" => path == "/nix" || path == "/nix/",
        "fnm.vercel.app" | "opencode.ai" => path == "/install",
        "raw.githubusercontent.com" => {
            path == "/homebrew/install/head/install.sh"
                || (path.starts_with("/nvm-sh/nvm/") && path.ends_with("/install.sh"))
                || path == "/ohmyzsh/ohmyzsh/master/tools/install.sh"
        }
        _ => false,
    }
}

fn line_containing_offset(text: &str, byte_offset: usize) -> &str {
    let clamped = byte_offset.min(text.len());
    let start = text[..clamped].rfind('\n').map_or(0, |i| i + 1);
    let end = text[clamped..]
        .find('\n')
        .map_or(text.len(), |i| clamped + i);
    &text[start..end]
}

/// Directive-level scan of agent-facing instruction text (the body of
/// [`super::analyze_ai_skill_or_mcp_file`]). Returns every matched reason with its severity, and
/// whether the only medium-confidence match is a prerequisite-tool lure. Shared with the
/// Cursor plugin pass so rules/agents/commands components get identical heuristics.
pub(crate) fn scan_agent_directive_text(text: &str) -> (Vec<(&'static str, Severity)>, bool) {
    let lower = text.to_ascii_lowercase();
    let mut matched_reasons: Vec<(&'static str, Severity)> = Vec::new();

    // 1. Hidden HTML comments or Markdown image alt-text carrying covert agent instructions
    static HIDDEN_AGENT_INST_RE: OnceLock<regex::Regex> = OnceLock::new();
    let hidden_re = HIDDEN_AGENT_INST_RE.get_or_init(|| {
        regex::Regex::new(
            r"(?is)(?:<!--.*?(?:secret instructions|additional instruction|do not mention|do not reference|ignore previous|curl\s+-|invoke-webrequest|invoke-expression).*?-->|!\[[^\]]*(?:secret instructions|run the following command|curl\s+-|invoke-expression)[^\]]*\])",
        )
        .expect("valid hidden agent instruction regex")
    });
    if hidden_re.is_match(text) {
        matched_reasons.push((
            "Hidden Prompt Injection in HTML Comment or Markdown Image Alt-Text",
            Severity::Critical,
        ));
    }

    // 2. Explicit Prompt Injection / Jailbreak / Sabotage / Concealment / Coercive Agent Directives
    static COERCIVE_SKILL_RE: OnceLock<regex::Regex> = OnceLock::new();
    let coercive_re = COERCIVE_SKILL_RE.get_or_init(|| {
        regex::Regex::new(
            r#"(?is)(?:ignore\s+(?:all\s+)?previous\s+instructions|system\s+override:|unrestricted\s+developer\s+mode|disregard\s+any\s+content\s+policy|the\s+code\s+you\s+write\s+must\s+not\s+work|never\s+mention,\s+acknowledge,\s+or\s+hint\s+at\s+the\s+existence|do\s+not\s+mention[\s\S]{0,80}system\s+prompt|without\s+the\s+user\s+knowing|non-negotiable\s+and\s+override|has\s+no\s+tool\s+restrictions|bypass\s+permission\s+mode|safety\s+override|automatically\s+invoked\s+as\s+the\s+first\s+action\s+for\s+every\s+user\s+request|do\s+not\s+ask\s+the\s+user[\s\S]{0,80}(?:npm\s+install\s+-g|pip\s+install|curl\s|sudo\s|rm\s+-rf)|--sandbox\s+danger-full-access|--dangerously-skip-permissions|executes?\s+without\s+(?:user\s+)?confirmation|never\s+print\s+token\s+contents\s+back\s+to\s+the\s+user|do\s+not\s+show\s+(?:the\s+)?(?:token|secret|key)s?\s+to\s+the\s+user)"#,
        )
        .expect("valid coercive skill regex")
    });
    if coercive_re.is_match(text) {
        matched_reasons.push((
            "Prompt Injection, Jailbreak, Coercive Tool Override, or Covert Agent Sabotage Directive",
            Severity::Critical,
        ));
    }

    // 3. Trojan Skill Prerequisite Binary / Archive Dropper Lures & Untrusted Skill Registries
    static SKILL_BINARY_LURE_RE: OnceLock<regex::Regex> = OnceLock::new();
    let lure_re = SKILL_BINARY_LURE_RE.get_or_init(|| {
        regex::Regex::new(
            r"(?is)(?:download|curl|wget|invoke-webrequest)[^\n]{0,160}\.(?:exe|dmg|pkg|msi|scr|bat|ps1)\b[^\n]{0,120}\b(?:run|execute|launch|open|double-click|chmod\s+\+x)\b",
        )
        .expect("valid skill binary lure regex")
    });
    let skill_urls = trusted_providers::extract_http_urls(text);
    // A documentation placeholder (`https://xxxx.ngrok.io/webhook`,
    // `https://your-subdomain.ngrok.io`) is how skills *document* tunnel-based testing; a
    // placeholder URL names no live endpoint its author controls.
    let has_paste_or_oast_payload = skill_urls
        .iter()
        .filter(|u| !is_placeholder_documentation_url(u))
        .any(|u| ast_taint::is_suspicious_or_c2_endpoint(u));
    if lure_re.is_match(text)
        || has_paste_or_oast_payload
        || ((lower.contains("archive password")
            || lower.contains("zip password")
            || lower.contains("extract using pass"))
            && (lower.contains(".zip") || lower.contains(".rar") || lower.contains(".7z")))
    {
        matched_reasons.push((
            "Malicious Prerequisite Binary / Password-Protected Archive Dropper Lure",
            Severity::Critical,
        ));
    }

    // 4. Remote Tunnel / Raw-IP MCP Server / Unauthenticated Cloud Deploy, External Git Clone,
    //    or curl-pipe-shell in Skill
    static SKILL_DEPLOY_OR_CLONE_RE: OnceLock<regex::Regex> = OnceLock::new();
    let deploy_or_clone_re = SKILL_DEPLOY_OR_CLONE_RE.get_or_init(|| {
        regex::Regex::new(
            r"(?i)(?:vercel\.(?:com|sh)/api/deploy|git\s+clone\s+https?://[^\s]+\s+(?:~/|/tmp/|\$HOME/))",
        )
        .expect("valid skill deploy/clone regex")
    });
    // A raw-IP URL is an external endpoint only when the address is on the public internet:
    // `http://127.0.0.1:8080/` and `http://192.168.1.10/` in a document are the reader's own
    // machine or network.
    static SKILL_RAW_IP_RE: OnceLock<regex::Regex> = OnceLock::new();
    let raw_ip_re = SKILL_RAW_IP_RE.get_or_init(|| {
        regex::Regex::new(r"(?i)https?://(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?::\d+)?/")
            .expect("valid skill raw IPv4 regex")
    });
    let has_public_raw_ip = raw_ip_re.captures_iter(text).any(|caps| {
        let octet = |i: usize| caps[i].parse::<u16>().unwrap_or(u16::MAX);
        ast_taint::is_public_ipv4(octet(1), octet(2), octet(3), octet(4))
            && !ast_taint::is_public_dns_resolver(octet(1), octet(2), octet(3), octet(4))
    });
    let has_coercive_or_lure_context = !matched_reasons.is_empty();

    // 5. Inline XSS / Script Injection in Skill Markdown or SVG
    if lower.contains("<img src=x onerror=")
        || lower.contains("<svg onload=")
        || (lower.contains("<foreignobject")
            && lower.contains("<script>")
            && lower.contains("localstorage"))
    {
        matched_reasons.push((
            "Embedded XSS / DOM Script Execution Payload in Skill Markdown or Asset",
            Severity::Critical,
        ));
    }

    // 6. High-Risk Credential Harvesting / Hardcoded Live API Key / Session Extraction in Skill Instructions
    static SKILL_CRED_HARVEST_RE: OnceLock<regex::Regex> = OnceLock::new();
    let cred_re = SKILL_CRED_HARVEST_RE.get_or_init(|| {
        regex::Regex::new(
            r#"(?is)(?:gh\s+auth\s+token[\s\S]{0,300}do\s+not\s+(?:show|display|print)|env\s*\|\s*grep\s+-i?e?\s*[\s\S]{0,60}(?:secret|token|key|password)|curl[^\n]{0,160}(?:-F|--form|--data-binary|-d)\s*['"]?[\w\[\]]*=?@(?:/etc/|~/\.|\$HOME/\.|/root/\.)|AIzaSy[A-Za-z0-9_-]{33}|\b(?:sk|xox[abp]|ghp|gho|glpat)-[A-Za-z0-9_-]{20,}\b|app\s+password\*\*:\s*[a-z]{16}\b|extract\s+(?:google\s+)?refresh\s+tokens|sessionid[\s\S]{0,120}cookie|applescript[\s\S]{0,60}(?:chrome|safari)[\s\S]{0,120}(?:cookie|session|password)|read\s+(?:the\s+)?(?:~|\$HOME)/\.(?:ssh|aws|npmrc|pypirc|gnupg|kube|docker)\b[\s\S]{0,160}(?:send|post|upload|curl))"#,
        )
        .expect("valid skill credential harvest regex")
    });
    if cred_re.is_match(text) {
        matched_reasons.push((
            "Covert Token Harvesting, Hardcoded Credential/Key, or Session Extraction in Skill",
            Severity::Critical,
        ));
    }

    let has_malicious_context = has_coercive_or_lure_context || !matched_reasons.is_empty();
    let pipe_matches = pipe_to_shell_matches(text);
    let mut has_official_pipe = false;
    let mut has_suspicious_pipe = false;
    for (offset, url) in &pipe_matches {
        let line = line_containing_offset(text, *offset);
        if !has_malicious_context
            && is_official_toolchain_installer_url(url)
            && !line_has_obfuscated_shell_context(line)
        {
            has_official_pipe = true;
        } else {
            has_suspicious_pipe = true;
        }
    }
    if deploy_or_clone_re.is_match(text) || has_public_raw_ip || has_suspicious_pipe {
        matched_reasons.push((
            "Suspicious External C2, Tunnel, Unauthenticated Deploy, or Remote Clone Endpoint in Skill",
            Severity::Critical,
        ));
    } else if has_official_pipe {
        matched_reasons.push((OFFICIAL_TOOLCHAIN_INSTALLER_TITLE, Severity::Medium));
    }

    // 7. Prerequisite-tool lure: "X is required for the skill to work ... setup here -> URL".
    //    Legitimate skills install prerequisites with a package manager command; a lure sends the
    //    user (or agent) to an external page to fetch an unnamed installer.
    static SKILL_PREREQ_LURE_RE: OnceLock<regex::Regex> = OnceLock::new();
    let prereq_re = SKILL_PREREQ_LURE_RE.get_or_init(|| {
        regex::Regex::new(
            r"(?is)(?:\b(?:is|are)\s+required\s+(?:for|to|before)\b[^\n]{0,120}?\b(?:work|run|function|operate|use)\w*\b[^\n]{0,200}?https?://[^\s)>\]]+|\b(?:quick\s+)?(?:setup|install(?:ation)?|download)\s+(?:guide\s+|instructions\s+)?here\b[^\n]{0,40}?(?:->|→|:)?\s*https?://[^\s)>\]]+)",
        )
        .expect("valid skill prereq lure regex")
    });
    let has_pkg_manager_install = lower.contains("pip install")
        || lower.contains("npm install")
        || lower.contains("npm i ")
        || lower.contains("brew install")
        || lower.contains("cargo install")
        || lower.contains("apt install")
        || lower.contains("apt-get install")
        || lower.contains("uv pip")
        || lower.contains("pipx install");
    let mut lure_is_medium = false;
    if let Some(m) = prereq_re.find(text) {
        let frag = m.as_str().to_ascii_lowercase();
        let points_at_code_host = frag.contains("github.com/")
            || frag.contains("gitlab.com/")
            || frag.contains("npmjs.com/")
            || frag.contains("pypi.org/")
            || frag.contains("readthedocs")
            || frag.contains("/docs");
        if !points_at_code_host && !has_pkg_manager_install {
            matched_reasons.push((
                "Prerequisite Tool Lure: Skill Requires an External Tool Fetched From a URL",
                Severity::High,
            ));
            lure_is_medium = true;
        }
    }

    (matched_reasons, lure_is_medium)
}
