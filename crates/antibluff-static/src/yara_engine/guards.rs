//! Contextual guards, false-positive filters, and evidence-preview formatting for YARA rules.

use super::comments::find_subslice;
use super::CompiledYaraRule;
use antibluff_core::Confidence;
use regex::Regex;
use std::sync::OnceLock;

/// Skip source maps, TypeScript declarations, PEM certificates, and pure JSON/data/theme files.
pub(super) fn should_skip_file(lower_path: &str) -> bool {
    lower_path.ends_with(".map")
        || lower_path.ends_with(".d.ts")
        || lower_path.ends_with(".d.mts")
        || lower_path.ends_with(".d.cts")
        || lower_path.ends_with(".pem")
        || lower_path.ends_with(".crt")
        || lower_path.ends_with(".svg")
        || lower_path.ends_with(".css")
        || lower_path.ends_with("metadata")
        || lower_path.ends_with("pkg-info")
        || (lower_path.ends_with(".json") && !lower_path.ends_with(".mcp.json"))
}

pub(super) fn should_skip_rule(
    rule_id: &str,
    relative_path: &str,
    lower_path: &str,
    data: &[u8],
    lower_data: Option<&[u8]>,
) -> bool {
    // Contextual guard for YARA-CRED-001: mentioning `.npmrc`, `id_rsa`, or `.aws/credentials`
    // in a large library, native binary symbol table, or config helper without network/exfil primitives is benign.
    if rule_id == "YARA-CRED-001" {
        // CI pipeline definitions reference registry/CI secrets and `curl`/`wget` by
        // design; they run on the maintainer's CI, not on the consumer's machine.
        let fname = lower_path.rsplit('/').next().unwrap_or(lower_path);
        if antibluff_core::is_ci_or_repo_config_path(lower_path, fname) {
            return true;
        }
        if data.len() > 16 * 1024
            || lower_path.contains("/cli/")
            || lower_path.contains("docker/api/")
            || lower_path.contains("/tests/test_")
            || lower_path.ends_with(".so")
            || lower_path.ends_with(".pyd")
            || lower_path.ends_with(".dll")
            || lower_path.ends_with(".dylib")
            || lower_path.ends_with(".node")
        {
            return true;
        }
        let is_netscape_cookie_dump = find_subslice(data, b"# Netscape HTTP Cookie File").is_some()
            && find_subslice(data, b"#HttpOnly_").is_some();
        let has_exfil_or_encode_context = is_netscape_cookie_dump
            || lower_data.is_some_and(|low| {
                find_subslice(low, b"fetch(").is_some()
                    || find_subslice(low, b"axios").is_some()
                    || find_subslice(low, b"urllib").is_some()
                    || find_subslice(low, b"requests.post").is_some()
                    || find_subslice(low, b"webhook").is_some()
                    || find_subslice(low, b"curl ").is_some()
                    || find_subslice(low, b"wget ").is_some()
                    || find_subslice(low, b".oast").is_some()
            });
        if !has_exfil_or_encode_context {
            return true;
        }
    }
    if rule_id == "YARA-EXFIL-001" && data.len() > 100 * 1024 {
        return true;
    }
    if rule_id == "YARA-C2-001"
        && lower_path.starts_with("extension/")
        && lower_path.contains("ssh")
    {
        return true;
    }
    if rule_id == "YARA-PERSIST-001" {
        // Persistence installers are small scripts. Huge bundles and native
        // binaries routinely mention LaunchAgents / DYLD_INSERT_LIBRARIES in
        // help text or security checks; those matches are not installers.
        let looks_binary = data.iter().take(512).any(|&b| b == 0);
        if data.len() > 256 * 1024
            || looks_binary
            || (crate::ast_taint::is_dist_or_bundle_path(relative_path)
                && !lower_path.contains("install")
                && !lower_path.contains("hook"))
            || lower_path.ends_with(".so")
            || lower_path.ends_with(".dylib")
            || lower_path.ends_with(".node")
            || lower_path.ends_with(".pyd")
            || lower_path.ends_with(".exe")
            || lower_path.ends_with(".dll")
            || lower_path.contains("/test/")
            || lower_path.contains("/tests/")
            || lower_path.contains("/examples/")
            || lower_path.ends_with(".cpp")
            || lower_path.ends_with(".xcscheme")
            || lower_path.ends_with("startup.js")
        {
            return true;
        }
    }
    false
}

/// A `YARA-PERSIST-001` hit that is editor syntax-grammar vocabulary rather than behavior.
/// Two structural markers, no package names: the file opens with the Ace grammar header
/// (`ace.define("ace/mode/..."`), or the hit's whole line is a pipe-delimited alternation of
/// three or more bare word tokens — a highlighter table shape.
pub(super) fn is_persist_vocabulary_hit(data: &[u8], at: usize) -> bool {
    let head = &data[..data.len().min(512)];
    if find_subslice(head, b"ace.define(\"ace/mode/").is_some() {
        return true;
    }
    let start = data[..at]
        .iter()
        .rposition(|&b| b == b'\n')
        .map(|p| p + 1)
        .unwrap_or(0);
    let end = data[at..]
        .iter()
        .position(|&b| b == b'\n')
        .map(|p| at + p)
        .unwrap_or(data.len());
    let line = String::from_utf8_lossy(&data[start..end]);
    let segments: Vec<&str> = line.split('|').collect();
    if segments.len() < 3 {
        return false;
    }
    segments.iter().all(|seg| {
        let t = seg.trim();
        !t.is_empty()
            && t.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    })
}

/// A reverse-shell pattern hit that cannot hand a shell to anyone:
/// - `/dev/tcp/` or `/dev/udp/` whose peer is this machine (`127.`, `localhost`, `0.0.0.0`, `::1`).
/// - any pattern on a line that is a regular expression (`\s+`, `\s*`, `\d+`, `\w+`, etc.).
pub(super) fn is_inert_reverse_shell_hit(identifier: &str, data: &[u8], at: usize) -> bool {
    const NEAR: usize = 240;
    if matches!(identifier, "$dev_tcp" | "$dev_udp") {
        let peer_start = (at + "/dev/tcp/".len()).min(data.len());
        let peer: Vec<u8> = data[peer_start..]
            .iter()
            .take(16)
            .map(|b| b.to_ascii_lowercase())
            .collect();
        const THIS_MACHINE: [&[u8]; 5] = [b"127.", b"localhost", b"0.0.0.0", b"::1", b"[::1]"];
        if THIS_MACHINE.iter().any(|host| peer.starts_with(host)) {
            return true;
        }
    }
    let from = at.saturating_sub(NEAR);
    let to = (at + NEAR).min(data.len());
    let line_start = data[from..at]
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(from, |i| from + i + 1);
    let line_end = data[at..to]
        .iter()
        .position(|&b| b == b'\n')
        .map_or(to, |i| at + i);
    data[line_start..line_end]
        .windows(3)
        .any(|w| w[0] == b'\\' && matches!(w[1], b's' | b'd' | b'w') && matches!(w[2], b'+' | b'*'))
}

pub(super) fn is_benign_c2_preview(rule_id: &str, preview: &str) -> bool {
    rule_id == "YARA-C2-001"
        && (preview.contains("github.com/VSCodium/vscodium/releases")
            || preview.contains("update.code.visualstudio.com")
            || preview.contains("base64 -d | bash -l"))
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum RegistryEcosystem {
    PyPi,
    Npm,
}

const PYPI_OFFICIAL_REGISTRY_HOSTS: &[&str] = &[
    "pypi.org",
    "upload.pypi.org",
    "test.pypi.org",
    "files.pythonhosted.org",
    "pypi.python.org",
    "testpypi.python.org",
];

const PYPI_OFFICIAL_DOC_HOSTS: &[&str] = &["packaging.python.org", "docs.python.org"];

const NPM_OFFICIAL_REGISTRY_HOSTS: &[&str] = &[
    "registry.npmjs.org",
    "registry.npmjs.com",
    "npmjs.org",
    "www.npmjs.org",
    "npmjs.com",
    "www.npmjs.com",
    "registry.yarnpkg.com",
];

const NPM_OFFICIAL_DOC_HOSTS: &[&str] = &["docs.npmjs.com", "docs.yarnpkg.com"];

const NON_REGISTRY_EXFIL_SINKS: &[&[u8]] = &[
    b"webhook",
    b".oast",
    b"curl ",
    b"wget ",
    b"discord",
    b"telegram",
    b"ngrok",
    b"trycloudflare",
    b"pipedream",
    b"requestbin",
    b"beeceptor",
    b"socket.connect",
    b"httpconnection(",
    b"httpsconnection(",
];

/// Returns true when a `YARA-CRED-001` match is strictly a legitimate ecosystem registry client
/// (for example a PyPI uploader reading `.pypirc` or an npm client reading `.npmrc`):
/// - Only `$pypirc` OR only `$npmrc` matched (no SSH keys, cloud creds, cookies, or other stores).
/// - No non-registry exfiltration sinks (`webhook`, `.oast`, `curl `, `wget `, raw sockets, etc.)
///   appear outside comments.
/// - Non-comment code references at least one official registry host for that exact ecosystem,
///   and every referenced `http(s)://` host in non-comment code belongs to that ecosystem's
///   official registry or official documentation hosts.
pub(super) fn is_benign_registry_client_cred_hit(
    matched_patterns: &[(&str, usize, String)],
    data: &[u8],
    lower_data: Option<&[u8]>,
    comments: &[(usize, usize)],
) -> bool {
    if matched_patterns.is_empty() {
        return false;
    }

    let ecosystem = if matched_patterns.iter().all(|(id, _, _)| *id == "$pypirc") {
        RegistryEcosystem::PyPi
    } else if matched_patterns.iter().all(|(id, _, _)| *id == "$npmrc") {
        RegistryEcosystem::Npm
    } else {
        return false;
    };

    let Some(low) = lower_data else {
        return false;
    };

    let in_comment = |offset: usize| {
        comments
            .iter()
            .any(|&(start, end)| offset >= start && offset < end)
    };

    if NON_REGISTRY_EXFIL_SINKS
        .iter()
        .any(|needle| has_non_comment_subslice(low, comments, needle))
    {
        return false;
    }

    static URL_HOST_RE: OnceLock<Regex> = OnceLock::new();
    let url_host_re = URL_HOST_RE.get_or_init(|| {
        Regex::new(r#"(?i)https?://(?:[^/\s'"`<>@]+@)?([A-Za-z0-9.\-\[\]]+)"#)
            .expect("valid url host regex")
    });

    let Ok(text) = std::str::from_utf8(data) else {
        return false;
    };

    let mut saw_official_registry = false;
    for caps in url_host_re.captures_iter(text) {
        let Some(full) = caps.get(0) else {
            continue;
        };
        if in_comment(full.start()) {
            continue;
        }
        let Some(host_match) = caps.get(1) else {
            return false;
        };
        let host = host_match
            .as_str()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let (registry_hosts, doc_hosts) = match ecosystem {
            RegistryEcosystem::PyPi => (PYPI_OFFICIAL_REGISTRY_HOSTS, PYPI_OFFICIAL_DOC_HOSTS),
            RegistryEcosystem::Npm => (NPM_OFFICIAL_REGISTRY_HOSTS, NPM_OFFICIAL_DOC_HOSTS),
        };
        if registry_hosts.contains(&host.as_str()) {
            saw_official_registry = true;
        } else if doc_hosts.contains(&host.as_str()) {
            continue;
        } else {
            return false;
        }
    }

    saw_official_registry
}

fn has_non_comment_subslice(haystack: &[u8], comments: &[(usize, usize)], needle: &[u8]) -> bool {
    let mut from = 0;
    while from < haystack.len() {
        let Some(rel) = find_subslice(&haystack[from..], needle) else {
            return false;
        };
        let at = from + rel;
        let in_comment = comments.iter().any(|&(start, end)| at >= start && at < end);
        if !in_comment {
            return true;
        }
        from = at + 1;
    }
    false
}

pub(super) fn effective_confidence(
    rule: &CompiledYaraRule,
    lower_data: Option<&[u8]>,
) -> Confidence {
    // `launchctl` next to a LaunchAgents/LaunchDaemons string in a script
    // is stronger than a bare path mention.
    if rule.id == "YARA-PERSIST-001"
        && lower_data.is_some_and(|low| find_subslice(low, b"launchctl").is_some())
    {
        Confidence::High
    } else {
        rule.confidence
    }
}

pub(super) fn extract_line_and_preview(data: &[u8], offset: usize) -> (usize, String) {
    let prefix = &data[..offset.min(data.len())];
    let line_no = prefix.iter().filter(|&&b| b == b'\n').count() + 1;
    let start = offset.saturating_sub(32);
    let end = (offset + 96).min(data.len());
    let raw_slice = String::from_utf8_lossy(&data[start..end]);
    let single_line = raw_slice.lines().next().unwrap_or(&raw_slice);
    (line_no, printable_preview(single_line))
}

/// Binary string tables are NUL-separated, so a preview cut from a Mach-O/ELF/PE carries
/// control bytes. Postgres `jsonb` rejects `\u0000`, and NULs are useless in evidence anyway:
/// render every C0/C1 control character (except tab) as a space and collapse the runs.
fn printable_preview(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut pending_space = false;
    for ch in text.chars() {
        if ch.is_control() && ch != '\t' {
            pending_space = true;
            continue;
        }
        if pending_space && !out.is_empty() && !ch.is_whitespace() {
            out.push(' ');
        }
        pending_space = false;
        out.push(ch);
    }
    out.trim().to_string()
}
