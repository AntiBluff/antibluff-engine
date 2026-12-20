//! Secret-bearing environment variable and credential-source classification.

use super::super::{contains_api_token, BROWSER_PRIV_SOURCE_PATTERNS, HOST_FINGERPRINT_SOURCES};
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::OnceLock;

/// Does this expression text read something whose *value* is sensitive enough that sending it
/// to the network is credential exfiltration? Secret-bearing environment variables, credential
/// files, browser/session stores, whole-environment dumps, or several host-identity APIs collected
/// together. A single `os.platform()` / `process.env.NODE_ENV` read is not.
pub(crate) fn is_sensitive_payload_source_text(t: &str) -> bool {
    const CRED_FILES: &[&str] = &[
        ".ssh/",
        ".aws/credentials",
        ".npmrc",
        ".pypirc",
        "/etc/passwd",
        "/etc/shadow",
        "SecItemCopyMatching",
    ];
    if CRED_FILES.iter().any(|p| t.contains(p)) {
        return true;
    }
    if BROWSER_PRIV_SOURCE_PATTERNS
        .iter()
        .any(|p| contains_api_token(t, p))
    {
        return true;
    }
    const ENV_DUMPS: &[&str] = &[
        "JSON.stringify(process.env",
        "Object.entries(process.env",
        "Object.keys(process.env",
        "...process.env",
        "dict(os.environ",
        "os.environ.copy(",
        "os.environ.items(",
        "json.dumps(dict(os.environ",
        "json.dumps(os.environ",
    ];
    if ENV_DUMPS.iter().any(|p| t.contains(p)) {
        return true;
    }
    // A bare `process.env` / `os.environ` object passed along (not a member read).
    static BARE_ENV_RE: OnceLock<Regex> = OnceLock::new();
    let bare = BARE_ENV_RE.get_or_init(|| {
        Regex::new(r"(?:process\.env|os\.environ)\s*(?:[,;)\]}]|$)").expect("valid bare env regex")
    });
    if bare.is_match(t) {
        return true;
    }
    // Named reads of secret-bearing variables.
    if secret_env_var_reads(t).next().is_some() {
        return true;
    }
    // Several host-identity APIs gathered in one expression = fingerprint beacon payload.
    HOST_FINGERPRINT_SOURCES
        .iter()
        .filter(|p| contains_api_token(t, p))
        .count()
        >= 2
}

/// Names of secret-bearing environment variables read in `t`
/// (`process.env.NPM_TOKEN`, `os.environ.get("AWS_SECRET_ACCESS_KEY")`, `ENV['API_KEY']`, ...).
pub(crate) fn secret_env_var_reads(t: &str) -> impl Iterator<Item = String> + '_ {
    static ENV_READ_RE: OnceLock<Regex> = OnceLock::new();
    let env_read = ENV_READ_RE.get_or_init(|| {
        Regex::new(
            r#"(?:process\.env\.|process\.env\[\s*['"]|os\.environ\[\s*['"]|os\.environ\.get\(\s*['"]|os\.getenv\(\s*['"]|ENV\[\s*['"]|ENV\.fetch\(\s*['"])([A-Za-z0-9_]+)"#,
        )
        .expect("valid env read regex")
    });
    env_read
        .captures_iter(t)
        .filter_map(|c| c.get(1).map(|m| m.as_str().to_string()))
        .filter(|name| is_secret_bearing_env_var(name))
}

/// Tokens of a secret env-var name that carry no vendor meaning (`API`, `KEY`, `TOKEN`...).
const GENERIC_SECRET_TOKENS: &[&str] = &[
    "api",
    "key",
    "keys",
    "token",
    "secret",
    "access",
    "auth",
    "client",
    "private",
    "password",
    "passwd",
    "credential",
    "credentials",
    "app",
    "env",
    "dev",
    "prod",
    "test",
    "user",
    "id",
    "url",
    "host",
    "base",
    "default",
    "public",
    "service",
    "account",
    "session",
    "cookie",
];

/// The distinct vendor namespaces among the named env secrets in a scope: the non-generic
/// tokens of `secret_env(NAME)` entries. `REVIEWDOG_GITLAB_API_TOKEN` and
/// `GITLAB_API_TOKEN` are one namespace ("gitlab"); `OPENAI_API_KEY` + `GITHUB_TOKEN` +
/// `AWS_SECRET_ACCESS_KEY` are three. A CI tool reads one vendor's tokens; a harvester reads
/// many vendors' tokens.
pub(crate) fn env_secret_vendor_namespaces(all_sources: &[String]) -> usize {
    let names: Vec<&str> = all_sources
        .iter()
        .filter_map(|s| {
            s.strip_prefix("secret_env(")
                .and_then(|r| r.strip_suffix(')'))
        })
        .collect();
    if names.is_empty() {
        return 0;
    }
    // One env secret is one namespace, however many words its name has: SYSTEM_ACCESSTOKEN
    // (Azure DevOps CI) is a single secret, not a "system" plus "accesstoken" harvest.
    if names.len() == 1 {
        return 1;
    }
    let token_sets: Vec<BTreeSet<String>> = names
        .iter()
        .map(|n| {
            n.to_ascii_lowercase()
                .split('_')
                .filter(|t| t.len() >= 3 && !GENERIC_SECRET_TOKENS.contains(t))
                .map(String::from)
                .collect()
        })
        .collect();
    // A token shared by every secret name makes them one CI family: REVIEWDOG_GITLAB_API_TOKEN
    // and GITLAB_API_TOKEN share "gitlab" - both are GitLab CI tokens, one namespace. Distinct
    // names with nothing in common (openai + github + aws) are distinct vendors.
    let shares_family_token = token_sets[0]
        .iter()
        .any(|t| token_sets.iter().all(|s| s.contains(t)));
    if shares_family_token {
        1
    } else {
        names.len()
    }
}

/// A secret env var is "bound" to an endpoint when a distinctive token of its name (the vendor
/// part of `OPENAI_API_KEY`, `STRIPE_SECRET_KEY`, `GH_TOKEN`...) appears in the endpoint host.
pub(crate) fn secret_name_bound_to_endpoint(name: &str, endpoints: &BTreeSet<String>) -> bool {
    let hosts: Vec<String> = endpoints
        .iter()
        .filter_map(|ep| {
            let rest = ep.split("://").nth(1).unwrap_or(ep);
            let host = rest.split(['/', ':', '?']).next()?;
            Some(host.to_ascii_lowercase())
        })
        .collect();
    if hosts.is_empty() {
        return false;
    }
    name.to_ascii_lowercase()
        .split('_')
        .filter(|t| t.len() >= 3 && !GENERIC_SECRET_TOKENS.contains(t))
        .any(|t| hosts.iter().any(|h| h.contains(t)))
}

pub(crate) fn is_secret_bearing_env_var(src: &str) -> bool {
    let upper = src.to_ascii_uppercase();
    let var = upper
        .rsplit(['.', '[', ']', '(', ')', '"', '\'', ' '])
        .find(|seg| !seg.is_empty() && seg.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or("");
    if var.is_empty() {
        return false;
    }
    const SECRET_MARKERS: &[&str] = &[
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "PRIVATE_KEY",
        "PRIVATEKEY",
        "API_KEY",
        "APIKEY",
        "ACCESS_KEY",
        "CREDENTIAL",
        "MNEMONIC",
        "SEED_PHRASE",
        "AUTH_KEY",
        "CLIENT_SECRET",
    ];
    SECRET_MARKERS.iter().any(|m| var.contains(m))
}

pub(crate) fn is_high_specificity_cred_source(src: &str) -> bool {
    // `secret_env(NAME)` markers only count in aggregate (see the multi-store harvest shape);
    // one secret-bearing env read beside an API call is ordinary SDK code.
    if src.starts_with("secret_env(") {
        return false;
    }
    src.starts_with("dynamic_subscript(")
        || is_secret_bearing_env_var(src)
        || src.contains(".ssh")
        || src.contains(".aws")
        || src.contains(".npmrc")
        || src.contains(".pypirc")
        || src.contains("/etc/passwd")
        || src.contains("/etc/shadow")
        || src.contains("SecItemCopyMatching")
        || src.contains("getpass.getuser")
        || src.contains("os.userInfo")
        || src.contains("socket.gethostname")
        || src.contains("socket.getfqdn")
        || src.contains("platform.node")
        || src.contains("os.networkInterfaces")
        || src.contains("psutil.net_if_addrs")
        || src.contains("chrome.cookies")
        || src.contains("browser.cookies")
        || src.contains("navigator.clipboard")
}
