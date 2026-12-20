//! Package-name identity: typosquat, suffix-squat, mimicry, GitHub owner matching.

mod mimicry;
mod popular_packages;

pub(crate) use mimicry::csp_is_weakened;
pub(super) use mimicry::{
    detect_companion_delegation, detect_typosquat_or_primitive_mimicry, is_node_builtin_module,
    package_has_established_history,
};
pub(super) use popular_packages::detect_suffix_squat_of_known_package;

use regex::Regex;
use std::collections::BTreeSet;
use std::sync::OnceLock;

/// Extract all external npm package names imported via `require("...")`, `import ... from "..."`,
/// `export ... from "..."`, or dynamic `import("...")`.
pub(super) fn extract_imported_npm_packages(code: &str) -> BTreeSet<String> {
    static NPM_IMPORT_RE: OnceLock<Regex> = OnceLock::new();
    let re = NPM_IMPORT_RE.get_or_init(|| {
        Regex::new(
            r#"(?:require\s*\(\s*['"]([^'"]+)['"]\s*\)|(?:import|export)\s+(?:[^'"]*?\s+from\s+)?['"]([^'"]+)['"]|import\s*\(\s*['"]([^'"]+)['"]\s*\))"#,
        )
        .expect("valid npm import regex")
    });

    let mut pkgs = BTreeSet::new();
    for caps in re.captures_iter(code) {
        let raw_spec = caps
            .get(1)
            .or_else(|| caps.get(2))
            .or_else(|| caps.get(3))
            .map_or("", |m| m.as_str().trim());
        if raw_spec.is_empty() || raw_spec.starts_with('.') || raw_spec.starts_with('/') {
            continue;
        }
        let spec = raw_spec.strip_prefix("node:").unwrap_or(raw_spec);
        let pkg_name = if spec.starts_with('@') {
            let mut parts = spec.splitn(3, '/');
            match (parts.next(), parts.next()) {
                (Some(scope), Some(name)) => format!("{scope}/{name}"),
                _ => spec.to_string(),
            }
        } else {
            spec.split('/').next().unwrap_or(spec).to_string()
        };
        if !pkg_name.is_empty() {
            pkgs.insert(pkg_name);
        }
    }
    pkgs
}

/// Compute Damerau-Levenshtein edit distance (supporting adjacent character transpositions as 1 edit).
pub(crate) fn damerau_levenshtein(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let m = a_chars.len();
    let n = b_chars.len();
    if m == 0 {
        return n;
    }
    if n == 0 {
        return m;
    }
    let mut dp = vec![vec![0usize; n + 1]; m + 1];
    for (i, row) in dp.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in dp[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=m {
        for j in 1..=n {
            let cost = usize::from(a_chars[i - 1] != b_chars[j - 1]);
            dp[i][j] = (dp[i - 1][j] + 1)
                .min(dp[i][j - 1] + 1)
                .min(dp[i - 1][j - 1] + cost);
            if i > 1
                && j > 1
                && a_chars[i - 1] == b_chars[j - 2]
                && a_chars[i - 2] == b_chars[j - 1]
            {
                dp[i][j] = dp[i][j].min(dp[i - 2][j - 2] + 1);
            }
        }
    }
    dp[m][n]
}

pub(super) fn extract_github_owner(repo_url: &str) -> Option<String> {
    let lower = repo_url.trim().to_ascii_lowercase();
    let after = lower
        .split("github.com/")
        .nth(1)
        .or_else(|| lower.split("github.com:").nth(1))?;
    let owner = after
        .split('/')
        .next()?
        .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_');
    if owner.is_empty() {
        None
    } else {
        Some(owner.to_string())
    }
}

/// Whether two manifests of one package name the same package. Registries differ on case
/// (`murmurHash3js` on Bower, `murmurhash3js` on npm), on `-`/`_`/`.` and on a trailing
/// `-js` / `.js` / `-node`; none of those is a different identity.
pub(super) fn same_package_identity(a: &str, b: &str) -> bool {
    fn norm(name: &str) -> String {
        let lower = name.to_ascii_lowercase();
        let unscoped = lower.rsplit('/').next().unwrap_or(&lower);
        // `node-serialport` publishes as `serialport`; `foo-js` / `foojs` are the same package.
        let stripped = unscoped
            .strip_prefix("node-")
            .unwrap_or(unscoped)
            .trim_end_matches("-node")
            .trim_end_matches("js");
        let base = if stripped.is_empty() {
            unscoped
        } else {
            stripped
        };
        base.chars().filter(|c| c.is_ascii_alphanumeric()).collect()
    }
    a == b || norm(a) == norm(b)
}

pub(super) fn levenshtein_distance(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    if a_chars.is_empty() {
        return b_chars.len();
    }
    if b_chars.is_empty() {
        return a_chars.len();
    }
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut curr = vec![0usize; b_chars.len() + 1];
    for (i, &ca) in a_chars.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b_chars.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        prev.copy_from_slice(&curr);
    }
    prev[b_chars.len()]
}
