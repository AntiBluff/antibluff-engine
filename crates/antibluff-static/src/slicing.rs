//! Fallback slice ranking: capability density scoring, package-root resolution, and
//! head/hotspot/tail sampling for large files.

mod markers;

pub use markers::has_acting_capability_marker;

use antibluff_core::ExtractedArtifact;
use std::collections::BTreeSet;

/// Score the distinct capability categories present in a code file for fallback slice ranking.
pub(crate) fn score_code_capability_density(code: &str, is_declared_main_or_bin: bool) -> usize {
    let mut score = usize::from(is_declared_main_or_bin);
    if code.contains("child_process")
        || code.contains("execSync")
        || code.contains("spawn(")
        || code.contains("spawnSync")
        || code.contains("subprocess")
        || code.contains("os.system(")
        || code.contains("Popen(")
    {
        score += 2;
    }
    if code.contains("eval(") || code.contains("new Function") || code.contains("Function(") {
        score += 2;
    }
    if code.contains("fetch(")
        || code.contains("axios")
        || code.contains("http.request")
        || code.contains("https.request")
        || code.contains("urllib.request")
        || code.contains("requests.post")
        || code.contains("requests.get")
        || code.contains("WebSocket")
        || code.contains("sendEmail")
    {
        score += 1;
    }
    if code.contains("process.env")
        || code.contains("os.environ")
        || code.contains("homedir(")
        || code.contains(".npmrc")
        || code.contains(".ssh")
        || code.contains(".aws")
        || code.contains("privateKey")
    {
        score += 1;
    }
    if code.contains("createDecipher")
        || code.contains("b64decode")
        || code.contains("fromCharCode")
        || code.contains("Buffer.from(")
        || code.contains("from_str(")
    {
        score += 1;
    }
    score
}

/// Directories that hold an npm or PyPI package manifest (`package.json`, `setup.py`,
/// `pyproject.toml`, `PKG-INFO`, or the parent of a `*.dist-info/METADATA`).
pub(crate) fn package_root_dirs(artifact: &ExtractedArtifact) -> BTreeSet<String> {
    let mut roots = BTreeSet::new();
    for file in &artifact.files {
        let lower = file.relative_path.to_ascii_lowercase();
        let (dir, name) = lower.rsplit_once('/').unwrap_or(("", lower.as_str()));
        if lower.contains("/node_modules/") || lower.starts_with("node_modules/") {
            continue;
        }
        if matches!(
            name,
            "package.json" | "setup.py" | "pyproject.toml" | "pkg-info"
        ) {
            roots.insert(dir.to_string());
        } else if name == "metadata" && dir.ends_with(".dist-info") {
            roots.insert(
                dir.rsplit_once('/')
                    .map(|(up, _)| up)
                    .unwrap_or("")
                    .to_string(),
            );
        }
    }
    roots
}

/// Whether `path` sits in a subdirectory of one of `roots` (not directly in it).
pub(crate) fn is_below_package_root(path: &str, roots: &BTreeSet<String>) -> bool {
    let lower = path.to_ascii_lowercase();
    let Some((dir, _)) = lower.rsplit_once('/') else {
        return false;
    };
    roots.iter().any(|root| {
        if root.is_empty() {
            true
        } else {
            dir.strip_prefix(root.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
        }
    })
}

/// Extract a code sample up to `max_chars` that preserves the head, the highest-priority
/// middle-of-file capability hotspot (if any), and the tail, preventing mid-file backdoors
/// in 10-50 KB files from being lost to blind head+tail truncation.
pub(crate) fn extract_head_hotspot_tail_sample(code: &str, max_chars: usize) -> String {
    if code.len() <= max_chars {
        return code.to_string();
    }
    let head_len = max_chars * 2 / 5;
    let tail_len = max_chars * 2 / 5;
    let mid_budget = max_chars.saturating_sub(head_len + tail_len);

    let head_end = code.floor_char_boundary(head_len.min(code.len()));
    let tail_start = code.ceil_char_boundary(code.len().saturating_sub(tail_len));
    let head = &code[..head_end];
    let tail = &code[tail_start..];

    if head_end < tail_start && mid_budget >= 400 {
        let middle = &code[head_end..tail_start];
        const HOTSPOT_ANCHORS: &[&str] = &[
            "webhook.site/",
            "api.telegram.org/bot",
            "discord.com/api/webhooks/",
            "discordapp.com/api/webhooks/",
            "oastify.com",
            "interact.sh",
            "process.env.PRIVATE_KEY",
            "from_str(",
            "createDecipheriv",
            "b64decode",
            "new Function",
            "execSync(",
            "spawn(",
            "child_process",
            "https.request",
            "http.request",
            "axios.post",
            "fetch(",
            "sendEmail",
            "bcc",
            "privateKey",
            ".npmrc",
            ".ssh",
        ];
        for &anchor in HOTSPOT_ANCHORS {
            if let Some(rel_pos) = middle.find(anchor) {
                let abs_pos = head_end + rel_pos;
                let win_start =
                    code.floor_char_boundary(abs_pos.saturating_sub(mid_budget / 2).max(head_end));
                let win_end = code.ceil_char_boundary((abs_pos + mid_budget / 2).min(tail_start));
                if win_start < win_end {
                    return format!(
                        "{}\n// ... [hotspot window around `{}`] ...\n{}\n// ... [truncated] ...\n{}",
                        head,
                        anchor,
                        &code[win_start..win_end],
                        tail
                    );
                }
            }
        }
    }

    format!("{}\n// ... [truncated] ...\n{}", head, tail)
}
