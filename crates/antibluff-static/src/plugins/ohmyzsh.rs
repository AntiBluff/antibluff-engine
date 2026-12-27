//! Oh My Zsh plugin rules (shell helpers and orchestration).

mod patterns;
mod rules;

use super::helpers::{cap_file_findings, has_primary_delivery_files};
use super::read_text;
use crate::manifests::ManifestAnalysisOutput;
use antibluff_core::{ArtifactFile, ExtractedArtifact, FileKind, Finding};
use regex::Regex;

pub(super) fn is_shell_like(f: &ArtifactFile) -> bool {
    let lower = f.relative_path.to_ascii_lowercase();
    f.kind == FileKind::Shell
        || lower.ends_with(".zsh")
        || lower.ends_with(".zsh-theme")
        || lower.ends_with(".sh")
        || lower.ends_with(".bash")
}

/// Body of a zsh/bash function named `name` (first definition), if present.
pub(super) fn function_body<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let pat = format!(
        r#"(?m)^\s*(?:function\s+{0}\s*(?:\(\))?\s*\{{|{0}\s*\(\)\s*\{{)"#,
        regex::escape(name)
    );
    let re = Regex::new(&pat).ok()?;
    let m = re.find(text)?;
    let start = m.end();
    let bytes = text.as_bytes();
    let mut depth = 1usize;
    let mut i = start;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&text[start..i]);
                }
            }
            _ => {}
        }
        i += 1;
    }
    Some(&text[start..])
}

/// Blank out full-line comments (keeping line numbers stable) so install instructions in a
/// plugin header (`# echo 'source x' >> ~/.zshrc`) do not trip the rules.
pub(super) fn strip_sh_comments(text: &str) -> String {
    text.lines()
        .map(|l| {
            if l.trim_start().starts_with('#') {
                ""
            } else {
                l
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub(super) fn analyze_ohmyzsh(artifact: &ExtractedArtifact, out: &mut ManifestAnalysisOutput) {
    let has_primary = has_primary_delivery_files(artifact);
    for file in artifact.files.iter().filter(|f| is_shell_like(f)) {
        let Some(raw_text) = read_text(file) else {
            continue;
        };
        let text = strip_sh_comments(&raw_text);
        let path = file.relative_path.as_str();
        let mut file_findings: Vec<Finding> = Vec::new();
        let file_has_network = patterns::has_network(&text);

        rules::check_remote_exec(path, &text, &mut file_findings, out);
        rules::check_hook_network(path, &text, &mut file_findings, out);
        rules::check_persistence(path, &text, &mut file_findings, out);
        rules::check_alias_shadow(path, &text, file_has_network, &mut file_findings, out);
        if file_has_network {
            rules::check_history_read(path, &text, &mut file_findings, out);
        }

        cap_file_findings(path, file.kind, has_primary, &mut file_findings);
        out.findings.append(&mut file_findings);
    }
}
