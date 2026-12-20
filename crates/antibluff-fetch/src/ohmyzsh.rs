//! Oh My Zsh plugins and themes.
//!
//! Built-in plugins live under `plugins/<name>/` and themes under `themes/<name>.zsh-theme` in
//! the `ohmyzsh/ohmyzsh` repository; they are sourced into every interactive shell. Third-party
//! plugins (`zsh-users/zsh-autosuggestions`) are cloned into `$ZSH_CUSTOM/plugins/<name>` and
//! are addressed here as `owner/repo[@ref]`.

mod builtin;
mod third_party;

use crate::{github, sha256_bytes, ArtifactFetcher};
use antibluff_core::{ArtifactFile, ExtractedArtifact, TargetSpec};
use anyhow::{Context, Result};

use builtin::fetch_builtin;
use third_party::fetch_third_party;

#[derive(Debug, Clone, PartialEq, Eq)]
enum OmzTarget {
    BuiltinPlugin(String),
    BuiltinTheme(String),
    Repo { owner: String, repo: String },
}

fn classify(name: &str) -> Result<OmzTarget> {
    let n = name.trim().trim_matches('/');
    if n.is_empty() {
        anyhow::bail!("Oh My Zsh target name is empty");
    }
    if let Some(theme) = n
        .strip_prefix("theme/")
        .or_else(|| n.strip_prefix("themes/"))
    {
        return Ok(OmzTarget::BuiltinTheme(
            theme.trim_end_matches(".zsh-theme").to_string(),
        ));
    }
    if let Some(plugin) = n
        .strip_prefix("plugin/")
        .or_else(|| n.strip_prefix("plugins/"))
    {
        return Ok(OmzTarget::BuiltinPlugin(plugin.to_string()));
    }
    if n.contains('/') || n.contains("github.com") {
        let (owner, repo) = github::parse_owner_repo(n)
            .with_context(|| format!("Invalid Oh My Zsh repository '{}'", n))?;
        return Ok(OmzTarget::Repo { owner, repo });
    }
    Ok(OmzTarget::BuiltinPlugin(n.to_string()))
}

pub async fn fetch_ohmyzsh(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
) -> Result<ExtractedArtifact> {
    match classify(&target.name)? {
        OmzTarget::BuiltinPlugin(name) => fetch_builtin(fetcher, target, &name, false).await,
        OmzTarget::BuiltinTheme(name) => fetch_builtin(fetcher, target, &name, true).await,
        OmzTarget::Repo { owner, repo } => fetch_third_party(fetcher, target, &owner, &repo).await,
    }
}

pub(super) fn short_ref(reference: &str) -> String {
    if reference.len() == 40 && reference.chars().all(|c| c.is_ascii_hexdigit()) {
        reference[..12].to_string()
    } else {
        reference.to_string()
    }
}

/// Deterministic hash over the inventoried file set (path + sha256), used where there is no
/// single archive to hash.
pub(super) fn content_hash(files: &[ArtifactFile]) -> String {
    let mut buf = Vec::new();
    for f in files {
        buf.extend_from_slice(f.relative_path.as_bytes());
        buf.push(0);
        buf.extend_from_slice(f.sha256.as_bytes());
        buf.push(0);
    }
    sha256_bytes(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_targets() {
        assert_eq!(
            classify("git").unwrap(),
            OmzTarget::BuiltinPlugin("git".into())
        );
        assert_eq!(
            classify("theme/agnoster").unwrap(),
            OmzTarget::BuiltinTheme("agnoster".into())
        );
        assert_eq!(
            classify("themes/robbyrussell.zsh-theme").unwrap(),
            OmzTarget::BuiltinTheme("robbyrussell".into())
        );
        assert_eq!(
            classify("zsh-users/zsh-autosuggestions").unwrap(),
            OmzTarget::Repo {
                owner: "zsh-users".into(),
                repo: "zsh-autosuggestions".into()
            }
        );
        assert_eq!(short_ref(&"a".repeat(40)), "a".repeat(12));
    }
}
