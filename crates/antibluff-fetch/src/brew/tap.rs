use crate::{inventory_directory, sha256_bytes, ArtifactFetcher};
use antibluff_core::{DependencySpec, Ecosystem, ExtractedArtifact, TargetSpec};
use anyhow::Result;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;

const DEFAULT_RAW_GITHUB_BASE: &str = "https://raw.githubusercontent.com";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BrewTapSpec {
    pub owner: String,
    pub tap: String,
    pub repo: String,
    pub formula: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum BrewTargetKind {
    CoreAuto(String),
    CoreFormula(String),
    CoreCask(String),
    ThirdPartyTap(BrewTapSpec),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TapArtifactKind {
    Formula,
    Cask,
}

impl TapArtifactKind {
    fn subdir(self) -> &'static str {
        match self {
            Self::Formula => "formula",
            Self::Cask => "cask",
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Formula => "formula",
            Self::Cask => "cask",
        }
    }
}

pub(super) fn parse_brew_target(raw_name: &str) -> Result<BrewTargetKind> {
    let trimmed = raw_name.trim().trim_matches('/');
    if trimmed.is_empty() {
        anyhow::bail!("Homebrew target name cannot be empty");
    }

    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let last = trimmed.rsplit('/').next().unwrap_or(trimmed);
        let formula = last.strip_suffix(".json").unwrap_or(last);
        validate_segment(formula, "formula")?;
        return Ok(BrewTargetKind::CoreAuto(formula.to_string()));
    }

    let segments: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    match segments.as_slice() {
        [formula] => {
            validate_segment(formula, "formula")?;
            Ok(BrewTargetKind::CoreAuto((*formula).to_string()))
        }
        [owner, tap, formula] => {
            validate_segment(owner, "tap owner")?;
            validate_segment(tap, "tap name")?;
            validate_segment(formula, "formula")?;
            if owner.eq_ignore_ascii_case("homebrew") && tap.eq_ignore_ascii_case("core") {
                return Ok(BrewTargetKind::CoreFormula((*formula).to_string()));
            }
            if owner.eq_ignore_ascii_case("homebrew") && tap.eq_ignore_ascii_case("cask") {
                return Ok(BrewTargetKind::CoreCask((*formula).to_string()));
            }
            let repo = if tap.to_ascii_lowercase().starts_with("homebrew-") {
                (*tap).to_string()
            } else {
                format!("homebrew-{tap}")
            };
            Ok(BrewTargetKind::ThirdPartyTap(BrewTapSpec {
                owner: (*owner).to_string(),
                tap: (*tap).to_string(),
                repo,
                formula: (*formula).to_string(),
            }))
        }
        _ => anyhow::bail!(
            "Invalid Homebrew target '{}': expected '<formula>' or '<owner>/<tap>/<formula>'",
            raw_name.trim()
        ),
    }
}

fn validate_segment(seg: &str, label: &str) -> Result<()> {
    if seg.is_empty()
        || seg == "."
        || seg == ".."
        || seg.contains("..")
        || !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@' | b'+'))
    {
        anyhow::bail!("Invalid Homebrew {} segment '{}'", label, seg);
    }
    Ok(())
}

fn tap_candidate_paths(formula: &str) -> Vec<(String, TapArtifactKind)> {
    let mut paths = Vec::with_capacity(6);
    paths.push((format!("Formula/{formula}.rb"), TapArtifactKind::Formula));
    if let Some(first) = formula.chars().next().filter(|c| c.is_ascii_alphanumeric()) {
        let shard = first.to_ascii_lowercase();
        paths.push((
            format!("Formula/{shard}/{formula}.rb"),
            TapArtifactKind::Formula,
        ));
    }
    paths.push((
        format!("HomebrewFormula/{formula}.rb"),
        TapArtifactKind::Formula,
    ));
    paths.push((format!("{formula}.rb"), TapArtifactKind::Formula));
    paths.push((format!("Casks/{formula}.rb"), TapArtifactKind::Cask));
    if let Some(first) = formula.chars().next().filter(|c| c.is_ascii_alphanumeric()) {
        let shard = first.to_ascii_lowercase();
        paths.push((format!("Casks/{shard}/{formula}.rb"), TapArtifactKind::Cask));
    }
    paths
}

pub(super) async fn fetch_brew_tap(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
    spec: &BrewTapSpec,
) -> Result<ExtractedArtifact> {
    fetch_brew_tap_from_base(fetcher, target, spec, DEFAULT_RAW_GITHUB_BASE).await
}

async fn fetch_brew_tap_from_base(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
    spec: &BrewTapSpec,
    raw_base: &str,
) -> Result<ExtractedArtifact> {
    let base = raw_base.trim_end_matches('/');
    let mut formula_names = Vec::with_capacity(2);
    if let Some(ver) = target.version.as_deref().filter(|v| !v.trim().is_empty()) {
        if !spec.formula.contains('@') {
            let versioned = format!("{}@{}", spec.formula, ver.trim());
            if validate_segment(&versioned, "formula").is_ok() {
                formula_names.push(versioned);
            }
        }
    }
    formula_names.push(spec.formula.clone());

    let mut probed = Vec::new();
    let mut fetched: Option<(String, String, String, TapArtifactKind, String)> = None;

    'outer: for candidate_formula in &formula_names {
        for (rel_path, kind) in tap_candidate_paths(candidate_formula) {
            let url = format!("{}/{}/{}/HEAD/{}", base, spec.owner, spec.repo, rel_path);
            probed.push(rel_path.clone());
            tracing::debug!("Probing third-party Homebrew tap source {}", url);
            let mut req = fetcher.client().get(&url);
            if base == DEFAULT_RAW_GITHUB_BASE {
                if let Ok(tok) = std::env::var("GITHUB_TOKEN") {
                    if !tok.trim().is_empty() {
                        req = req.bearer_auth(tok.trim());
                    }
                }
            }
            let Ok(resp) = req.send().await else {
                continue;
            };
            if resp.status().is_success() {
                if let Ok(rb_text) = resp.text().await {
                    if !rb_text.trim().is_empty() {
                        fetched = Some((candidate_formula.clone(), rel_path, url, kind, rb_text));
                        break 'outer;
                    }
                }
            }
        }
    }

    let Some((resolved_formula, rel_path, raw_url, kind, rb_text)) = fetched else {
        anyhow::bail!(
            "Third-party Homebrew tap formula/cask '{}' not found in https://github.com/{}/{} (probed: {})",
            spec.formula,
            spec.owner,
            spec.repo,
            probed.join(", ")
        );
    };

    let content_sha256 = sha256_bytes(rb_text.as_bytes());
    let cache_key = format!(
        "brew:tap:{}/{}/{}:{}",
        spec.owner, spec.repo, rel_path, content_sha256
    );
    let extract_dir = fetcher
        .config()
        .cache_dir
        .join(format!("brew_tap_{}", sha256_bytes(cache_key.as_bytes())));
    let complete_marker = extract_dir.join(".antibluff_complete");

    if !complete_marker.is_file() || fetcher.config().force_refresh {
        if extract_dir.exists() {
            let _ = fs::remove_dir_all(&extract_dir);
        }
        let target_dir = extract_dir.join(kind.subdir());
        fs::create_dir_all(&target_dir)?;
        fs::write(target_dir.join(format!("{resolved_formula}.rb")), &rb_text)?;
        fs::write(&complete_marker, "ok tap-source")?;
    }

    let resolved_version = extract_ruby_string_field(&rb_text, "version")
        .or_else(|| target.version.clone())
        .unwrap_or_else(|| "HEAD".to_string());
    let dependencies = extract_ruby_dependencies(&rb_text);

    let mut metadata = BTreeMap::new();
    // Third-party taps bypass homebrew-core review; always leave HOMEBREW_CORE_VERIFIED_KEY false
    // so install hooks, shell commands, and download URLs stay at full grading.
    metadata.insert(
        antibluff_core::HOMEBREW_CORE_VERIFIED_KEY.to_string(),
        Value::Bool(false),
    );
    metadata.insert(
        "homebrew_tap".to_string(),
        Value::String(format!("{}/{}", spec.owner, spec.tap)),
    );
    metadata.insert(
        "homebrew_tap_repo".to_string(),
        Value::String(format!("https://github.com/{}/{}", spec.owner, spec.repo)),
    );
    metadata.insert(
        "homebrew_tap_source_path".to_string(),
        Value::String(rel_path),
    );
    metadata.insert(
        "homebrew_tap_kind".to_string(),
        Value::String(kind.as_str().to_string()),
    );
    if let Some(desc) = extract_ruby_string_field(&rb_text, "desc") {
        metadata.insert("description".to_string(), Value::String(desc));
    }
    if let Some(homepage) = extract_ruby_string_field(&rb_text, "homepage") {
        metadata.insert("homepage".to_string(), Value::String(homepage));
    }

    let files = inventory_directory(&extract_dir)?;

    Ok(ExtractedArtifact {
        target: target.clone(),
        resolved_name: format!("{}/{}/{}", spec.owner, spec.tap, resolved_formula),
        resolved_version,
        download_urls: vec![raw_url],
        archive_sha256: content_sha256,
        extract_dir,
        files,
        dependencies,
        metadata,
    })
}

fn extract_ruby_string_field(rb_text: &str, keyword: &str) -> Option<String> {
    for raw_line in rb_text.lines() {
        let line = raw_line.trim();
        let Some(rest) = line.strip_prefix(keyword) else {
            continue;
        };
        if !rest.starts_with(char::is_whitespace) {
            continue;
        }
        if let Some(val) = extract_first_quoted(rest.trim_start()) {
            if !val.is_empty() {
                return Some(val);
            }
        }
    }
    None
}

fn extract_ruby_dependencies(rb_text: &str) -> Vec<DependencySpec> {
    let mut deps = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for raw_line in rb_text.lines() {
        let line = raw_line.trim();
        let Some(rest) = line.strip_prefix("depends_on") else {
            continue;
        };
        if !rest.starts_with(char::is_whitespace) {
            continue;
        }
        if let Some(dep_name) = extract_first_quoted(rest.trim_start()) {
            if !dep_name.is_empty() && seen.insert(dep_name.clone()) {
                deps.push(DependencySpec {
                    name: dep_name,
                    version_req: "*".to_string(),
                    ecosystem: Ecosystem::Homebrew,
                    is_dev: false,
                });
            }
        }
    }
    deps
}

fn extract_first_quoted(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let quote = *bytes.first()?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let rest = &s[1..];
    let end = rest.find(quote as char)?;
    Some(rest[..end].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FetchConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock_raw_server(
        routes: Vec<(String, String)>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let Ok(n) = stream.read(&mut buf).await else {
                    continue;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let req_path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                if let Some((_, body)) = routes.iter().find(|(p, _)| p == req_path) {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else {
                    let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found";
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
            }
        });
        (format!("http://{}", addr), handle)
    }

    #[test]
    fn parses_core_and_third_party_brew_targets() {
        assert_eq!(
            parse_brew_target("wget").unwrap(),
            BrewTargetKind::CoreAuto("wget".into())
        );
        assert_eq!(
            parse_brew_target("homebrew/core/openssl@3").unwrap(),
            BrewTargetKind::CoreFormula("openssl@3".into())
        );
        assert_eq!(
            parse_brew_target("homebrew/cask/firefox").unwrap(),
            BrewTargetKind::CoreCask("firefox".into())
        );
        assert_eq!(
            parse_brew_target("oven-sh/tap/bun").unwrap(),
            BrewTargetKind::ThirdPartyTap(BrewTapSpec {
                owner: "oven-sh".into(),
                tap: "tap".into(),
                repo: "homebrew-tap".into(),
                formula: "bun".into(),
            })
        );
        assert_eq!(
            parse_brew_target("charmbracelet/homebrew-tap/crush").unwrap(),
            BrewTargetKind::ThirdPartyTap(BrewTapSpec {
                owner: "charmbracelet".into(),
                tap: "homebrew-tap".into(),
                repo: "homebrew-tap".into(),
                formula: "crush".into(),
            })
        );
        assert_eq!(
            parse_brew_target("https://formulae.brew.sh/api/formula/wget.json").unwrap(),
            BrewTargetKind::CoreAuto("wget".into())
        );
        assert!(parse_brew_target("owner/tap").is_err());
        assert!(parse_brew_target("../evil/tap/pkg").is_err());
    }

    #[test]
    fn extracts_ruby_formula_metadata_and_dependencies() {
        let rb = r#"
class Bun < Formula
  desc "Incredibly fast JavaScript runtime"
  homepage "https://bun.sh/"
  version "1.2.3"
  depends_on "openssl@3"
  depends_on 'ca-certificates' => :build
  depends_on "openssl@3"
end
"#;
        assert_eq!(
            extract_ruby_string_field(rb, "version").as_deref(),
            Some("1.2.3")
        );
        assert_eq!(
            extract_ruby_string_field(rb, "desc").as_deref(),
            Some("Incredibly fast JavaScript runtime")
        );
        assert_eq!(
            extract_ruby_string_field(rb, "homepage").as_deref(),
            Some("https://bun.sh/")
        );
        let deps = extract_ruby_dependencies(rb);
        assert_eq!(deps.len(), 2);
        assert_eq!(deps[0].name, "openssl@3");
        assert_eq!(deps[1].name, "ca-certificates");
    }

    #[tokio::test]
    async fn fetches_third_party_formula_and_leaves_core_verified_false() {
        let rb_body = r#"
class Bun < Formula
  desc "Fast JS runtime"
  homepage "https://bun.sh/"
  version "1.2.5"
  depends_on "unzip"

  def install
    bin.install "bun"
  end
end
"#;
        let (base_url, handle) = spawn_mock_raw_server(vec![(
            "/oven-sh/homebrew-tap/HEAD/Formula/bun.rb".into(),
            rb_body.into(),
        )])
        .await;

        let tmp = tempfile::tempdir().unwrap();
        let fetcher = ArtifactFetcher::new(FetchConfig {
            cache_dir: tmp.path().to_path_buf(),
            ..FetchConfig::default()
        })
        .unwrap();
        let target = TargetSpec::parse("brew:oven-sh/tap/bun").unwrap();
        let BrewTargetKind::ThirdPartyTap(spec) = parse_brew_target(&target.name).unwrap() else {
            panic!("expected ThirdPartyTap");
        };

        let artifact = fetch_brew_tap_from_base(&fetcher, &target, &spec, &base_url)
            .await
            .unwrap();
        handle.abort();

        assert_eq!(artifact.resolved_name, "oven-sh/tap/bun");
        assert_eq!(artifact.resolved_version, "1.2.5");
        assert_eq!(
            artifact
                .metadata
                .get(antibluff_core::HOMEBREW_CORE_VERIFIED_KEY),
            Some(&Value::Bool(false))
        );
        assert_eq!(
            artifact.metadata.get("homebrew_tap"),
            Some(&Value::String("oven-sh/tap".into()))
        );
        assert_eq!(
            artifact.metadata.get("homebrew_tap_kind"),
            Some(&Value::String("formula".into()))
        );
        assert_eq!(artifact.dependencies.len(), 1);
        assert_eq!(artifact.dependencies[0].name, "unzip");
        assert!(artifact
            .files
            .iter()
            .any(|f| f.relative_path == "formula/bun.rb"));
    }

    #[tokio::test]
    async fn falls_back_to_casks_and_root_formula_paths() {
        let cask_body = r#"
cask "crush" do
  version "0.4.0"
  desc "Terminal coding assistant"
  homepage "https://charm.sh/"
end
"#;
        let (base_url, handle) = spawn_mock_raw_server(vec![(
            "/charmbracelet/homebrew-tap/HEAD/Casks/crush.rb".into(),
            cask_body.into(),
        )])
        .await;

        let tmp = tempfile::tempdir().unwrap();
        let fetcher = ArtifactFetcher::new(FetchConfig {
            cache_dir: tmp.path().to_path_buf(),
            ..FetchConfig::default()
        })
        .unwrap();
        let target = TargetSpec::parse("brew:charmbracelet/tap/crush").unwrap();
        let BrewTargetKind::ThirdPartyTap(spec) = parse_brew_target(&target.name).unwrap() else {
            panic!("expected ThirdPartyTap");
        };

        let artifact = fetch_brew_tap_from_base(&fetcher, &target, &spec, &base_url)
            .await
            .unwrap();
        handle.abort();

        assert_eq!(artifact.resolved_name, "charmbracelet/tap/crush");
        assert_eq!(artifact.resolved_version, "0.4.0");
        assert_eq!(
            artifact
                .metadata
                .get(antibluff_core::HOMEBREW_CORE_VERIFIED_KEY),
            Some(&Value::Bool(false))
        );
        assert_eq!(
            artifact.metadata.get("homebrew_tap_kind"),
            Some(&Value::String("cask".into()))
        );
        assert!(artifact
            .files
            .iter()
            .any(|f| f.relative_path == "cask/crush.rb"));
    }

    #[tokio::test]
    async fn returns_clear_error_when_tap_formula_is_missing() {
        let (base_url, handle) = spawn_mock_raw_server(vec![]).await;
        let tmp = tempfile::tempdir().unwrap();
        let fetcher = ArtifactFetcher::new(FetchConfig {
            cache_dir: tmp.path().to_path_buf(),
            ..FetchConfig::default()
        })
        .unwrap();
        let target = TargetSpec::parse("brew:acme/tools/missing-tool").unwrap();
        let BrewTargetKind::ThirdPartyTap(spec) = parse_brew_target(&target.name).unwrap() else {
            panic!("expected ThirdPartyTap");
        };

        let err = fetch_brew_tap_from_base(&fetcher, &target, &spec, &base_url)
            .await
            .unwrap_err()
            .to_string();
        handle.abort();

        assert!(err.contains("https://github.com/acme/homebrew-tools"));
        assert!(err.contains("Formula/missing-tool.rb"));
        assert!(err.contains("Casks/missing-tool.rb"));
    }
}
