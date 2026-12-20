use super::bottle::{download_ghcr_bottle, is_official_bottle_url, select_preferred_bottle};
use crate::{inventory_directory, safe_unpack_tar_gz, sha256_bytes, ArtifactFetcher};
use antibluff_core::{DependencySpec, Ecosystem, ExtractedArtifact, TargetSpec};
use anyhow::Result;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;

const MARK_FORMULA_SOURCE: &str = " formula-source";
const MARK_BOTTLE_VERIFIED: &str = " bottle-sha256-verified";

pub(super) async fn fetch_brew_formula(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
    formula_name: &str,
    doc: Value,
) -> Result<ExtractedArtifact> {
    let resolved_version = doc
        .get("versions")
        .and_then(|v| v.get("stable"))
        .and_then(Value::as_str)
        .unwrap_or("stable")
        .to_string();

    let ruby_source_path = doc
        .get("ruby_source_path")
        .and_then(Value::as_str)
        .map(str::to_string);

    let bottle_files = doc
        .get("bottle")
        .and_then(|b| b.get("stable"))
        .and_then(|s| s.get("files"))
        .and_then(Value::as_object);

    let selected_bottle = bottle_files.and_then(select_preferred_bottle);

    let key = format!(
        "brew:formula:{}:{}:{:?}",
        formula_name,
        resolved_version,
        selected_bottle
            .as_ref()
            .map(|(tag, _, sha)| (tag.as_str(), sha.as_str()))
    );
    let key_hash = sha256_bytes(key.as_bytes());
    let extract_dir = fetcher
        .config()
        .cache_dir
        .join(format!("brew_{}", key_hash));

    let mut download_urls = Vec::new();
    let mut primary_sha256 = key_hash;
    // Written last, so a download that failed half-way is fetched again instead of being
    // scanned as a formula without its bottle. Its content records whether the bottle matched
    // the checksum Homebrew publishes.
    let complete_marker = extract_dir.join(".antibluff_complete");
    let mut bottle_verified = false;
    let mut formula_source_fetched = false;

    if !complete_marker.is_file() || fetcher.config().force_refresh {
        if extract_dir.exists() {
            let _ = fs::remove_dir_all(&extract_dir);
        }
        fs::create_dir_all(&extract_dir)?;

        // 1. Download the Ruby formula source (.rb) so static AST analysis inspects post_install, caveats, plist, etc.
        if let Some(rb_path) = &ruby_source_path {
            let raw_rb_url = format!(
                "https://raw.githubusercontent.com/Homebrew/homebrew-core/HEAD/{}",
                rb_path
            );
            if let Ok(rb_resp) = fetcher.client().get(&raw_rb_url).send().await {
                if rb_resp.status().is_success() {
                    if let Ok(rb_text) = rb_resp.text().await {
                        let formula_dir = extract_dir.join("formula");
                        fs::create_dir_all(&formula_dir)?;
                        fs::write(formula_dir.join(format!("{}.rb", formula_name)), rb_text)?;
                        download_urls.push(raw_rb_url);
                        formula_source_fetched = true;
                    }
                }
            }
        }

        // 2. Download the precompiled GHCR bottle (.tar.gz) containing Mach-O / ELF binaries for Goblin + Ghidra
        if let Some((bottle_tag, bottle_url, expected_sha)) = &selected_bottle {
            tracing::info!(
                "Downloading Homebrew bottle ({}) from {}",
                bottle_tag,
                bottle_url
            );
            let bottle_bytes = download_ghcr_bottle(fetcher, bottle_url).await?;
            primary_sha256 = sha256_bytes(&bottle_bytes);
            // A bottle that is not the one Homebrew published is not scanned as if it were.
            if !expected_sha.is_empty() && primary_sha256 != *expected_sha {
                anyhow::bail!(
                    "Homebrew bottle for {} does not match its published SHA-256 (expected {}, got {}); refusing to scan it",
                    formula_name,
                    expected_sha,
                    primary_sha256
                );
            }
            bottle_verified = !expected_sha.is_empty() && is_official_bottle_url(bottle_url);
            let bottle_dir = extract_dir.join("bottle");
            fs::create_dir_all(&bottle_dir)?;
            safe_unpack_tar_gz(&bottle_bytes, &bottle_dir)?;
            download_urls.push(bottle_url.clone());
        }
        let mut marker = String::from("ok");
        if formula_source_fetched {
            marker.push_str(MARK_FORMULA_SOURCE);
        }
        if bottle_verified {
            marker.push_str(MARK_BOTTLE_VERIFIED);
        }
        fs::write(&complete_marker, marker)?;
    } else {
        let marker = fs::read_to_string(&complete_marker).unwrap_or_default();
        formula_source_fetched = marker.contains(MARK_FORMULA_SOURCE);
        bottle_verified = marker.contains(MARK_BOTTLE_VERIFIED);
        if let Some(rb_path) = &ruby_source_path {
            if formula_source_fetched {
                download_urls.push(format!(
                    "https://raw.githubusercontent.com/Homebrew/homebrew-core/HEAD/{}",
                    rb_path
                ));
            }
        }
        if let Some((_, bottle_url, expected_sha)) = &selected_bottle {
            download_urls.push(bottle_url.clone());
            if !expected_sha.is_empty() {
                primary_sha256 = expected_sha.clone();
            }
        }
    }

    let mut dependencies = Vec::new();
    if let Some(deps) = doc.get("dependencies").and_then(Value::as_array) {
        for dep in deps {
            if let Some(dep_name) = dep.as_str() {
                dependencies.push(DependencySpec {
                    name: dep_name.to_string(),
                    version_req: "*".to_string(),
                    ecosystem: Ecosystem::Homebrew,
                    is_dev: false,
                });
            }
        }
    }

    let mut metadata = BTreeMap::new();
    if let Some(homepage) = doc.get("homepage") {
        metadata.insert("homepage".to_string(), homepage.clone());
    }
    if let Some(desc) = doc.get("desc") {
        metadata.insert("description".to_string(), desc.clone());
    }
    if let Some(service) = doc.get("service") {
        metadata.insert("brew_service".to_string(), service.clone());
    }
    // What the engine may rely on when it treats homebrew-core as a reviewed channel: every
    // part of this artifact came from Homebrew's own hosts, and the bottle (when there is one)
    // matched the checksum in Homebrew's API. An artifact scanned from a local path never gets
    // this, whatever its formula file says.
    let official = formula_source_fetched && (selected_bottle.is_none() || bottle_verified);
    metadata.insert(
        antibluff_core::HOMEBREW_CORE_VERIFIED_KEY.to_string(),
        Value::Bool(official),
    );
    if let Some((tag, _, _)) = selected_bottle {
        metadata.insert("bottle_tag".to_string(), Value::String(tag));
    }

    let files = inventory_directory(&extract_dir)?;

    Ok(ExtractedArtifact {
        target: target.clone(),
        resolved_name: formula_name.to_string(),
        resolved_version,
        download_urls,
        archive_sha256: primary_sha256,
        extract_dir,
        files,
        dependencies,
        metadata,
    })
}
