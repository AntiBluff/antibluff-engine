//! Artifact-level static analysis orchestration and post-scan enrichment passes.

use crate::entrypoints::{collect_lifecycle_hook_script_paths, html_delivery_paths};
use crate::fallback_slicing::append_entrypoint_fallback_slices;
use crate::scan_files::{run_cross_file_taint_pass, ArtifactScanFlags};
use crate::skill_files::{
    analyze_skill_phantom_script_references, reconcile_skill_directive_findings,
};
use crate::slicing::{extract_head_hotspot_tail_sample, is_below_package_root, package_root_dirs};
use crate::{
    ast_taint, manifests, plugins, trusted_providers, PerFileStatic, StaticAnalyzer,
    StaticScanOutput,
};
use antibluff_core::{ArtifactFile, Confidence, ExtractedArtifact, Finding, Severity};
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;

impl StaticAnalyzer {
    /// Run parallel static analysis across all files in an `ExtractedArtifact`.
    pub fn analyze_artifact(&self, artifact: &ExtractedArtifact) -> StaticScanOutput {
        let flags = ArtifactScanFlags::from_artifact(artifact);
        // Script files that `package.json` runs as lifecycle hooks execute at install time no
        // matter where they live (`scripts/setup.js`, `tools/postinstall.cjs`), so their role is
        // forced to `InstallHook` instead of being inferred from the directory name.
        let lifecycle_hook_scripts = collect_lifecycle_hook_script_paths(artifact);
        // HTML files that ARE the package's delivery (declared `main`/`bin`, or the package's
        // only deliverable): their inline scripts run at full grade instead of the blanket
        // demo-page cap.
        let html_delivery = html_delivery_paths(artifact);

        let mut jobs: Vec<(usize, &ArtifactFile)> = artifact
            .files
            .iter()
            .enumerate()
            .filter(|(_, file)| flags.should_scan_file(file))
            .collect();
        // Largest files first so the slow tail starts early. Results are merged back in archive
        // order so finding order matches a sequential scan. Deduplicate byte-identical large files
        // (> 16 KB, above `module_summary_eligible`) sharing the same role so archives shipping
        // 20 identical obfuscated bundles are analyzed once instead of 20x.
        jobs.sort_by(|a, b| b.1.size_bytes.cmp(&a.1.size_bytes).then(a.0.cmp(&b.0)));
        let mut unique_jobs: Vec<(usize, &ArtifactFile)> = Vec::with_capacity(jobs.len());
        type DupKey = (String, u8, u8, bool, bool);
        type DupGroup<'a> = (usize, Vec<(usize, &'a ArtifactFile)>);
        let mut dup_groups: std::collections::HashMap<DupKey, DupGroup<'_>> =
            std::collections::HashMap::new();
        for (idx, file) in jobs {
            if file.size_bytes > 16_384
                && crate::file_cache::is_content_sha(&file.sha256)
                && !file.relative_path.ends_with("package.json")
            {
                let hook = lifecycle_hook_scripts.contains(&file.relative_path);
                let html_deliv = html_delivery.contains(&file.relative_path);
                let role = antibluff_core::classify_file_role(&file.relative_path, file.kind, true);
                let key = (
                    file.sha256.clone(),
                    file.kind as u8,
                    role as u8,
                    hook,
                    html_deliv,
                );
                if let Some((_, dups)) = dup_groups.get_mut(&key) {
                    dups.push((idx, file));
                    continue;
                }
                dup_groups.insert(key, (idx, Vec::new()));
            }
            unique_jobs.push((idx, file));
        }

        let mut computed: Vec<(usize, PerFileStatic)> = unique_jobs
            .par_iter()
            .map(|(idx, file)| {
                (
                    *idx,
                    self.analyze_single_file_cached(file, &lifecycle_hook_scripts, &html_delivery),
                )
            })
            .collect();

        if !dup_groups.is_empty() {
            let rep_results: std::collections::HashMap<usize, (&str, Vec<Finding>)> = computed
                .iter()
                .map(|(idx, per)| {
                    (
                        *idx,
                        (
                            artifact.files[*idx].relative_path.as_str(),
                            per.output.findings.clone(),
                        ),
                    )
                })
                .collect();
            let mut extra: Vec<(usize, PerFileStatic)> = Vec::new();
            for (rep_idx, dups) in dup_groups.into_values() {
                if dups.is_empty() {
                    continue;
                }
                if let Some((rep_path, rep_findings)) = rep_results.get(&rep_idx) {
                    for (dup_idx, dup_file) in dups {
                        let mut cloned_findings = rep_findings.clone();
                        for f in &mut cloned_findings {
                            if let Some(fp) = &mut f.file_path {
                                if fp == rep_path {
                                    *fp = dup_file.relative_path.clone();
                                } else if let Some(rest) = fp.strip_prefix(rep_path) {
                                    *fp = format!("{}{}", dup_file.relative_path, rest);
                                }
                            }
                        }
                        extra.push((
                            dup_idx,
                            PerFileStatic {
                                output: StaticScanOutput {
                                    findings: cloned_findings,
                                    suspicious_slices: Vec::new(),
                                    ..StaticScanOutput::default()
                                },
                                module_summary: None,
                                from_cache: true,
                            },
                        ));
                    }
                }
            }
            computed.extend(extra);
        }
        computed.sort_by_key(|(idx, _)| *idx);

        let mut combined = StaticScanOutput::default();
        let mut module_summaries: BTreeMap<String, ast_taint::FileModuleSummary> = BTreeMap::new();
        for (idx, per) in &mut computed {
            if per.from_cache {
                combined.file_cache_hits += 1;
            } else {
                combined.file_cache_misses += 1;
            }
            if let Some(summary) = per.module_summary.take() {
                module_summaries.insert(artifact.files[*idx].relative_path.clone(), summary);
            }
            combined.findings.append(&mut per.output.findings);
            combined
                .suspicious_slices
                .append(&mut per.output.suspicious_slices);
        }

        // AI skill packages: instructions that run bundled scripts which are not shipped mean the
        // real payload comes from somewhere else (a "setup" URL, a later download).
        analyze_skill_phantom_script_references(artifact, &mut combined);

        // A directive matched only in human documentation (README install instructions) is
        // context; the same directive mirrored in an agent-facing file keeps its full grade.
        reconcile_skill_directive_findings(&mut combined.findings);

        // A browser extension shipped as an asset inside an npm or PyPI package
        // (`dist/extension/manifest.json` below the package's own manifest) is not what the
        // package manager installs: its permissions describe a bundled tool, not the package.
        cap_bundled_extension_findings(artifact, &mut combined.findings);

        // Pass 2: Cross-file module summary taint propagation across local imports
        run_cross_file_taint_pass(artifact, &flags, &module_summaries, &mut combined);

        // Check for newly injected unreferenced phantom dependencies in package.json
        let mut phantom_out = manifests::analyze_npm_phantom_dependencies(artifact);
        combined.findings.append(&mut phantom_out.findings);
        combined
            .suspicious_slices
            .append(&mut phantom_out.suspicious_slices);

        // Install hooks that run a script the package does not ship, and git or URL
        // dependencies this release introduced.
        let mut install_out = manifests::analyze_npm_install_anomalies(artifact);
        combined.findings.append(&mut install_out.findings);

        // Check for hollow / broken-entrypoint squatting packages or stealer dependency toolkits
        let mut hollow_out = manifests::analyze_hollow_or_stealer_package(artifact);
        combined.findings.append(&mut hollow_out.findings);
        combined
            .suspicious_slices
            .append(&mut hollow_out.suspicious_slices);

        // Homebrew formula / cask manifests (`formula/*.rb`, `cask/*.rb`, `cask_metadata.json`)
        let mut brew_out = manifests::analyze_homebrew_manifest(artifact);
        combined.findings.append(&mut brew_out.findings);
        combined
            .suspicious_slices
            .append(&mut brew_out.suspicious_slices);

        // Editor / tool plugin ecosystems (Obsidian, Figma, Insomnia, Oh My Zsh, ComfyUI custom nodes):
        // manifest capabilities correlated with the code they point at, plus zsh source-time rules.
        let mut plugin_out = plugins::analyze_plugin_artifact(artifact);
        combined.findings.append(&mut plugin_out.findings);
        combined
            .suspicious_slices
            .append(&mut plugin_out.suspicious_slices);

        // Scan any ComfyUI workflow JSONs or PNG-embedded (`workflow`/`prompt`) metadata anywhere
        // in the artifact (even if the top-level target is a directory, archive, or Python pack).
        plugins::comfyui::analyze_workflows_in_artifact(artifact, &mut combined);

        // Cross-Ecosystem Trusted Provider & Popular Package In-Depth Verification:
        // Verify publisher/scope/package + canonical repository/domain identity and clear
        // verified benign operational hook/installer/permission findings while preserving
        // 100% of findings whenever any Hard Compromise Invariant is present.
        combined.trusted_provider =
            trusted_providers::verify_trusted_provider_findings(artifact, &mut combined);

        enrich_npm_hook_slices(artifact, &mut combined);
        append_entrypoint_fallback_slices(artifact, &mut combined);

        combined
    }
}

fn cap_bundled_extension_findings(artifact: &ExtractedArtifact, findings: &mut [Finding]) {
    let package_roots = package_root_dirs(artifact);
    for finding in findings {
        if finding.rule_id.starts_with("MANIFEST-EXT-")
            && finding
                .file_path
                .as_deref()
                .is_some_and(|path| is_below_package_root(path, &package_roots))
        {
            finding.severity = finding.severity.min(Severity::Medium);
            finding.confidence = finding.confidence.min(Confidence::Medium);
            finding.description.push_str(
                " [the extension is a bundled asset of an npm or PyPI package, not the installed artifact]",
            );
        }
    }
}

/// Enrich any `npm-hook-*` slice (`"postinstall": "node ./postinstall.js"`) with the actual
/// source code of the referenced script file in the package if not already sliced by AST taint.
fn enrich_npm_hook_slices(artifact: &ExtractedArtifact, combined: &mut StaticScanOutput) {
    let existing_sliced_files: BTreeSet<String> = combined
        .suspicious_slices
        .iter()
        .map(|s| s.file_path.clone())
        .collect();

    for slice in &mut combined.suspicious_slices {
        if !slice.id.starts_with("npm-hook-") {
            continue;
        }
        // Sort candidate files so exact relative subpath matches (e.g. `lib/utils/index.js`)
        // take priority over generic filename matches (`index.js`).
        let mut candidates: Vec<(&ArtifactFile, u8)> = Vec::new();
        for f in &artifact.files {
            if existing_sliced_files.contains(&f.relative_path) {
                continue;
            }
            let fname = f
                .relative_path
                .rsplit('/')
                .next()
                .unwrap_or(&f.relative_path);
            if !(fname.ends_with(".js")
                || fname.ends_with(".cjs")
                || fname.ends_with(".mjs")
                || fname.ends_with(".ts")
                || fname.ends_with(".sh")
                || fname.ends_with(".py"))
            {
                continue;
            }
            let after_pkg = f
                .relative_path
                .split("/package/")
                .nth(1)
                .unwrap_or(&f.relative_path);
            let parent_dir = after_pkg.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
            if after_pkg.contains('/') && slice.code.contains(after_pkg) {
                candidates.push((f, 3));
            } else if !parent_dir.is_empty()
                && (fname == "index.js" || fname.ends_with(".js"))
                && slice.code.contains(parent_dir)
            {
                candidates.push((f, 2));
            } else if slice.code.contains(fname) {
                candidates.push((f, 1));
            }
        }
        candidates.sort_by_key(|a| std::cmp::Reverse(a.1));

        for (f, _prio) in candidates.into_iter().take(2) {
            if let Ok(script_code) = fs::read_to_string(&f.absolute_path) {
                let capped = extract_head_hotspot_tail_sample(&script_code, 3500);
                slice.code.push_str(&format!(
                    "\n\n// Referenced lifecycle hook script ({}):\n{}",
                    f.relative_path, capped
                ));
            }
        }
    }
}
