use antibluff_core::{Finding, GhidraDecompiledFunction, SuspiciousSlice};
use anyhow::{Context, Result};
use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::discovery::GhidraEnvironment;
use super::findings::build_ghidra_findings;
use super::ANTIBLUFF_DECOMPILE_JAVA;

#[derive(Debug, Deserialize)]
struct GhidraScriptJsonOutput {
    #[serde(default)]
    total_functions: usize,
    #[serde(default)]
    sink_functions: Vec<GhidraDecompiledFunction>,
}

#[derive(Debug, Default)]
pub struct GhidraAnalysisOutput {
    pub total_functions: usize,
    pub sink_functions: Vec<GhidraDecompiledFunction>,
    pub findings: Vec<Finding>,
    pub suspicious_slices: Vec<SuspiciousSlice>,
}

/// Run Ghidra Headless Analyzer (`analyzeHeadless`) with `AntiBluffDecompile.java` on a native binary.
pub fn run_ghidra_headless(
    env: &GhidraEnvironment,
    binary_abs_path: &Path,
    relative_path: &str,
    timeout_secs: u64,
) -> Result<GhidraAnalysisOutput> {
    let work_dir = tempfile::tempdir().context("Failed to create temporary Ghidra workspace")?;
    let project_dir = work_dir.path().join("proj");
    let script_dir = work_dir.path().join("scripts");
    let output_json_path = work_dir.path().join("decompiled_sinks.json");

    fs::create_dir_all(&project_dir)?;
    fs::create_dir_all(&script_dir)?;

    let script_file = script_dir.join("AntiBluffDecompile.java");
    fs::write(&script_file, ANTIBLUFF_DECOMPILE_JAVA)?;

    tracing::info!(
        "Running Ghidra analyzeHeadless on '{}' via {}",
        relative_path,
        env.analyze_headless_path.display()
    );

    let mut cmd = Command::new(&env.analyze_headless_path);
    cmd.arg(&project_dir)
        .arg("AntiBluffProject")
        .arg("-import")
        .arg(binary_abs_path)
        .arg("-scriptPath")
        .arg(&script_dir)
        .arg("-postScript")
        .arg("AntiBluffDecompile.java")
        .arg(&output_json_path)
        .arg("-deleteProject")
        .arg("-analysisTimeoutPerFile")
        .arg(timeout_secs.to_string());

    // If $HOME/Library is not writable (e.g. inside a strict sandbox/container), provide a writable HOME with Library/
    let default_home_writable = std::env::var("HOME").ok().is_some_and(|h| {
        let test_dir = PathBuf::from(h).join("Library").join("ghidra");
        fs::create_dir_all(&test_dir).is_ok() && tempfile::NamedTempFile::new_in(&test_dir).is_ok()
    });

    if !default_home_writable {
        let isolated_home = work_dir.path().join("home");
        fs::create_dir_all(isolated_home.join("Library"))?;
        fs::create_dir_all(isolated_home.join(".ghidra"))?;
        cmd.env("HOME", &isolated_home);
        cmd.env(
            "JAVA_TOOL_OPTIONS",
            format!(
                "-Duser.home={} -Djava.io.tmpdir={}",
                isolated_home.display(),
                work_dir.path().display()
            ),
        );
    }

    if let Some(ref java_home) = env.java_home {
        cmd.env("JAVA_HOME", java_home);
        if let Ok(current_path) = std::env::var("PATH") {
            cmd.env(
                "PATH",
                format!("{}/bin:{}", java_home.display(), current_path),
            );
        }
    }

    cmd.stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    let mut child = cmd
        .spawn()
        .context("Failed to spawn Ghidra analyzeHeadless process")?;

    let wall_limit = std::time::Duration::from_secs(timeout_secs.saturating_add(15));
    let start_instant = std::time::Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if start_instant.elapsed() >= wall_limit {
            let _ = child.kill();
            let _ = child.wait();
            anyhow::bail!(
                "Ghidra analyzeHeadless exceeded wall-clock timeout ({:?}) on '{}'",
                wall_limit,
                relative_path
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    };

    if !output_json_path.exists() {
        anyhow::bail!(
            "Ghidra analyzeHeadless did not produce output JSON (exit: {}) for '{}'",
            status,
            relative_path
        );
    }

    let raw_json = fs::read_to_string(&output_json_path)?;
    let parsed: GhidraScriptJsonOutput = serde_json::from_str(&raw_json)
        .context("Failed to parse AntiBluffDecompile.java JSON output")?;

    let (findings, suspicious_slices) =
        build_ghidra_findings(relative_path, &parsed.sink_functions);

    Ok(GhidraAnalysisOutput {
        total_functions: parsed.total_functions,
        sink_functions: parsed.sink_functions,
        findings,
        suspicious_slices,
    })
}
