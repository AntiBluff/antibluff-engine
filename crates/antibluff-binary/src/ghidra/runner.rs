use antibluff_core::{Finding, GhidraDecompiledFunction, SuspiciousSlice};
use anyhow::{Context, Result};
use serde::Deserialize;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};

use super::discovery::GhidraEnvironment;
use super::findings::build_ghidra_findings;
use super::ANTIBLUFF_DECOMPILE_JAVA;

const MAX_CAPTURED_LOG_BYTES: usize = 64 * 1024;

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

/// Create a temporary Ghidra workspace directory whose name does not start with `.`.
/// Ghidra 12.2+ (`ProjectLocator` -> `NamingUtilities.checkName`) rejects any project
/// path containing a path element starting with `.` (which `tempfile::tempdir()` produces
/// by default via its `.tmp` prefix).
pub(crate) fn create_ghidra_workspace() -> Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .prefix("antibluff-ghidra-")
        .tempdir()
        .context("Failed to create temporary Ghidra workspace")
}

/// Run Ghidra Headless Analyzer (`analyzeHeadless`) with `AntiBluffDecompile.java` on a native binary.
pub fn run_ghidra_headless(
    env: &GhidraEnvironment,
    binary_abs_path: &Path,
    relative_path: &str,
    timeout_secs: u64,
) -> Result<GhidraAnalysisOutput> {
    let work_dir = create_ghidra_workspace()?;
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

    // Always isolate Ghidra's user settings and temp directory inside the per-run workspace.
    // On macOS, the JVM reads `user.home` from the passwd database rather than `$HOME`, so
    // passing `-Duser.home` explicitly prevents sandbox write errors and avoids lock/log races
    // against `$HOME/Library/ghidra` during concurrent scans.
    let isolated_home = work_dir.path().join("home");
    fs::create_dir_all(isolated_home.join("Library"))?;
    fs::create_dir_all(isolated_home.join(".ghidra"))?;
    cmd.env("HOME", &isolated_home);
    let extra_opts = format!(
        "-Duser.home={} -Djava.io.tmpdir={}",
        isolated_home.display(),
        work_dir.path().display()
    );
    let merged_opts = match std::env::var("JAVA_TOOL_OPTIONS") {
        Ok(existing) if !existing.trim().is_empty() => format!("{} {}", existing, extra_opts),
        _ => extra_opts,
    };
    cmd.env("JAVA_TOOL_OPTIONS", merged_opts);

    if let Some(ref java_home) = env.java_home {
        cmd.env("JAVA_HOME", java_home);
        if let Ok(current_path) = std::env::var("PATH") {
            cmd.env(
                "PATH",
                format!("{}/bin:{}", java_home.display(), current_path),
            );
        }
    }

    // Close stdin so Ghidra's LaunchSupport can never block waiting on an interactive JDK prompt.
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .context("Failed to spawn Ghidra analyzeHeadless process")?;

    let stdout_handle = child.stdout.take().map(spawn_bounded_reader);
    let stderr_handle = child.stderr.take().map(spawn_bounded_reader);

    let wall_limit = std::time::Duration::from_secs(timeout_secs.saturating_add(15));
    let start_instant = std::time::Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if start_instant.elapsed() >= wall_limit {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_handle.map(|h| h.join());
            let _ = stderr_handle.map(|h| h.join());
            anyhow::bail!(
                "Ghidra analyzeHeadless exceeded wall-clock timeout ({:?}) on '{}'",
                wall_limit,
                relative_path
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    };

    let stdout_log = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr_log = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    if !output_json_path.exists() {
        let diag = format_failure_tail(&stderr_log, &stdout_log);
        anyhow::bail!(
            "Ghidra analyzeHeadless did not produce output JSON (exit: {}) for '{}'{}",
            status,
            relative_path,
            diag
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

fn spawn_bounded_reader<R: Read + Send + 'static>(
    mut reader: R,
) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        while let Ok(n) = reader.read(&mut chunk) {
            if n == 0 {
                break;
            }
            if buf.len() < MAX_CAPTURED_LOG_BYTES {
                let remaining = MAX_CAPTURED_LOG_BYTES - buf.len();
                buf.extend_from_slice(&chunk[..n.min(remaining)]);
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    })
}

fn format_failure_tail(stderr_log: &str, stdout_log: &str) -> String {
    let combined = if !stderr_log.trim().is_empty() {
        stderr_log
    } else {
        stdout_log
    };
    let tail: Vec<&str> = combined
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .rev()
        .take(4)
        .collect();
    if tail.is_empty() {
        String::new()
    } else {
        let ordered: Vec<&str> = tail.into_iter().rev().collect();
        format!(": {}", ordered.join(" | "))
    }
}
