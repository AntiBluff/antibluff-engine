use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct GhidraEnvironment {
    pub analyze_headless_path: PathBuf,
    pub java_home: Option<PathBuf>,
}

/// Automatically discover the local Ghidra `analyzeHeadless` script and required `JAVA_HOME`.
pub fn discover_ghidra_environment() -> Option<GhidraEnvironment> {
    let mut candidates: Vec<PathBuf> = Vec::new();

    if let Ok(explicit) = std::env::var("ANTIBLUFF_GHIDRA_HEADLESS") {
        candidates.push(PathBuf::from(explicit));
    }
    if let Ok(install_dir) = std::env::var("GHIDRA_INSTALL_DIR") {
        let base = PathBuf::from(install_dir);
        candidates.push(base.join("support/analyzeHeadless"));
        candidates.push(base.join("libexec/support/analyzeHeadless"));
    }

    // Check `/opt/homebrew/bin/ghidraRun` wrapper script if present
    let ghidra_run = PathBuf::from("/opt/homebrew/bin/ghidraRun");
    if ghidra_run.exists() {
        if let Ok(wrapper) = fs::read_to_string(&ghidra_run) {
            for token in wrapper.split('"') {
                if token.ends_with("/ghidraRun") {
                    if let Some(p) = PathBuf::from(token)
                        .parent()
                        .map(|p| p.join("support/analyzeHeadless"))
                    {
                        candidates.push(p);
                    }
                }
            }
        }
    }

    // Standard Homebrew Cellar & Caskroom paths on macOS
    for root in [
        "/opt/homebrew/Cellar/ghidra",
        "/usr/local/Cellar/ghidra",
        "/opt/homebrew/Caskroom/ghidra",
    ] {
        let root_path = Path::new(root);
        if let Ok(entries) = fs::read_dir(root_path) {
            for entry in entries.flatten() {
                let p = entry.path();
                candidates.push(p.join("libexec/support/analyzeHeadless"));
                if let Ok(sub_entries) = fs::read_dir(&p) {
                    for sub in sub_entries.flatten() {
                        candidates.push(sub.path().join("support/analyzeHeadless"));
                    }
                }
            }
        }
    }

    // Check PATH via `which analyzeHeadless`
    if let Ok(out) = Command::new("which").arg("analyzeHeadless").output() {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout);
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                candidates.push(PathBuf::from(trimmed));
            }
        }
    }

    let analyze_headless_path = candidates.into_iter().find(|p| p.exists())?;
    let java_home = discover_java_home();

    Some(GhidraEnvironment {
        analyze_headless_path,
        java_home,
    })
}

fn discover_java_home() -> Option<PathBuf> {
    if let Ok(jh) = std::env::var("JAVA_HOME") {
        let p = PathBuf::from(jh);
        if p.exists() {
            return Some(p);
        }
    }
    for candidate in [
        "/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home",
        "/opt/homebrew/opt/openjdk/libexec/openjdk.jdk/Contents/Home",
        "/usr/local/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home",
        "/usr/local/opt/openjdk/libexec/openjdk.jdk/Contents/Home",
    ] {
        let p = PathBuf::from(candidate);
        if p.exists() {
            return Some(p);
        }
    }
    None
}
