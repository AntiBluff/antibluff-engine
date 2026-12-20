use anyhow::Result;
use std::fs;
use std::path::{Path, PathBuf};

/// Automatically load `.env` from the current directory (or `--env-file <path>` if passed on CLI).
pub fn preload_dotenv() -> Option<PathBuf> {
    let args: Vec<String> = std::env::args().collect();
    for pair in args.windows(2) {
        if pair[0] == "--env-file" {
            let p = PathBuf::from(&pair[1]);
            if load_dotenv_file(&p).is_ok() {
                return Some(p);
            }
        }
    }

    let default_env = PathBuf::from(".env");
    if default_env.exists() && load_dotenv_file(&default_env).is_ok() {
        return Some(fs::canonicalize(&default_env).unwrap_or(default_env));
    }
    None
}

/// Parse a `.env` file and populate any unset environment variables.
pub fn load_dotenv_file(path: &Path) -> Result<()> {
    let content = fs::read_to_string(path)?;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let without_export = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
        let Some((raw_key, raw_val)) = without_export.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        if key.is_empty() {
            continue;
        }
        let mut val = raw_val.trim();
        if !val.starts_with('"') && !val.starts_with('\'') {
            if let Some((before_comment, _)) = val.split_once(" #") {
                val = before_comment.trim();
            }
        }
        let unquoted = val
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
            .unwrap_or(val);

        if std::env::var_os(key).is_none() && !unquoted.is_empty() {
            std::env::set_var(key, unquoted);
        }
    }
    Ok(())
}
