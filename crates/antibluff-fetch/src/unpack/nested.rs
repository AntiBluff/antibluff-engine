use super::{safe_unpack_tar_gz, safe_unpack_zip_with_candidates};
use anyhow::Result;
use regex::Regex;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;
use walkdir::WalkDir;

const DEFAULT_PASSWORDS: &[&str] = &[
    "infected", "malware", "virus", "password", "1234", "123456", "admin", "secret", "root",
    "test", "pass", "extract",
];

const SCRIPT_EXTENSIONS: &[&str] = &[".py", ".js", ".ts", ".sh", ".rb"];

const KNOWN_ZIP_FORMAT_EXTENSIONS: &[&str] = &[
    ".jar", ".apk", ".aar", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".epub", ".npz",
    ".vsix", ".nupkg", ".egg", ".crx", ".xpi", ".kmz", ".ipynb",
];

/// Harvest candidate archive passwords from source/config files inside `root_dir`
/// (e.g., `pwd=b"secret"`, `setpassword(b"...")`, `-P pass`, or short string literals in `setup.py`/`index.js`),
/// combined with standard malware dataset passwords.
fn harvest_candidate_passwords(root_dir: &Path) -> Vec<String> {
    let mut passwords = Vec::new();
    if let Ok(env_pw) = std::env::var("ANTIBLUFF_ZIP_PASSWORD") {
        let trimmed = env_pw.trim();
        if !trimmed.is_empty() {
            passwords.push(trimmed.to_string());
        }
    }
    for &default_pw in DEFAULT_PASSWORDS {
        if !passwords.iter().any(|p| p == default_pw) {
            passwords.push(default_pw.to_string());
        }
    }

    static PW_HINT_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static SHORT_STR_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let pw_hint_re = PW_HINT_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:pwd|password|pass|setpassword|extractall|-P|-p)\s*[=:(,\s]+\s*b?['"]([^'"\r\n]{2,48})['"]"#,
        )
        .ok()
    });
    let short_str_re =
        SHORT_STR_RE.get_or_init(|| Regex::new(r#"b?['"]([A-Za-z0-9_!@#$%^&*.-]{3,32})['"]"#).ok());

    for entry in WalkDir::new(root_dir).into_iter().filter_map(|e| e.ok()) {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        let fname = p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !SCRIPT_EXTENSIONS.iter().any(|ext| fname.ends_with(ext)) {
            continue;
        }
        if entry.metadata().is_ok_and(|meta| meta.len() > 128 * 1024) {
            continue;
        }
        let Ok(text) = fs::read_to_string(p) else {
            continue;
        };

        if let Some(re) = pw_hint_re {
            for caps in re.captures_iter(&text) {
                let cand = &caps[1];
                if !passwords.iter().any(|p| p == cand) {
                    passwords.insert(1.min(passwords.len()), cand.to_string());
                }
            }
        }
        if matches!(fname.as_str(), "setup.py" | "index.js" | "__init__.py") {
            if let Some(re) = short_str_re {
                for caps in re.captures_iter(&text) {
                    let cand = &caps[1];
                    if passwords.len() < 40 && !passwords.iter().any(|p| p == cand) {
                        passwords.push(cand.to_string());
                    }
                }
            }
        }
    }

    passwords
}

fn is_disguised_zip(path: &Path, root_dir: &Path, lower_name: &str) -> bool {
    let rel_check = path
        .strip_prefix(root_dir)
        .unwrap_or(path)
        .to_string_lossy()
        .to_ascii_lowercase();
    let in_test_dir = rel_check.contains("/test/")
        || rel_check.contains("/tests/")
        || rel_check.starts_with("test/")
        || rel_check.starts_with("tests/");
    if in_test_dir
        || KNOWN_ZIP_FORMAT_EXTENSIONS
            .iter()
            .any(|ext| lower_name.ends_with(ext))
    {
        return false;
    }
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut hdr = [0u8; 4];
    f.read_exact(&mut hdr).is_ok() && &hdr == b"PK\x03\x04"
}

/// Unpack nested `.zip`, `.whl`, `.tgz`, `.tar.gz`, or disguised magic-byte archives found inside `root_dir`
/// up to `max_depth` levels, returning forensic descriptions of any inner encryption or disguised-archive anomalies.
pub fn unpack_nested_archives(root_dir: &Path, max_depth: usize) -> Result<Vec<String>> {
    let mut anomalies = Vec::new();

    for _depth in 0..max_depth {
        let mut archives_found = Vec::new();
        for entry in WalkDir::new(root_dir).into_iter().filter_map(|e| e.ok()) {
            if !entry.file_type().is_file() {
                continue;
            }
            let p = entry.path().to_path_buf();
            let lower = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();

            let is_explicit_archive = lower.ends_with(".zip")
                || lower.ends_with(".whl")
                || lower.ends_with(".tgz")
                || lower.ends_with(".tar.gz");
            let is_disguised = !is_explicit_archive && is_disguised_zip(&p, root_dir, &lower);

            if is_explicit_archive || is_disguised {
                archives_found.push((p, lower, is_disguised));
            }
        }

        if archives_found.is_empty() {
            break;
        }

        let candidate_passwords = harvest_candidate_passwords(root_dir);

        for (arch_path, lower, is_disguised) in archives_found {
            let Ok(bytes) = fs::read(&arch_path) else {
                continue;
            };
            let rel_display = arch_path
                .strip_prefix(root_dir)
                .unwrap_or(&arch_path)
                .to_string_lossy();

            if is_disguised {
                anomalies.push(format!(
                    "Disguised inner ZIP archive '{}' ({} bytes) has non-archive extension but PK\\x03\\x04 ZIP header",
                    rel_display,
                    bytes.len()
                ));
            }

            let unpack_target = match arch_path.file_name().and_then(|n| n.to_str()) {
                Some(name) => arch_path.with_file_name(format!("{name}.unpacked")),
                None => arch_path.with_extension("unpacked"),
            };
            if unpack_target.exists() {
                let _ = fs::remove_file(&arch_path);
                continue;
            }
            if lower.ends_with(".zip")
                || lower.ends_with(".whl")
                || bytes.starts_with(b"PK\x03\x04")
            {
                match safe_unpack_zip_with_candidates(&bytes, &unpack_target, &candidate_passwords)
                {
                    Ok((was_encrypted, matched_pw)) => {
                        if was_encrypted {
                            let pw_label = matched_pw.as_deref().unwrap_or("unknown");
                            if pw_label != "infected" {
                                anomalies.push(format!(
                                    "Inner archive '{}' inside package was password-protected and decrypted using password '{}' harvested from the package",
                                    rel_display, pw_label
                                ));
                            }
                        }
                        let _ = fs::remove_file(&arch_path);
                    }
                    Err(e) => {
                        let err_str = e.to_string();
                        if err_str.contains("password")
                            || err_str.contains("decrypt")
                            || err_str.contains("encrypted")
                        {
                            anomalies.push(format!(
                                "Inner archive '{}' ({} bytes) is password-protected/encrypted and could not be unlocked with standard or harvested passwords ({})",
                                rel_display,
                                bytes.len(),
                                err_str
                            ));
                        } else if err_str.contains("exceeded maximum") {
                            tracing::warn!(
                                "Skipping nested ZIP archive '{}' due to safety quota: {}",
                                rel_display,
                                err_str
                            );
                            anomalies.push(format!(
                                "Inner archive '{}' ({} bytes) exceeded unpacking safety quota ({})",
                                rel_display,
                                bytes.len(),
                                err_str
                            ));
                        }
                    }
                }
            } else {
                match safe_unpack_tar_gz(&bytes, &unpack_target) {
                    Ok(()) => {
                        let _ = fs::remove_file(&arch_path);
                    }
                    Err(e) => {
                        let err_str = e.to_string();
                        if err_str.contains("exceeded maximum") {
                            tracing::warn!(
                                "Skipping nested tar.gz archive '{}' due to safety quota: {}",
                                rel_display,
                                err_str
                            );
                            anomalies.push(format!(
                                "Inner archive '{}' ({} bytes) exceeded unpacking safety quota ({})",
                                rel_display,
                                bytes.len(),
                                err_str
                            ));
                        }
                    }
                }
            }
        }
    }
    Ok(anomalies)
}
