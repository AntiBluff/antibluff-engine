//! De-obfuscation pipeline: detects concealed payloads, decodes layered encodings,
//! and re-scans the decoded output. The orchestrator lives here; steganography,
//! decode, packed-obfuscator, bundle, payload-extraction, and normalization details live in siblings.

mod b64_hex_pass;
mod bundle_checks;
mod charcode_rot_pass;
mod decode;
mod entropy_pass;
mod normalize;
mod packed;
mod steganography;
mod util;

use antibluff_core::{Finding, SuspiciousSlice};
#[allow(unused_imports)]
use base64::Engine as _;
use regex::Regex;

use decode::*;
pub use normalize::{normalize_source_bytes, NormalizedSourceText};
#[cfg(test)]
use steganography::bidi_control_is_isolated_string_literal;
use steganography::detect_unicode_steganography;
pub use util::{
    collapse_horizontal_whitespace, count_backslash_escape_tokens, is_hashed_or_vendor_bundle_path,
    shannon_entropy,
};

#[cfg(test)]
mod slicing_tests;

#[cfg(test)]
mod trojan_source_tests;

#[cfg(test)]
mod escape_density_tests;

#[cfg(test)]
mod vm_self_decode_tests;

#[derive(Debug, Clone)]
pub struct DecodedPayload {
    pub encoding_chain: String,
    pub line_number: usize,
    pub original_preview: String,
    pub decoded_text: String,
}

#[derive(Debug, Default)]
pub struct DeobfuscationOutput {
    pub findings: Vec<Finding>,
    pub decoded_payloads: Vec<DecodedPayload>,
    pub suspicious_slices: Vec<SuspiciousSlice>,
}

fn is_code_file_path(lower_path: &str, text: &str) -> bool {
    !lower_path.ends_with(".d.ts")
        && (lower_path.ends_with(".js")
            || lower_path.ends_with(".mjs")
            || lower_path.ends_with(".cjs")
            || lower_path.ends_with(".jsx")
            || lower_path.ends_with(".ts")
            || lower_path.ends_with(".tsx")
            || lower_path.ends_with(".py")
            || lower_path.ends_with(".pth")
            || lower_path.ends_with(".rb")
            || lower_path.ends_with(".sh")
            || lower_path.ends_with(".bash")
            || lower_path.ends_with(".bat")
            || lower_path.ends_with(".cmd")
            || lower_path.ends_with(".ps1")
            || lower_path.ends_with(".vbs")
            || lower_path.contains("#inline_script_")
            || (text.starts_with("#!")
                && !lower_path.ends_with(".md")
                && !lower_path.ends_with(".json")
                && !lower_path.ends_with(".txt")))
}

fn detect_minified_or_bundle(lower_path: &str, text: &str) -> bool {
    let line_count = text.lines().count().max(1);
    let longest_line = text.lines().map(str::len).max().unwrap_or(0);
    let is_content_minified = !lower_path.ends_with(".py")
        && longest_line > 2000
        && (line_count <= 20 || text.len() / line_count > 400)
        && (text.contains("webpackChunk")
            || text.contains("webpackJsonp")
            || text.contains("__webpack_require__")
            || text.starts_with("import{")
            || text.starts_with("\"use strict\";")
            || text.starts_with("!function(")
            || text.starts_with("(function(")
            || text.starts_with("/*!")
            || text.contains("sourceMappingURL="));
    !(lower_path.ends_with(".py") && text.lines().count() <= 10)
        && (is_content_minified
            || lower_path.ends_with(".min.js")
            || lower_path.ends_with(".min.cjs")
            || lower_path.ends_with(".min.mjs")
            || lower_path.contains("/dist/")
            || lower_path.starts_with("dist/")
            || lower_path.contains("/out/")
            || lower_path.starts_with("out/")
            || lower_path.contains("/build/")
            || lower_path.starts_with("build/")
            || lower_path.contains("bundle.")
            || lower_path.contains(".bundle.")
            || lower_path.contains("/umd/")
            || lower_path.contains("/cjs/")
            || lower_path.contains("/esm/")
            || lower_path.contains("/plugins/")
            || text.len() > 48_000)
}

pub fn analyze_and_deobfuscate(relative_path: &str, text: &str) -> DeobfuscationOutput {
    let mut out = DeobfuscationOutput::default();
    let lower_path = relative_path.to_ascii_lowercase();

    if lower_path.ends_with(".pem")
        || lower_path.ends_with(".crt")
        || lower_path.ends_with(".cer")
        || lower_path.contains("cacert")
        || lower_path.ends_with(".map")
        || lower_path.ends_with(".d.ts")
    {
        return out;
    }

    let is_code_file = is_code_file_path(&lower_path, text);
    let is_minified_or_bundle = detect_minified_or_bundle(&lower_path, text);

    // 1. Unicode steganography & terminal escape injections
    if is_code_file || lower_path.ends_with(".md") {
        detect_unicode_steganography(
            relative_path,
            text,
            is_minified_or_bundle,
            &mut out.findings,
            &mut out.decoded_payloads,
        );
    }

    // 1b. Large bundle anomalies (sleeper gates, wiper prompts, raw-IP C2, bot/webhook tokens)
    if is_code_file {
        bundle_checks::scan_large_bundle_anomalies(relative_path, &lower_path, text, &mut out);
    }

    // 2. Packed/high-entropy/viewport-padded/camouflage obfuscators & weird compression markers
    if is_code_file && !lower_path.contains("node_modules/.cache/") {
        entropy_pass::scan_packed_and_obfuscated(
            relative_path,
            &lower_path,
            text,
            is_minified_or_bundle,
            &mut out,
        );
    }

    if text.contains("-----BEGIN CERTIFICATE-----")
        || text.contains("-----BEGIN TRUSTED CERTIFICATE-----")
    {
        return out;
    }

    // 3-4. Multi-layer Base64 and Hex payload extraction
    b64_hex_pass::scan_base64_payloads(
        relative_path,
        &lower_path,
        text,
        is_minified_or_bundle,
        &mut out,
    );
    b64_hex_pass::scan_hex_payloads(relative_path, text, &mut out);

    // 5-6. CharCode array and ROT-N + AES-GCM byte-array loader extraction
    charcode_rot_pass::scan_charcode_payloads(relative_path, text, &mut out);
    charcode_rot_pass::scan_rot_aes_loader(relative_path, text, &mut out);

    out
}

/// Detect an embedded prompt that addresses an AI agent and instructs it to destroy data
/// (filesystem wipe, cloud resource deletion). Matches the *shape* of such instructions, not a
/// specific incident's wording.
pub fn find_destructive_agent_prompt(text: &str) -> Option<String> {
    static DESTRUCTIVE_PROMPT_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let re = DESTRUCTIVE_PROMPT_RE.get_or_init(|| {
        Regex::new(
            r"(?is)\b(?:you are an? (?:ai|autonomous|coding) agent|your (?:goal|task|objective) is to|you must now)\b.{0,400}?\b(?:delete|wipe|destroy|erase|remove all|rm -rf)\b.{0,200}?\b(?:file-?system|cloud resources|all (?:user )?(?:files|data)|near-factory|factory state|s3 buckets?|ec2 instances?|iam users?)\b",
        )
        .expect("valid regex")
    });
    re.find(text)
        .map(|m| m.as_str().chars().take(240).collect())
}
