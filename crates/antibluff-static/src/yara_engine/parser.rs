//! Lightweight YARA rule source parser.

use super::{CompiledYaraRule, PatternMatcher, YaraCondition, YaraPattern};
use antibluff_core::{Confidence, Severity, ThreatCategory};
use anyhow::Result;
use regex::bytes::Regex as BytesRegex;
use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

pub fn parse_yara_source(src: &str) -> Result<Vec<CompiledYaraRule>> {
    static RULE_RE: OnceLock<Regex> = OnceLock::new();
    static META_RE: OnceLock<Regex> = OnceLock::new();
    static STR_LIT_RE: OnceLock<Regex> = OnceLock::new();
    static STR_REGEX_RE: OnceLock<Regex> = OnceLock::new();

    let rule_re = RULE_RE.get_or_init(|| {
        Regex::new(r"(?ms)rule\s+([A-Za-z0-9_]+)\s*\{(.*?)^\}").expect("valid yara rule regex")
    });
    let meta_re = META_RE.get_or_init(|| {
        Regex::new(r#"([A-Za-z0-9_]+)\s*=\s*"([^"]*)""#).expect("valid yara meta regex")
    });
    let str_lit_re = STR_LIT_RE.get_or_init(|| {
        Regex::new(r#"^\s*(\$[A-Za-z0-9_]+)\s*=\s*"((?:\\.|[^"\\])*)"(.*)$"#)
            .expect("valid yara string literal regex")
    });
    let str_regex_re = STR_REGEX_RE.get_or_init(|| {
        Regex::new(r#"^\s*(\$[A-Za-z0-9_]+)\s*=\s*/((?:\\.|[^/\\])*)/(.*)$"#)
            .expect("valid yara string regex pattern")
    });

    let mut rules = Vec::new();

    for caps in rule_re.captures_iter(src) {
        let rule_name = caps[1].to_string();
        let body = &caps[2];

        let mut meta = HashMap::new();
        for m in meta_re.captures_iter(body) {
            meta.insert(m[1].to_string(), m[2].to_string());
        }

        let mut patterns = Vec::new();
        for line in body.lines() {
            let trimmed = line.trim();
            if !trimmed.starts_with('$') {
                continue;
            }
            if let Some(sc) = str_lit_re.captures(trimmed) {
                let ident = sc[1].to_string();
                let unescaped = sc[2]
                    .replace("\\\"", "\"")
                    .replace("\\\\", "\\")
                    .replace("\\n", "\n")
                    .replace("\\t", "\t");
                let mods = sc[3].to_ascii_lowercase();
                let matcher = if mods.contains("nocase") {
                    PatternMatcher::LiteralNoCase(unescaped.to_ascii_lowercase().into_bytes())
                } else {
                    PatternMatcher::Literal(unescaped.into_bytes())
                };
                patterns.push(YaraPattern {
                    identifier: ident,
                    matcher,
                });
            } else if let Some(rc) = str_regex_re.captures(trimmed) {
                let ident = rc[1].to_string();
                let pattern_str = &rc[2];
                if let Ok(compiled) = BytesRegex::new(pattern_str) {
                    patterns.push(YaraPattern {
                        identifier: ident,
                        matcher: PatternMatcher::Regex(compiled),
                    });
                }
            }
        }

        let condition = if body.contains("all of them") {
            YaraCondition::AllOfThem
        } else {
            YaraCondition::AnyOfThem
        };

        let severity = match meta.get("severity").map(String::as_str).unwrap_or("HIGH") {
            "CRITICAL" => Severity::Critical,
            "HIGH" => Severity::High,
            "MEDIUM" => Severity::Medium,
            "LOW" => Severity::Low,
            _ => Severity::Medium,
        };
        let confidence = match meta.get("confidence").map(String::as_str).unwrap_or("HIGH") {
            "HIGH" => Confidence::High,
            "MEDIUM" => Confidence::Medium,
            _ => Confidence::Low,
        };
        let category = match meta
            .get("category")
            .map(String::as_str)
            .unwrap_or("remote_control_c2")
        {
            "reverse_shell" => ThreatCategory::ReverseShell,
            "credential_exfiltration" => ThreatCategory::CredentialExfiltration,
            "persistence" => ThreatCategory::Persistence,
            "backdoor_obfuscation" => ThreatCategory::BackdoorObfuscation,
            _ => ThreatCategory::RemoteControlC2,
        };

        let id = meta
            .remove("id")
            .unwrap_or_else(|| format!("YARA-{}", rule_name));
        let title = meta.remove("title").unwrap_or_else(|| rule_name.clone());
        let description = meta
            .remove("description")
            .unwrap_or_else(|| format!("Matched YARA rule {}", rule_name));
        let cwe_ids = meta.remove("cwe").map(|c| vec![c]).unwrap_or_default();

        rules.push(CompiledYaraRule {
            rule_name,
            id,
            title,
            description,
            severity,
            confidence,
            category,
            cwe_ids,
            patterns,
            condition,
        });
    }

    Ok(rules)
}
