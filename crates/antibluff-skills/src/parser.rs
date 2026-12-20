use std::collections::BTreeMap;

/// Longest accepted skill id (the folder name): `load_skill` ids stay short.
const MAX_ID_CHARS: usize = 64;

/// Parse the flat `---`-delimited frontmatter block: `key: value` lines,
/// single-line values, optional quotes. Returns the fields and the body after
/// the closing `---`. The subset is deliberate — no new dependency, and
/// hand-written files stay readable.
pub(crate) fn parse_frontmatter(raw: &str) -> Result<(BTreeMap<String, String>, String), String> {
    let mut lines = raw.lines();
    if lines.next().map(str::trim_end) != Some("---") {
        return Err("SKILL.md must open with a `---` frontmatter block".to_string());
    }
    let mut fields = BTreeMap::new();
    let mut body_lines: Vec<&str> = Vec::new();
    let mut closed = false;
    for line in lines {
        if !closed {
            if line.trim_end() == "---" {
                closed = true;
                continue;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((key, value)) = trimmed.split_once(':') {
                let key = key.trim();
                if !key.is_empty() {
                    fields.insert(key.to_string(), unquote(value).to_string());
                }
            }
        } else {
            body_lines.push(line);
        }
    }
    if !closed {
        return Err("the frontmatter block is never closed with a second `---`".to_string());
    }
    Ok((fields, body_lines.join("\n")))
}

/// Strip matched surrounding quotes from a frontmatter value.
#[must_use]
fn unquote(value: &str) -> &str {
    let trimmed = value.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 {
        let (first, last) = (bytes[0], bytes[bytes.len() - 1]);
        if (first == b'"' && last == b'"') || (first == b'\'' && last == b'\'') {
            return &trimmed[1..trimmed.len() - 1];
        }
    }
    trimmed
}

/// A non-blank frontmatter field, trimmed.
#[must_use]
pub(crate) fn non_blank_field(fields: &BTreeMap<String, String>, key: &str) -> Option<String> {
    fields
        .get(key)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// Lowercase kebab-case, the shape `load_skill` ids and config keys expect.
#[must_use]
pub(crate) fn valid_skill_id(id: &str) -> bool {
    !id.is_empty()
        && id.chars().count() <= MAX_ID_CHARS
        && !id.starts_with('-')
        && !id.ends_with('-')
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// The rule ids a YARA-subset file declares: every `id = "…"` occurrence taken
/// as a whole word (so `$id = "…"` or `identity = "…"` never match). Used only
/// for the prefix convention check; parsing happens in the engine.
#[must_use]
pub(crate) fn yara_rule_ids(source: &str) -> Vec<String> {
    let mut ids = Vec::new();
    for line in source.lines() {
        let mut rest = line.trim();
        while let Some(at) = rest.find("id") {
            let boundary_before = rest[..at]
                .chars()
                .next_back()
                .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'));
            let after = &rest[at + 2..];
            let boundary_after = after
                .chars()
                .next()
                .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'));
            if boundary_before && boundary_after {
                if let Some(value) = after
                    .trim_start()
                    .strip_prefix('=')
                    .and_then(|tail| tail.trim_start().strip_prefix('"'))
                    .and_then(|quoted| quoted.split('"').next())
                {
                    ids.push(value.to_string());
                }
            }
            rest = &rest[at + 2..];
        }
    }
    ids
}
