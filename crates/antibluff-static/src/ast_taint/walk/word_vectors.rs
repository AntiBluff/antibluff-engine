//! Callee subword tokenizer, character-trigram cosine similarity, and concept anchor tables.

pub(super) const STOPWORDS: &[&str] = &[
    "this", "self", "super", "new", "var", "let", "const", "return", "await", "async", "function",
    "default", "exports", "module", "Object", "Array", "String", "Number", "Boolean", "Promise",
    "Math", "JSON", "console", "log", "warn", "error", "info",
];

pub(super) const CRED_ANCHORS: &[(&str, f64)] = &[
    ("credential", 0.96),
    ("credentials", 0.96),
    ("secret", 0.92),
    ("password", 0.92),
    ("passwd", 0.92),
    ("apikey", 0.94),
    ("privatekey", 0.95),
    ("mnemonic", 0.95),
    ("seedphrase", 0.95),
    ("keychain", 0.95),
    ("keyring", 0.95),
    ("cookie", 0.90),
    ("cookies", 0.90),
];

pub(super) const NET_ANCHORS: &[(&str, f64)] = &[
    ("http", 0.92),
    ("https", 0.92),
    ("request", 0.88),
    ("fetch", 0.92),
    ("axios", 0.95),
    ("urllib", 0.95),
    ("webhook", 0.95),
    ("beacon", 0.94),
    ("urlopen", 0.95),
    ("addrinfo", 0.94),
    ("hostbyname", 0.94),
];

pub(super) const EXEC_ANCHORS: &[(&str, f64)] = &[
    ("subprocess", 0.96),
    ("popen", 0.95),
    ("execve", 0.96),
    ("execfile", 0.95),
    ("spawn", 0.90),
    ("shell", 0.90),
    ("powershell", 0.96),
    ("windll", 0.96),
    ("startfile", 0.95),
];

pub(super) const FS_ANCHORS: &[(&str, f64)] = &[
    ("chmod", 0.95),
    ("chown", 0.94),
    ("symlink", 0.95),
    ("unlink", 0.92),
    ("rmtree", 0.95),
    ("writefile", 0.94),
    ("writetext", 0.94),
    ("writebytes", 0.94),
    ("quarantine", 0.95),
];

pub(super) const DECODE_ANCHORS: &[(&str, f64)] = &[
    ("b64decode", 0.96),
    ("base64", 0.92),
    ("fromhex", 0.95),
    ("charcode", 0.94),
    ("decompress", 0.94),
    ("cipheriv", 0.95),
    ("decipheriv", 0.95),
    ("decipher", 0.94),
    ("decrypt", 0.90),
    ("deobfuscate", 0.95),
];

/// Tokenize a callee chain across `.`, `_`, `-`, `/` and `camelCase` / `PascalCase` boundaries.
pub(crate) fn tokenize_callee_subwords(callee: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = callee.chars().collect();

    for i in 0..chars.len() {
        let c = chars[i];
        if !c.is_ascii_alphanumeric() {
            if current.len() >= 2 {
                tokens.push(current.to_ascii_lowercase());
            }
            current.clear();
            continue;
        }
        if c.is_ascii_uppercase() && !current.is_empty() {
            let prev = chars[i - 1];
            let next_is_lower = i + 1 < chars.len() && chars[i + 1].is_ascii_lowercase();
            if prev.is_ascii_lowercase() || (prev.is_ascii_uppercase() && next_is_lower) {
                if current.len() >= 2 {
                    tokens.push(current.to_ascii_lowercase());
                }
                current.clear();
            }
        }
        current.push(c);
    }
    if current.len() >= 2 {
        tokens.push(current.to_ascii_lowercase());
    }
    tokens
}

/// Compute character-trigram + stem cosine similarity in `0.0..=1.0` between a subword token and a concept anchor.
pub(crate) fn subword_vector_similarity(token: &str, anchor: &str) -> f64 {
    if token == anchor {
        return 1.0;
    }
    let t_stem = token
        .trim_end_matches('s')
        .trim_end_matches("ing")
        .trim_end_matches("ed");
    let a_stem = anchor
        .trim_end_matches('s')
        .trim_end_matches("ing")
        .trim_end_matches("ed");
    if t_stem.len() >= 3 && t_stem == a_stem {
        return 0.94;
    }
    if token.len() < 3 || anchor.len() < 3 {
        return 0.0;
    }

    let mut vec_a = [0f64; 256];
    let mut vec_b = [0f64; 256];
    let padded_t = format!("^{}$", token);
    let padded_a = format!("^{}$", anchor);

    for w in padded_t.as_bytes().windows(3) {
        let h = ((w[0] as usize)
            .wrapping_mul(31)
            .wrapping_add(w[1] as usize)
            .wrapping_mul(31)
            .wrapping_add(w[2] as usize))
            & 0xFF;
        vec_a[h] += 1.0;
    }
    for w in padded_a.as_bytes().windows(3) {
        let h = ((w[0] as usize)
            .wrapping_mul(31)
            .wrapping_add(w[1] as usize)
            .wrapping_mul(31)
            .wrapping_add(w[2] as usize))
            & 0xFF;
        vec_b[h] += 1.0;
    }

    let mut dot = 0.0;
    let mut norm_a = 0.0;
    let mut norm_b = 0.0;
    for i in 0..256 {
        dot += vec_a[i] * vec_b[i];
        norm_a += vec_a[i] * vec_a[i];
        norm_b += vec_b[i] * vec_b[i];
    }
    if norm_a == 0.0 || norm_b == 0.0 {
        return 0.0;
    }
    dot / (norm_a.sqrt() * norm_b.sqrt())
}
