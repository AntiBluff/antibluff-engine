//! Comment-range scanners (JS/TS/Python) and raw byte-slice search helpers for YARA matching.

/// Byte ranges of the comments in a JavaScript, TypeScript or Python source file. Empty for
/// any other file, and for a file too large to be hand-written source. A comment that is
/// never closed is not a comment here: what follows it stays code.
pub(super) fn comment_ranges(lower_path: &str, data: &[u8]) -> Vec<(usize, usize)> {
    const SCRIPT: [&str; 8] = [".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"];
    if data.len() > 4 * 1024 * 1024 {
        return Vec::new();
    }
    if SCRIPT.iter().any(|ext| lower_path.ends_with(ext)) {
        script_comment_ranges(data)
    } else if lower_path.ends_with(".py") {
        python_comment_ranges(data)
    } else {
        Vec::new()
    }
}

pub(super) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn python_comment_ranges(data: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let n = data.len();
    let mut i = 0;
    while i < n {
        match data[i] {
            b'#' => {
                let start = i;
                while i < n && data[i] != b'\n' {
                    i += 1;
                }
                out.push((start, i));
            }
            quote @ (b'"' | b'\'') => {
                let triple = i + 2 < n && data[i + 1] == quote && data[i + 2] == quote;
                i += if triple { 3 } else { 1 };
                while i < n {
                    if data[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if triple {
                        if data[i] == quote
                            && i + 2 < n
                            && data[i + 1] == quote
                            && data[i + 2] == quote
                        {
                            i += 3;
                            break;
                        }
                    } else if data[i] == quote || data[i] == b'\n' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    out
}

fn script_comment_ranges(data: &[u8]) -> Vec<(usize, usize)> {
    // After one of these words a `/` starts a regular expression, not a division.
    const BEFORE_REGEX: [&[u8]; 12] = [
        b"return", b"typeof", b"case", b"in", b"of", b"delete", b"void", b"throw", b"new", b"do",
        b"else", b"yield",
    ];
    let mut out = Vec::new();
    let n = data.len();
    let mut i = 0;
    // Template literals nest: `${ ... }` holds code, which may hold another template.
    // `Some(depth)` is code inside a template (brace depth), `None` is template text.
    let mut stack: Vec<Option<usize>> = Vec::new();
    // The last byte of code that is not white space, and where the last word started.
    let mut prev: u8 = b'(';
    let mut word_start = 0usize;
    let mut in_word = false;
    while i < n {
        let c = data[i];
        if matches!(stack.last(), Some(None)) {
            // Template text.
            match c {
                b'\\' => i += 2,
                b'`' => {
                    stack.pop();
                    prev = b'`';
                    i += 1;
                }
                b'$' if i + 1 < n && data[i + 1] == b'{' => {
                    stack.push(Some(0));
                    prev = b'(';
                    i += 2;
                }
                _ => i += 1,
            }
            continue;
        }
        let is_word = c.is_ascii_alphanumeric() || c == b'_' || c == b'$';
        if is_word && !in_word {
            word_start = i;
        }
        match c {
            b'"' | b'\'' => {
                i += 1;
                while i < n && data[i] != c && data[i] != b'\n' {
                    i += if data[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
                prev = b'"';
            }
            b'`' => {
                stack.push(None);
                i += 1;
            }
            b'{' => {
                if let Some(Some(depth)) = stack.last_mut() {
                    *depth += 1;
                }
                prev = c;
                i += 1;
            }
            b'}' => {
                match stack.last_mut() {
                    Some(Some(0)) => {
                        stack.pop();
                    }
                    Some(Some(depth)) => *depth -= 1,
                    _ => {}
                }
                prev = c;
                i += 1;
            }
            b'/' if i + 1 < n && data[i + 1] == b'/' => {
                let start = i;
                while i < n && data[i] != b'\n' {
                    i += 1;
                }
                out.push((start, i));
            }
            b'/' if i + 1 < n && data[i + 1] == b'*' => {
                match find_subslice(&data[i + 2..], b"*/") {
                    Some(at) => {
                        let end = i + 2 + at + 2;
                        out.push((i, end));
                        i = end;
                    }
                    None => i = n,
                }
            }
            b'/' => {
                let after_word =
                    !in_word && (prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'$');
                let regex = if after_word {
                    let end = data[word_start..i]
                        .iter()
                        .rposition(|b| !b.is_ascii_whitespace())
                        .map_or(word_start, |at| word_start + at + 1);
                    BEFORE_REGEX.contains(&&data[word_start..end])
                } else {
                    !in_word && !matches!(prev, b')' | b']' | b'}' | b'"' | b'`')
                };
                i += 1;
                if regex {
                    let mut in_class = false;
                    while i < n && data[i] != b'\n' {
                        match data[i] {
                            b'\\' => i += 1,
                            b'[' => in_class = true,
                            b']' => in_class = false,
                            b'/' if !in_class => break,
                            _ => {}
                        }
                        i += 1;
                    }
                    i += 1;
                    prev = b'"';
                } else {
                    prev = b'/';
                }
            }
            _ => {
                if !c.is_ascii_whitespace() {
                    prev = c;
                }
                i += 1;
            }
        }
        in_word = is_word;
    }
    out
}
