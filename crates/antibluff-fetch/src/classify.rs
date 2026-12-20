//! File-kind classification by extension and magic bytes.

use antibluff_core::FileKind;
use std::path::Path;

/// Inspect file header magic bytes and file extension to classify `FileKind`.
pub fn classify_file_kind(path: &Path, header_bytes: &[u8]) -> FileKind {
    // 1. Magic byte detection for native binaries (works even if disguised with .txt or .js extension!)
    if header_bytes.len() >= 4 {
        let magic_be = u32::from_be_bytes([
            header_bytes[0],
            header_bytes[1],
            header_bytes[2],
            header_bytes[3],
        ]);
        let magic_le = u32::from_le_bytes([
            header_bytes[0],
            header_bytes[1],
            header_bytes[2],
            header_bytes[3],
        ]);

        // Mach-O 32/64/Fat magic numbers
        if matches!(
            magic_be,
            0xfeedface | 0xfeedfacf | 0xcafebabe | 0xcafebabf | 0xcefaedfe | 0xcffaedfe
        ) || matches!(magic_le, 0xfeedface | 0xfeedfacf)
        {
            return FileKind::NativeMachO;
        }

        // ELF magic: \x7fELF
        if &header_bytes[0..4] == b"\x7fELF" {
            return FileKind::NativeElf;
        }

        // WebAssembly: \0asm
        if &header_bytes[0..4] == b"\0asm" {
            return FileKind::WebAssembly;
        }
    }

    // PE / COFF MZ header check via Goblin or MZ magic
    if header_bytes.len() >= 64 && &header_bytes[0..2] == b"MZ" {
        let pe_offset = u32::from_le_bytes([
            header_bytes[60],
            header_bytes[61],
            header_bytes[62],
            header_bytes[63],
        ]) as usize;
        if pe_offset + 4 <= header_bytes.len()
            && &header_bytes[pe_offset..pe_offset + 4] == b"PE\0\0"
        {
            return FileKind::NativePe;
        }
    }

    // Archive magic detection. Works at offset 0, and also just past a short text-comment
    // cloak: droppers prepend `/**`, `//`, `/*`, or `#` so a binary archive parses as a
    // JS/Python comment to text tooling (`/** !<arch>` hides a Debian package inside an
    // `index.js`). Only sniffed past the cloak for text/code extensions, since a real
    // archive file legitimately starts with its own magic bytes.
    let sniff_at = |off: usize| -> bool {
        let h = &header_bytes[off.min(header_bytes.len())..];
        (h.len() >= 8 && &h[..8] == b"!<arch>\n")
            || (h.len() >= 4 && &h[..4] == b"PK\x03\x04")
            || (h.len() >= 2 && &h[..2] == b"\x1f\x8b")
            || (h.len() >= 6 && &h[..6] == b"\xfd7zXZ\x00")
    };
    if sniff_at(0) {
        return FileKind::Archive;
    }
    let path_ext_lower = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(
        path_ext_lower.as_str(),
        "js" | "mjs"
            | "cjs"
            | "jsx"
            | "ts"
            | "tsx"
            | "py"
            | "rb"
            | "lua"
            | "vim"
            | "sh"
            | "json"
            | "toml"
            | "yaml"
            | "yml"
            | "txt"
            | "md"
            | "html"
            | "htm"
            | "cfg"
            | "ini"
    ) {
        // A declared text/code file may hide archive magic behind a short comment-cloak
        // (`/** !<arch>`); sniff every offset within the first 9 bytes. The magic bytes
        // contain non-text control characters, so a genuine text file cannot match.
        for off in 1..=8usize {
            if sniff_at(off) {
                return FileKind::Archive;
            }
        }
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if file_name == "package.json" || file_name == "manifest.json" {
        return FileKind::ManifestJson;
    }

    match ext.as_str() {
        "js" | "mjs" | "cjs" | "jsx" => FileKind::JavaScript,
        "ts" | "tsx" | "mts" | "cts" => FileKind::TypeScript,
        "py" | "pyw" | "pth" => FileKind::Python,
        "rb" => FileKind::Ruby,
        "lua" => FileKind::Lua,
        "sh" | "bash" | "zsh" | "zsh-theme" | "command" | "bat" | "cmd" | "ps1" | "vbs" => {
            FileKind::Shell
        }
        "dylib" | "bundle" => FileKind::NativeMachO,
        "so" => FileKind::NativeElf,
        "dll" | "exe" | "pyd" | "sys" => FileKind::NativePe,
        "node" => {
            // Prebuilt N-API native addon: check goblin fallback
            match goblin::Object::parse(header_bytes) {
                Ok(goblin::Object::Mach(_)) => FileKind::NativeMachO,
                Ok(goblin::Object::Elf(_)) => FileKind::NativeElf,
                Ok(goblin::Object::PE(_)) => FileKind::NativePe,
                _ => FileKind::NativeMachO,
            }
        }
        "wasm" => FileKind::WebAssembly,
        "zip" | "tgz" | "gz" | "tar" | "whl" | "crx" | "xpi" => FileKind::Archive,
        "json" | "toml" | "yaml" | "yml" | "plist" | "xml" | "html" | "htm" | "md" | "txt"
        | "cfg" | "ini" | "vim" => FileKind::TextOrConfig,
        _ => {
            // Check shebang for extensionless scripts (like Homebrew bin wrappers or npm bin scripts)
            let prefix = String::from_utf8_lossy(&header_bytes[..header_bytes.len().min(128)]);
            if let Some(first_line) = prefix.lines().next() {
                if first_line.starts_with("#!") {
                    if first_line.contains("node")
                        || first_line.contains("deno")
                        || first_line.contains("bun")
                    {
                        return FileKind::JavaScript;
                    }
                    if first_line.contains("python") {
                        return FileKind::Python;
                    }
                    if first_line.contains("ruby") {
                        return FileKind::Ruby;
                    }
                    if first_line.contains("lua") {
                        return FileKind::Lua;
                    }
                    if first_line.contains("sh")
                        || first_line.contains("bash")
                        || first_line.contains("zsh")
                    {
                        return FileKind::Shell;
                    }
                }
            }
            // Extensionless UTF-8 source scripts without a shebang (e.g. `python helper` or
            // `node loader` invoked from an install script): inspect leading non-comment lines
            // for unambiguous language module statements.
            if ext.is_empty()
                && !header_bytes.is_empty()
                && !header_bytes.contains(&0)
                && !matches!(
                    file_name.as_str(),
                    "license"
                        | "licence"
                        | "notice"
                        | "authors"
                        | "readme"
                        | "changelog"
                        | "history"
                        | "metadata"
                        | "pkg-info"
                        | "record"
                        | "wheel"
                        | "manifest"
                        | "top_level"
                        | "makefile"
                        | "dockerfile"
                        | "gemfile"
                        | "procfile"
                        | "rakefile"
                )
            {
                if let Ok(sample) = std::str::from_utf8(header_bytes) {
                    for line in sample
                        .lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("//"))
                        .take(8)
                    {
                        if line.starts_with("import ")
                            || (line.starts_with("from ") && line.contains(" import "))
                            || line.starts_with("def ")
                            || line.starts_with("exec(")
                            || line.starts_with("__import__(")
                        {
                            return FileKind::Python;
                        }
                        if line == "'use strict';"
                            || line == "\"use strict\";"
                            || line.starts_with("const ")
                            || line.starts_with("module.exports")
                            || line.starts_with("require(")
                        {
                            return FileKind::JavaScript;
                        }
                    }
                }
            }
            FileKind::Other
        }
    }
}
