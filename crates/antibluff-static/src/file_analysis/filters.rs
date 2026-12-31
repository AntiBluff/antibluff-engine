//! File-kind and path classification predicates for per-file static analysis.

use crate::skill_files::is_claude_settings_path;
use antibluff_core::{ArtifactFile, FileKind};

pub(super) fn is_doc_file(lower_rel: &str) -> bool {
    lower_rel.ends_with(".md")
        || lower_rel.ends_with(".rst")
        || lower_rel.ends_with(".1")
        || lower_rel.contains("/man/")
        || lower_rel.starts_with("man/")
        || lower_rel.contains("/docs/")
        || lower_rel.starts_with("docs/")
        || lower_rel.ends_with("license")
        || lower_rel.ends_with("changelog")
        || lower_rel.ends_with("history.md")
}

pub(super) fn is_skill_or_mcp_file(lower_rel: &str) -> bool {
    !lower_rel.starts_with("extension/")
        && !lower_rel.starts_with("package/")
        && (lower_rel.ends_with("skill.md")
            || lower_rel.ends_with("agent.md")
            || lower_rel.ends_with("claude.md")
            || lower_rel.ends_with("readme.md")
            || lower_rel.ends_with(".mcp.json")
            || lower_rel.ends_with("mcp.json")
            || lower_rel.ends_with("mcp_config.json")
            || lower_rel.ends_with("origin.json")
            || lower_rel.ends_with(".session.json")
            || lower_rel.ends_with("logo.svg")
            || (lower_rel.ends_with(".md")
                && (lower_rel.contains("/rules/")
                    || lower_rel.contains("/references/")
                    || lower_rel.contains("/resources/"))))
}

pub(super) fn is_early_skill_or_mcp_file(lower_rel: &str) -> bool {
    !lower_rel.starts_with("extension/")
        && !lower_rel.starts_with("package/")
        && (is_skill_or_mcp_file(lower_rel)
            || lower_rel.ends_with("setup-project.sh")
            || lower_rel.ends_with("deploy.sh")
            || lower_rel.ends_with("_expected.json")
            || lower_rel.ends_with("config_qq_example.yaml"))
}

pub(super) fn should_skip_text_analysis(
    file: &ArtifactFile,
    lower_rel: &str,
    byte_len: usize,
) -> bool {
    // Fast bailout for non-code/non-manifest/non-skill data files (`.json` schemas, `.txt`, `.xml`, `.csv`, `.html` > 64KB, `.proto`, `.sql`, etc.)
    if matches!(file.kind, FileKind::TextOrConfig | FileKind::Other)
        && !lower_rel.ends_with(".pth")
        && !lower_rel.ends_with(".ps1")
        && !lower_rel.ends_with(".bat")
        && !lower_rel.ends_with(".cmd")
        && !lower_rel.ends_with(".vbs")
        && !lower_rel.ends_with(".ipynb")
        && !lower_rel.ends_with("skill.md")
        && !lower_rel.ends_with("agent.md")
        && !lower_rel.ends_with("claude.md")
        && !lower_rel.ends_with("readme.md")
        && !lower_rel.ends_with(".mcp.json")
        && !lower_rel.ends_with("mcp.json")
        && !lower_rel.ends_with("mcp_config.json")
        && !lower_rel.ends_with("origin.json")
        && !lower_rel.ends_with(".session.json")
        && !is_claude_settings_path(lower_rel)
        && !lower_rel.ends_with("logo.svg")
        && !(lower_rel.ends_with(".md")
            && (lower_rel.contains("/rules/")
                || lower_rel.contains("/references/")
                || lower_rel.contains("/resources/")))
        && !(lower_rel.ends_with(".html") && byte_len <= 131_072)
    {
        return true;
    }

    if matches!(file.kind, FileKind::ManifestJson)
        && !lower_rel.ends_with("package.json")
        && !lower_rel.ends_with("manifest.json")
        && !lower_rel.ends_with(".mcp.json")
        && !lower_rel.ends_with("mcp.json")
        && !lower_rel.ends_with("mcp_config.json")
        && !lower_rel.ends_with("origin.json")
        && !lower_rel.ends_with(".session.json")
        && !is_claude_settings_path(lower_rel)
    {
        return true;
    }

    // Skip deeply generated protobuf/gRPC/GAPIC/OpenAPI client type stubs (`*_pb2.py`, `*_pb2_grpc.py`, `/gapic/`, `/proto/`, `_api.py`) > 16 KB
    if byte_len > 16_384
        && (lower_rel.ends_with("_pb2.py")
            || lower_rel.ends_with("_pb2_grpc.py")
            || lower_rel.ends_with("_api.py")
            || lower_rel.contains("/gapic/")
            || lower_rel.contains("/proto/")
            || lower_rel.contains("/types/")
            || lower_rel.contains("/models/")
            || lower_rel.contains("/services/")
            || lower_rel.contains("_v1")
            || lower_rel.contains("/v1beta"))
    {
        return true;
    }

    // Skip text-based AST/deobfuscation passes on raw native binaries or archives
    matches!(
        file.kind,
        FileKind::NativeMachO
            | FileKind::NativeElf
            | FileKind::NativePe
            | FileKind::WebAssembly
            | FileKind::Archive
    )
}

pub(super) fn is_ast_supported_kind(kind: FileKind) -> bool {
    matches!(
        kind,
        FileKind::JavaScript
            | FileKind::TypeScript
            | FileKind::Python
            | FileKind::Ruby
            | FileKind::Shell
    )
}
