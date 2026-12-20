//! OpenAI-compatible function-calling schemas for the agentic auditor's base tools.

use serde_json::{json, Value};

pub(super) fn base_tool_definitions() -> Value {
    json!([
        {
            "type": "function",
            "function": {
                "name": "list_files",
                "description": "List files in the unpacked package: `relative path | kind | size | sha256-8`. Optional `path_prefix` narrows the listing.",
                "parameters": {
                    "type": "object",
                    "properties": { "path_prefix": { "type": "string", "description": "only list paths starting with this prefix" } },
                    "additionalProperties": false
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "read_file",
                "description": "Read a text file (source, config, manifest, script). Returns at most 400 lines / 8000 chars per call; use start_line/end_line or char_offset (for minified 1-line bundles) to inspect specific sections. Binary files are refused — use binary_triage for those.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "exact path from list_files" },
                        "start_line": { "type": "integer", "description": "1-based first line" },
                        "end_line": { "type": "integer", "description": "1-based last line (inclusive)" },
                        "char_offset": { "type": "integer", "description": "0-based character offset within the selected lines (for minified single-line bundles)" }
                    },
                    "required": ["path"],
                    "additionalProperties": false
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "search_files",
                "description": "Regex search across the package's text files. Returns `path:line: text` matches (max 50). Optional path_prefix narrows; include_binary=true also searches native binaries and archives as lossy text.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "pattern": { "type": "string", "description": "regular expression" },
                        "path_prefix": { "type": "string" },
                        "include_binary": { "type": "boolean" }
                    },
                    "required": ["pattern"],
                    "additionalProperties": false
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "read_manifest",
                "description": "Pretty-print the package manifest (package.json / manifest.json …). Auto-detects the top-level manifest when no path is given.",
                "parameters": {
                    "type": "object",
                    "properties": { "path": { "type": "string" } },
                    "additionalProperties": false
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "decode_payload",
                "description": "Run the deobfuscation pipeline on an inline string or a file: base64 layers, hex escapes, charcode arrays, ROT/AES loaders. Returns decoded chains and decoded text plus any DEOBF-* rule hits.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "text": { "type": "string", "description": "inline suspicious string" },
                        "path": { "type": "string", "description": "file to decode instead of inline text" }
                    },
                    "additionalProperties": false
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "yara_scan",
                "description": "Re-run the embedded YARA rules on one file: reverse shells, credential stores, droppers, exfil endpoints, miners, persistence.",
                "parameters": {
                    "type": "object",
                    "properties": { "path": { "type": "string" } },
                    "required": ["path"],
                    "additionalProperties": false
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "binary_triage",
                "description": "Fast triage of a native binary: format, architectures, stripped, RWX segments, section entropy, suspicious imports/strings, embedded compressed or shifted payloads, and a hint whether Ghidra decompilation is warranted.",
                "parameters": {
                    "type": "object",
                    "properties": { "path": { "type": "string" } },
                    "required": ["path"],
                    "additionalProperties": false
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "binary_strings",
                "description": "Extract printable ASCII strings from any file (max 80), optionally filtered by a regex — useful inside binaries and opaque blobs.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "min_len": { "type": "integer" },
                        "filter": { "type": "string", "description": "regex a string must match to be returned" }
                    },
                    "required": ["path"],
                    "additionalProperties": false
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "ghidra_decompile",
                "description": "Decompile a native binary with Ghidra headless and return its dangerous sink functions with decompiled C (slower: tens of seconds; capped at the per-package Ghidra budget — usually call binary_triage first and only decompile what it flags).",
                "parameters": {
                    "type": "object",
                    "properties": { "path": { "type": "string" } },
                    "required": ["path"],
                    "additionalProperties": false
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "get_static_details",
                "description": "Return full static finding descriptions, evidence snippets, and already-extracted suspicious slices (sources, sinks, trigger reasons, code previews). Optional `file_path` or `rule_id` filters.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "file_path": { "type": "string" },
                        "rule_id": { "type": "string" }
                    },
                    "additionalProperties": false
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "extract_network_and_exec_ioc",
                "description": "Scan the package deterministically for all URLs, raw IPv4 addresses, declared vendor URL, and whether every contacted URL binds to the package's declared vendor apex.",
                "parameters": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "inspect_startup_hooks",
                "description": "List all automatic execution surfaces in the package: npm lifecycle scripts (preinstall/install/postinstall/prepare), Python .pth startup hooks and setup.py cmdclass, and VS Code activationEvents.",
                "parameters": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "trace_imports_and_calls",
                "description": "List all imports/requires in a source file and which other files in the package reference it.",
                "parameters": {
                    "type": "object",
                    "properties": { "path": { "type": "string" } },
                    "required": ["path"],
                    "additionalProperties": false
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "inspect_dependencies",
                "description": "Inspect declared package dependencies, flagging circular self-dependencies, non-registry URL/git specs, and platform-specific binary companion packages.",
                "parameters": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "rank_bundle_closures",
                "description": "Scan 100% of a large JS/TS bundle (never skipping node_modules or vendored modules), rank all module closures/windows by behavioral risk (secrets+network, exec+decoding, webhooks/raw IPs, entry/tail position), and return the highest-risk excerpts with char_offset for follow-up read_file calls.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "exact path from list_files" },
                        "top_k": { "type": "integer", "description": "number of highest-risk closures to return (default 8, max 12)" }
                    },
                    "required": ["path"],
                    "additionalProperties": false
                }
            }
        }
    ])
}
