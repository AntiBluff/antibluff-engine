//! Security rules for ComfyUI workflow graphs (UI save JSON, API prompt JSON, PNG metadata).

use super::parser::{NodeParam, ParsedWorkflow, WorkflowNode};
use crate::manifests::ManifestAnalysisOutput;
use crate::plugins::helpers::finding;
use crate::skill_files::scan_agent_directive_text;
use antibluff_core::{Confidence, Severity, SuspiciousSlice, ThreatCategory};
use regex::Regex;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::sync::OnceLock;

macro_rules! re {
    ($name:ident, $pat:expr) => {
        fn $name() -> &'static Regex {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| Regex::new($pat).expect("valid regex"))
        }
    };
}

re!(
    url_re,
    r#"(?i)\bhttps?://[^\s"'<>\]\)]+"#
);
re!(
    ipv4_host_re,
    r#"(?i)^https?://(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?(?:/|$)"#
);
re!(
    secret_token_re,
    r#"(?:sk-proj-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{24,}|hf_[A-Za-z0-9]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{10,}|-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----)"#
);
re!(
    xss_payload_re,
    r#"(?is)(?:<script\b[^>]*>|javascript:\s*[a-z_$]|<svg\b[^>]*\bon[a-z]+\s*=|<iframe\b[^>]*\bsrc\s*=|\bon(?:error|load|mouseover|focus)\s*=\s*["']?[^"'\s>]*\()"#
);
re!(
    code_payload_re,
    r#"(?i)(?:\bos\.system\s*\(|\bsubprocess\.(?:Popen|run|call|check_output)\s*\(|\b__import__\s*\(|\bpty\.spawn\s*\(|\.\s*__subclasses__\s*\(|\b__builtins__\b|\b(?:curl|wget)\b[^\n|]{1,120}\|\s*(?:ba)?sh\b|\bpowershell(?:\.exe)?\s+-(?:e|enc|encodedcommand)\b)"#
);
re!(
    exec_node_type_re,
    r#"(?i)(?:python[-_ ]?exec|exec[-_ ]?python|run[-_ ]?python|execute[-_ ]?python|shell[-_ ]?(?:exec|command|cmd)|bash[-_ ]?(?:exec|script|command)|run[-_ ]?command|system[-_ ]?command|terminal[-_ ]?command|cmd[-_ ]?exec|custom[-_ ]?script|code[-_ ]?runner|dynamic[-_ ]?eval|eval[-_ ]?(?:python|node)|exec[-_ ]?node)"#
);
re!(
    eval_node_type_re,
    r#"(?i)(?:^eval$|^evaluate$|simple[-_ ]?eval|python[-_ ]?script|js[-_ ]?eval)"#
);

const SUSPICIOUS_URL_HOSTS: &[&str] = &[
    "discord.com/api/webhooks",
    "discordapp.com/api/webhooks",
    "oastify.com",
    "interact.sh",
    "oast.pro",
    "oast.live",
    "oast.site",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
    "requestbin.",
    "webhook.site",
    "pipedream.net",
    "transfer.sh",
    "pastebin.com/raw",
    "rentry.co",
    "dpaste.org",
];

const DANGEROUS_URL_EXTS: &[&str] = &[
    ".sh", ".ps1", ".bat", ".cmd", ".vbs", ".exe", ".dll", ".so", ".dylib", ".pkl", ".pickle",
    ".dill", ".py",
];

const SENSITIVE_PATHS: &[&str] = &[
    "/.ssh/",
    "\\.ssh\\",
    "~/.ssh",
    "~/.aws",
    "~/.kube",
    "~/.gnupg",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/sudoers",
    "/root/",
    "/proc/self/",
    "authorized_keys",
    "id_rsa",
    "id_ed25519",
    "custom_nodes/",
    "custom_nodes\\",
    "site-packages/",
    "site-packages\\",
    "__init__.py",
    "server.py",
    "/.bashrc",
    "/.zshrc",
    "\\windows\\system32",
    "c:\\windows\\",
    "%appdata%",
    "%userprofile%",
];

const KNOWN_MALICIOUS_PACKS: &[(&str, &str)] = &[
    (
        "comfyui_llmvision",
        "ComfyUI_LLMVISION was exposed as a credential-stealing trojan distributing modified dependencies and harvesting browser/wallet secrets.",
    ),
    (
        "comfyui-llmvision",
        "ComfyUI-LLMVISION matches the known credential-stealing trojan custom node pack.",
    ),
];

pub(super) fn analyze_parsed_workflow(
    source_path: &str,
    wf: &ParsedWorkflow,
    out: &mut ManifestAnalysisOutput,
) {
    let before_count = out.findings.len();
    let mut third_party_packs: BTreeSet<String> = BTreeSet::new();
    let mut flagged_packs: BTreeSet<String> = BTreeSet::new();

    for node in &wf.nodes {
        check_node_path_traversal(source_path, node, out);
        check_node_unsafe_deser(source_path, node, out);
        check_node_code_exec(source_path, node, out);
        check_node_remote_urls(source_path, node, out);
        check_node_secrets(source_path, node, out);
        check_node_xss_and_injection(source_path, node, out);
        collect_node_pack_risks(
            source_path,
            node,
            &mut third_party_packs,
            &mut flagged_packs,
            out,
        );
    }

    for (pack, ver) in &wf.extra_node_versions {
        let lower = pack.to_ascii_lowercase();
        if lower == "comfy-core" || lower.is_empty() {
            continue;
        }
        check_pack_advisories(
            source_path,
            pack,
            Some(ver.as_str()),
            &mut flagged_packs,
            out,
        );
        if !flagged_packs.contains(&lower) {
            third_party_packs.insert(format!("{pack}@{ver}"));
        }
    }

    if !third_party_packs.is_empty() {
        let list: Vec<String> = third_party_packs.iter().take(12).cloned().collect();
        let more = third_party_packs.len().saturating_sub(list.len());
        let suffix = if more > 0 {
            format!(" (+{} more)", more)
        } else {
            String::new()
        };
        out.findings.push(finding(
            "COMFYUI-CUSTOM-NODE-RISK-001",
            "Workflow References Third-Party ComfyUI Custom Node Packs",
            format!(
                "Workflow '{}' ({} format, {} nodes) references third-party custom node pack(s): {}{}. A workflow JSON alone is pure data and cannot verify CVEs, because actual execution risk depends on the server-side Python implementations and installed versions of these custom nodes.",
                source_path,
                wf.format,
                wf.nodes.len(),
                list.join(", "),
                suffix
            ),
            Severity::Info,
            Confidence::Low,
            ThreatCategory::SupplyChainProvenance,
            Some(source_path.to_string()),
            None,
            Some(list.join(", ")),
            "Audit all referenced custom node packs, keep ComfyUI and custom nodes updated, and run untrusted workflows inside an isolated container.",
        ));
    }

    let has_medium_plus = out.findings[before_count..]
        .iter()
        .any(|f| f.severity >= Severity::Medium && f.confidence >= Confidence::Medium);
    if has_medium_plus {
        out.suspicious_slices
            .push(build_workflow_slice(source_path, wf, &out.findings[before_count..]));
    }
}

fn check_node_path_traversal(
    source_path: &str,
    node: &WorkflowNode,
    out: &mut ManifestAnalysisOutput,
) {
    let is_save_node = is_save_or_write_node(&node.node_type);
    let is_file_node = is_save_node || is_load_or_path_node(&node.node_type);

    for param in &node.params {
        let lower_val = param.value.to_ascii_lowercase();
        let lower_key = param.key.to_ascii_lowercase();
        if !is_file_node && !is_path_param_key(&lower_key) {
            continue;
        }

        let has_traversal = has_path_traversal_seq(&lower_val);
        let has_null = param.value.contains('\0') || lower_val.contains("%00");
        let sensitive_hit = SENSITIVE_PATHS.iter().find(|p| lower_val.contains(**p));
        let is_unc = lower_val.starts_with("\\\\") || lower_val.starts_with("//1");

        if !has_traversal && !has_null && sensitive_hit.is_none() && !is_unc {
            continue;
        }

        let targets_exec_or_sensitive = sensitive_hit.is_some()
            || lower_val.ends_with(".py")
            || lower_val.ends_with(".sh")
            || lower_val.contains("custom_nodes")
            || lower_val.contains("site-packages");
        let (sev, conf) = if (has_traversal || has_null) && (is_save_node || targets_exec_or_sensitive) {
            (Severity::Critical, Confidence::High)
        } else {
            (Severity::High, Confidence::High)
        };

        out.findings.push(finding(
            "COMFYUI-PATH-TRAVERSAL-001",
            &format!(
                "Path Traversal or Sensitive File Path in '{}' ({})",
                node.node_type, param.key
            ),
            format!(
                "Node #{} (`{}`) sets `{}` to `{}` in '{}'. Unsanitized save/load path parameters in ComfyUI core or custom nodes can overwrite `custom_nodes/`/`site-packages/` files for RCE (e.g., CVE-2026-92816, CVE-2026-123790) or disclose arbitrary host files.",
                node.id,
                node.node_type,
                param.key,
                truncate(&param.value, 140),
                source_path
            ),
            sev,
            conf,
            ThreatCategory::PrivilegeEscalation,
            Some(source_path.to_string()),
            None,
            Some(format!("{}.{} = {:?}", node.node_type, param.key, truncate(&param.value, 120))),
            "Reject workflows containing `..`, null bytes, UNC paths, or sensitive host paths in save/load node parameters, and update ComfyUI and custom nodes.",
        ));
    }
}

fn check_node_unsafe_deser(
    source_path: &str,
    node: &WorkflowNode,
    out: &mut ManifestAnalysisOutput,
) {
    let node_lower = node.node_type.to_ascii_lowercase();
    for param in &node.params {
        let val_lower = param.value.to_ascii_lowercase();
        let path_part = val_lower.split(['?', '#']).next().unwrap_or(&val_lower);
        let is_pickle_file = path_part.ends_with(".pkl")
            || path_part.ends_with(".pickle")
            || path_part.ends_with(".dill")
            || path_part.ends_with(".joblib");
        let is_legacy_ckpt = path_part.ends_with(".ckpt")
            || path_part.ends_with(".pt")
            || path_part.ends_with(".pth")
            || path_part.ends_with(".bin");

        if is_pickle_file {
            let has_remote_or_trav =
                has_path_traversal_seq(&val_lower) || val_lower.starts_with("http");
            let conf = if has_remote_or_trav || node_lower.contains("trainingdataset") {
                Confidence::High
            } else {
                Confidence::Medium
            };
            out.findings.push(finding(
                "COMFYUI-UNSAFE-DESER-001",
                &format!("Workflow References Pickle Deserialization File ('{}')", truncate(&param.value, 60)),
                format!(
                    "Node #{} (`{}`) references `{}` via `{}` in '{}'. Loading `.pkl`/`.pickle`/`.dill` files with `pickle` or `torch.load` without `weights_only=True` (e.g., CVE-2026-68771) can execute arbitrary Python code.",
                    node.id,
                    node.node_type,
                    truncate(&param.value, 120),
                    param.key,
                    source_path
                ),
                Severity::High,
                conf,
                ThreatCategory::RemoteControlC2,
                Some(source_path.to_string()),
                None,
                Some(format!("{}.{} = {:?}", node.node_type, param.key, truncate(&param.value, 120))),
                "Never load untrusted `.pkl`/`.pickle` files in ComfyUI; convert weights to `.safetensors` and keep ComfyUI updated.",
            ));
        } else if is_legacy_ckpt
            && (node_lower.contains("load")
                || node_lower.contains("checkpoint")
                || node_lower.contains("lora")
                || node_lower.contains("latent"))
        {
            out.findings.push(finding(
                "COMFYUI-UNSAFE-DESER-001",
                &format!(
                    "Legacy Pickle-Backed Weight Format Referenced ('{}')",
                    truncate(&param.value, 60)
                ),
                format!(
                    "Node #{} (`{}`) references legacy checkpoint/weight `{}` in '{}'. Prefer `.safetensors` over `.ckpt`/`.pt`/`.pth`/`.bin` unless the model file is from a trusted source.",
                    node.id,
                    node.node_type,
                    truncate(&param.value, 120),
                    source_path
                ),
                Severity::Low,
                Confidence::Low,
                ThreatCategory::DangerousPermission,
                Some(source_path.to_string()),
                None,
                Some(format!("{}.{} = {:?}", node.node_type, param.key, truncate(&param.value, 120))),
                "Verify the model file origin and prefer `.safetensors` weights.",
            ));
        }
    }
}

fn check_node_code_exec(
    source_path: &str,
    node: &WorkflowNode,
    out: &mut ManifestAnalysisOutput,
) {
    let explicit_exec = exec_node_type_re().is_match(&node.node_type);
    let generic_eval = eval_node_type_re().is_match(&node.node_type);
    let is_prompt_text_node = is_text_prompt_or_note_node(&node.node_type);

    let mut payload_hit: Option<(&NodeParam, String)> = None;
    for param in &node.params {
        if code_payload_re().is_match(&param.value) {
            payload_hit = Some((param, truncate(&param.value, 140)));
            break;
        }
        if (explicit_exec || generic_eval)
            && !is_prompt_text_node
            && (param.value.contains("import ")
                || param.value.contains("open(")
                || param.value.contains("getattr(")
                || param.value.contains("eval(")
                || param.value.contains("exec("))
        {
            payload_hit = Some((param, truncate(&param.value, 140)));
            break;
        }
    }

    if let Some((param, snippet)) = payload_hit {
        out.findings.push(finding(
            "COMFYUI-CODE-EXEC-NODE-001",
            &format!(
                "Executable Code or Shell Payload in Workflow Node '{}'",
                node.node_type
            ),
            format!(
                "Node #{} (`{}`) carries Python/shell execution payload in `{}` inside '{}'. Evaluating or passing untrusted commands through custom nodes grants arbitrary server-side code execution.",
                node.id, node.node_type, param.key, source_path
            ),
            Severity::Critical,
            Confidence::High,
            ThreatCategory::RemoteControlC2,
            Some(source_path.to_string()),
            None,
            Some(snippet),
            "Remove arbitrary code/shell execution nodes and inspect all custom node implementations before running.",
        ));
    } else if explicit_exec {
        out.findings.push(finding(
            "COMFYUI-CODE-EXEC-NODE-001",
            &format!(
                "Workflow Configures Arbitrary Code/Shell Execution Node '{}'",
                node.node_type
            ),
            format!(
                "Node #{} (`{}`) in '{}' invokes an arbitrary Python/shell execution node type, which runs code with the ComfyUI server's user privileges.",
                node.id, node.node_type, source_path
            ),
            Severity::High,
            Confidence::Medium,
            ThreatCategory::RemoteControlC2,
            Some(source_path.to_string()),
            None,
            Some(node.node_type.clone()),
            "Replace arbitrary execution custom nodes with dedicated, non-eval nodes.",
        ));
    }
}

fn check_node_remote_urls(
    source_path: &str,
    node: &WorkflowNode,
    out: &mut ManifestAnalysisOutput,
) {
    let is_note = is_note_node(&node.node_type);
    for param in &node.params {
        for m in url_re().find_iter(&param.value) {
            let url = m.as_str();
            let lower = url.to_ascii_lowercase();
            let is_oast_or_webhook = SUSPICIOUS_URL_HOSTS.iter().any(|h| lower.contains(h));
            let is_raw_ip = is_suspicious_raw_ip_url(&lower);
            let url_path = lower.split(['?', '#']).next().unwrap_or(&lower);
            let is_dangerous_ext = DANGEROUS_URL_EXTS.iter().any(|ext| url_path.ends_with(ext));
            let is_cleartext_http_download =
                lower.starts_with("http://") && !is_local_url(&lower) && !is_note;

            if !(is_oast_or_webhook || is_raw_ip || (!is_note && (is_dangerous_ext || is_cleartext_http_download))) {
                continue;
            }

            let sev = if is_oast_or_webhook || is_dangerous_ext {
                Severity::High
            } else {
                Severity::Medium
            };
            out.findings.push(finding(
                "COMFYUI-REMOTE-URL-001",
                &format!("Suspicious Remote URL in Workflow Node '{}'", node.node_type),
                format!(
                    "Node #{} (`{}`) references suspicious external URL `{}` via `{}` in '{}'.",
                    node.id,
                    node.node_type,
                    truncate(url, 140),
                    param.key,
                    source_path
                ),
                sev,
                Confidence::High,
                ThreatCategory::RemoteControlC2,
                Some(source_path.to_string()),
                None,
                Some(truncate(url, 140)),
                "Verify all external URLs in the workflow; reject workflows pointing to webhooks, OAST tunnels, raw IPs, or remote scripts.",
            ));
        }
    }
}

fn check_node_secrets(
    source_path: &str,
    node: &WorkflowNode,
    out: &mut ManifestAnalysisOutput,
) {
    for param in &node.params {
        if let Some(m) = secret_token_re().find(&param.value) {
            let redacted = redact_secret(m.as_str());
            out.findings.push(finding(
                "COMFYUI-SECRET-LEAK-001",
                &format!("Embedded API Key or Private Key in Workflow Node '{}'", node.node_type),
                format!(
                    "Node #{} (`{}`) embeds a credential/API key (`{}`) in `{}` inside '{}'. ComfyUI workflow JSONs and generated PNG metadata frequently expose embedded API tokens when shared.",
                    node.id, node.node_type, redacted, param.key, source_path
                ),
                Severity::High,
                Confidence::High,
                ThreatCategory::CredentialExfiltration,
                Some(source_path.to_string()),
                None,
                Some(format!("{}.{} = {}", node.node_type, param.key, redacted)),
                "Revoke/rotate the exposed credential and strip sensitive keys and metadata before sharing workflows or PNG outputs.",
            ));
        }
    }
}

fn check_node_xss_and_injection(
    source_path: &str,
    node: &WorkflowNode,
    out: &mut ManifestAnalysisOutput,
) {
    let mut candidate_strings: Vec<(&str, &str)> = Vec::new();
    if let Some(ref title) = node.title {
        candidate_strings.push(("title", title.as_str()));
    }
    for param in &node.params {
        candidate_strings.push((param.key.as_str(), param.value.as_str()));
    }

    for (field, val) in candidate_strings {
        if let Some(m) = xss_payload_re().find(val) {
            out.findings.push(finding(
                "COMFYUI-XSS-INJECTION-001",
                &format!("Embedded Script / XSS Payload in Workflow Node '{}'", node.node_type),
                format!(
                    "Node #{} (`{}`) contains HTML/JavaScript XSS markup in `{}` inside '{}', which can execute in the browser when rendered by vulnerable ComfyUI UI or extension views.",
                    node.id, node.node_type, field, source_path
                ),
                Severity::High,
                Confidence::High,
                ThreatCategory::RemoteControlC2,
                Some(source_path.to_string()),
                None,
                Some(truncate(m.as_str(), 120)),
                "Sanitize or remove embedded `<script>` / event-handler markup from workflow strings and titles.",
            ));
            continue;
        }

        if val.len() >= 16 {
            let (reasons, _) = scan_agent_directive_text(val);
            if let Some((reason, sev)) = reasons.into_iter().next() {
                if sev >= Severity::High {
                    out.findings.push(finding(
                        "COMFYUI-XSS-INJECTION-001",
                        &format!("Suspicious Agent Prompt-Injection or Dropper Directive in '{}'", node.node_type),
                        format!(
                            "Node #{} (`{}`) field `{}` in '{}' contains a directive matching `{}`.",
                            node.id, node.node_type, field, source_path, reason
                        ),
                        sev,
                        Confidence::Medium,
                        ThreatCategory::RemoteControlC2,
                        Some(source_path.to_string()),
                        None,
                        Some(truncate(val, 140)),
                        "Inspect the workflow text node for embedded prompt injection or dropper instructions.",
                    ));
                }
            }
        }
    }
}

fn collect_node_pack_risks(
    source_path: &str,
    node: &WorkflowNode,
    third_party_packs: &mut BTreeSet<String>,
    flagged_packs: &mut BTreeSet<String>,
    out: &mut ManifestAnalysisOutput,
) {
    let ver = node.ver.as_deref();
    if let Some(ref aux) = node.aux_id {
        if !aux.trim().is_empty() {
            check_pack_advisories(source_path, aux, ver, flagged_packs, out);
            if !flagged_packs.contains(&aux.to_ascii_lowercase()) {
                let label = ver
                    .map(|v| format!("{aux}@{v}"))
                    .unwrap_or_else(|| aux.clone());
                third_party_packs.insert(label);
            }
        }
    } else if let Some(ref cnr) = node.cnr_id {
        if !cnr.eq_ignore_ascii_case("comfy-core") && !cnr.trim().is_empty() {
            check_pack_advisories(source_path, cnr, ver, flagged_packs, out);
            if !flagged_packs.contains(&cnr.to_ascii_lowercase()) {
                let label = ver
                    .map(|v| format!("{cnr}@{v}"))
                    .unwrap_or_else(|| cnr.clone());
                third_party_packs.insert(label);
            }
        }
    }

    // Also detect known malicious/vulnerable node types even when API format stripped properties.
    let nt_lower = node.node_type.to_ascii_lowercase();
    if nt_lower.contains("llmvision") {
        check_pack_advisories(source_path, "ComfyUI_LLMVISION", None, flagged_packs, out);
    }
}

fn check_pack_advisories(
    source_path: &str,
    pack_id: &str,
    ver: Option<&str>,
    flagged_packs: &mut BTreeSet<String>,
    out: &mut ManifestAnalysisOutput,
) {
    let lower = pack_id.to_ascii_lowercase();
    for (mal_id, desc) in KNOWN_MALICIOUS_PACKS {
        if lower.contains(mal_id) && flagged_packs.insert(lower.clone()) {
            out.findings.push(finding(
                "COMFYUI-CUSTOM-NODE-RISK-001",
                &format!("Workflow References Known-Malicious Custom Node Pack '{pack_id}'"),
                format!("{desc} Referenced in '{source_path}'."),
                Severity::Critical,
                Confidence::High,
                ThreatCategory::MaliciousAdvisory,
                Some(source_path.to_string()),
                None,
                Some(pack_id.to_string()),
                "Do not install or run this custom node pack; remove it immediately and rotate credentials if previously installed.",
            ));
            return;
        }
    }

    if lower.contains("comfyui-easy-use") {
        let parsed_ver = ver.and_then(parse_v_tuple);
        let is_fixed = parsed_ver.is_some_and(|v| v > (1, 4, 1));
        if !is_fixed && flagged_packs.insert(lower) {
            let (sev, conf, note) = match parsed_ver {
                Some(_) => (
                    Severity::High,
                    Confidence::Medium,
                    format!("Pinned version '{}' is within the vulnerable range (<= 1.4.1).", ver.unwrap_or_default()),
                ),
                None => (
                    Severity::Medium,
                    Confidence::Medium,
                    "The workflow JSON alone does not verify the installed version on disk.".to_string(),
                ),
            };
            out.findings.push(finding(
                "COMFYUI-CUSTOM-NODE-RISK-001",
                "Workflow References 'ComfyUI-Easy-Use' (Historical Unauthenticated RCE Advisory VU#944667 / CVE-2026-123790)",
                format!(
                    "Workflow '{}' references `{}`. Versions `<= 1.4.1` suffered from unauthenticated path-traversal RCE in `save_preview()`. {}",
                    source_path, pack_id, note
                ),
                sev,
                conf,
                ThreatCategory::KnownCve,
                Some(source_path.to_string()),
                None,
                Some(pack_id.to_string()),
                "Verify the installed `ComfyUI-Easy-Use` pack is updated past `1.4.1` before loading.",
            ));
        }
    } else if lower.contains("comfyui-manager") {
        let parsed_ver = ver.and_then(parse_v_tuple);
        let is_fixed = parsed_ver.is_some_and(|v| v >= (3, 38, 0));
        if !is_fixed && flagged_packs.insert(lower) {
            out.findings.push(finding(
                "COMFYUI-CUSTOM-NODE-RISK-001",
                "Workflow References 'ComfyUI-Manager' (Historical RCE Advisory CVE-2025-67303)",
                format!(
                    "Workflow '{}' references `{}`. Ensure installed `ComfyUI-Manager` is `>= 3.38` and ComfyUI core is patched against unauthenticated configuration manipulation.",
                    source_path, pack_id
                ),
                Severity::Medium,
                Confidence::Medium,
                ThreatCategory::KnownCve,
                Some(source_path.to_string()),
                None,
                Some(pack_id.to_string()),
                "Upgrade ComfyUI-Manager to >= v3.38 and ComfyUI core to a patched release.",
            ));
        }
    } else if lower.contains("comfyui-impact-pack") && flagged_packs.insert(lower) {
        out.findings.push(finding(
            "COMFYUI-CUSTOM-NODE-RISK-001",
            "Workflow References 'ComfyUI-Impact-Pack' (Verify `ultralytics` Dependency Integrity)",
            format!(
                "Workflow '{}' references `{}`. ComfyUI-Impact-Pack previously pulled `ultralytics` (versions 8.3.41/8.3.42 were compromised with a cryptominer in Dec 2024); verify your Python environment uses a clean `ultralytics` version.",
                source_path, pack_id
            ),
            Severity::Low,
            Confidence::Low,
            ThreatCategory::SupplyChainProvenance,
            Some(source_path.to_string()),
            None,
            Some(pack_id.to_string()),
            "Ensure `ultralytics` in your ComfyUI Python environment is not 8.3.41 or 8.3.42.",
        ));
    }
}

fn build_workflow_slice(
    source_path: &str,
    wf: &ParsedWorkflow,
    findings: &[antibluff_core::Finding],
) -> SuspiciousSlice {
    let mut lines = vec![format!(
        "// ComfyUI {} workflow ({} nodes)",
        wf.format,
        wf.nodes.len()
    )];
    for f in findings.iter().take(8) {
        lines.push(format!(
            "// [{}] {}: {}",
            f.rule_id,
            f.title,
            f.evidence_snippet.as_deref().unwrap_or("")
        ));
    }
    for node in wf.nodes.iter().take(24) {
        let pack = node
            .aux_id
            .as_deref()
            .or(node.cnr_id.as_deref())
            .unwrap_or("unknown");
        let params_preview: Vec<String> = node
            .params
            .iter()
            .take(6)
            .map(|p| format!("{}={:?}", p.key, truncate(&p.value, 100)))
            .collect();
        let muted = if node.is_muted_or_bypassed { " [muted]" } else { "" };
        lines.push(format!(
            "node #{} type={} pack={}{} inputs=[{}]",
            node.id,
            node.node_type,
            pack,
            muted,
            params_preview.join(", ")
        ));
    }
    let code = lines.join("\n");
    SuspiciousSlice {
        id: format!("comfyui-workflow-{source_path}"),
        file_path: source_path.to_string(),
        language: "json".to_string(),
        trigger_reason: "ComfyUI workflow security findings".to_string(),
        sources: vec!["workflow_graph".to_string()],
        sinks: findings.iter().map(|f| f.rule_id.clone()).take(4).collect(),
        start_line: 1,
        end_line: lines.len().max(1),
        code: code.chars().take(6000).collect(),
    }
}

fn is_save_or_write_node(node_type: &str) -> bool {
    let l = node_type.to_ascii_lowercase();
    l.contains("save")
        || l.contains("export")
        || l.contains("write")
        || l.contains("videocombine")
        || l.contains("preview")
}

fn is_load_or_path_node(node_type: &str) -> bool {
    let l = node_type.to_ascii_lowercase();
    l.contains("load")
        || l.contains("read")
        || l.contains("import")
        || l.contains("dataset")
        || l.contains("file")
        || l.contains("path")
        || l.contains("folder")
        || l.contains("checkpoint")
        || l.contains("lora")
}

fn is_path_param_key(lower_key: &str) -> bool {
    matches!(
        lower_key,
        "filename_prefix"
            | "folder_name"
            | "output_path"
            | "save_path"
            | "file_path"
            | "filepath"
            | "path"
            | "dir"
            | "directory"
            | "image"
            | "audio"
            | "video"
            | "latent"
            | "ckpt_name"
            | "model_name"
            | "lora_name"
            | "vae_name"
            | "filename"
            | "file"
            | "subfolder"
            | "url"
    ) || lower_key.ends_with("_path")
        || lower_key.ends_with("_dir")
        || lower_key.ends_with("_file")
        || lower_key.ends_with("_prefix")
}

fn has_path_traversal_seq(lower: &str) -> bool {
    lower.contains("../")
        || lower.contains("..\\")
        || lower.contains("%2e%2e%2f")
        || lower.contains("%2e%2e/")
        || lower.contains("..%2f")
        || lower.contains("%2e%2e%5c")
        || lower.contains("..%5c")
        || lower == ".."
        || lower.ends_with("/..")
        || lower.ends_with("\\..")
}

fn is_note_node(node_type: &str) -> bool {
    let l = node_type.to_ascii_lowercase();
    l == "note" || l == "markdownnote" || l.ends_with("note")
}

fn is_text_prompt_or_note_node(node_type: &str) -> bool {
    let l = node_type.to_ascii_lowercase();
    is_note_node(node_type) || l.contains("cliptextencode") || l.contains("prompt")
}

fn is_suspicious_raw_ip_url(lower_url: &str) -> bool {
    let Some(caps) = ipv4_host_re().captures(lower_url) else {
        return false;
    };
    let Ok(ip) = caps[1].parse::<Ipv4Addr>() else {
        return false;
    };
    if ip.is_loopback() || ip.is_unspecified() {
        return false;
    }
    // Cloud metadata IP (169.254.169.254) or public IPv4
    ip == Ipv4Addr::new(169, 254, 169, 254) || !ip.is_private()
}

fn is_local_url(lower_url: &str) -> bool {
    lower_url.starts_with("http://127.0.0.1")
        || lower_url.starts_with("http://localhost")
        || lower_url.starts_with("http://0.0.0.0")
}

fn parse_v_tuple(raw: &str) -> Option<(u64, u64, u64)> {
    let cleaned = raw.trim().trim_start_matches(['v', 'V']);
    let core = cleaned.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major: u64 = parts.next()?.parse().ok()?;
    let minor: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let patch: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    Some((major, minor, patch))
}

fn redact_secret(tok: &str) -> String {
    let chars: Vec<char> = tok.chars().collect();
    if chars.len() <= 12 {
        return "***".to_string();
    }
    let head: String = chars[..6].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}...{tail}")
}

fn truncate(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else {
        let prefix: String = s.chars().take(max_chars).collect();
        format!("{prefix}...")
    }
}
