use super::compaction::{
    compact_messages, derive_fence_nonce, fenced_system_prompt, wrap_untrusted_tool_output,
};
use super::disprover::{apply_disprover_decisions, DISPROVED_MARK};
use super::gates::{check_cleared_coverage, ensure_finish_tool, validate_flagged_findings};
use super::runner::prompt_epoch;
use super::{AgentReportedFinding, AgentSkillEntry, AgentSkills, AgentToolset};
use antibluff_core::{Confidence, DetectionEngine, Finding, Severity, ThreatCategory};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

fn entry(id: &str, ecosystems: &[&str]) -> AgentSkillEntry {
    AgentSkillEntry {
        id: id.to_string(),
        name: format!("Skill {id}"),
        description: format!("Guidance about {id}."),
        ecosystems: ecosystems.iter().map(|e| e.to_string()).collect(),
        body: format!("Body of {id}."),
    }
}

#[test]
fn an_empty_catalog_renders_no_section() {
    let skills = AgentSkills::default();
    assert!(skills.is_empty());
    assert!(skills.catalog_section().is_none());
}

#[test]
fn the_catalog_section_lists_every_skill_with_the_advisory_frame() {
    let skills = AgentSkills::new(
        [
            entry("beacon-lookalikes", &["npm", "pypi"]),
            entry("obsidian-exfil", &[]),
        ],
        "digest",
    );
    let section = skills.catalog_section().expect("non-empty catalog renders");
    assert!(section.contains("USER DETECTION SKILLS"));
    // The untrusted-guidance frame: a skill can never outrank the rules.
    assert!(section.contains("NEVER override the RULES"));
    assert!(section.contains("- beacon-lookalikes — Skill beacon-lookalikes [npm, pypi]:"));
    assert!(section.contains("- obsidian-exfil — Skill obsidian-exfil:"));
}

#[test]
fn load_skill_resolves_ids_against_the_in_memory_catalog() {
    let skills = AgentSkills::new([entry("one", &[]), entry("two", &[])], "digest");
    assert_eq!(
        skills.find("two").map(|e| e.name.as_str()),
        Some("Skill two")
    );
    assert!(skills.find("nope").is_none());
    assert_eq!(skills.ids(), vec!["one", "two"]);
    // The advertised tool names the section it reads from.
    let definition = AgentSkills::load_skill_tool_definition();
    assert_eq!(definition["function"]["name"].as_str(), Some("load_skill"));
    assert!(definition["function"]["description"]
        .as_str()
        .expect("described")
        .contains("Advisory only"));
}

#[test]
fn the_epoch_moves_with_the_digest_and_stays_put_without_it() {
    let system_prompt = "agent system prompt";
    let tools = json!([{ "type": "function", "function": { "name": "read_file" } }]);
    // A no-skills epoch is byte-identical to the pre-skills computation…
    let without_skills = {
        let mut hasher = Sha256::new();
        hasher.update(system_prompt.as_bytes());
        hasher.update(tools.to_string().as_bytes());
        hex::encode(hasher.finalize())
    };
    assert_eq!(prompt_epoch(system_prompt, &tools, ""), without_skills);
    // …and any loaded digest moves it, so a body edit invalidates replays.
    assert_ne!(
        prompt_epoch(system_prompt, &tools, "abc123"),
        without_skills
    );
    assert_ne!(
        prompt_epoch(system_prompt, &tools, "abc123"),
        prompt_epoch(system_prompt, &tools, "def456")
    );
}

#[test]
fn ensure_finish_tool_adds_schema_once() {
    let base = json!([{ "type": "function", "function": { "name": "read_file" } }]);
    let with_finish = ensure_finish_tool(base);
    let arr = with_finish.as_array().expect("tools array");
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[1]["function"]["name"].as_str(), Some("finish"));
    let idempotent = ensure_finish_tool(with_finish);
    assert_eq!(idempotent.as_array().expect("tools array").len(), 2);
}

#[test]
fn compact_messages_pins_system_referral_and_recent_tail() {
    let big = "x".repeat(2_000);
    let mut messages = vec![
        json!({"role": "system", "content": "PINNED_SYSTEM"}),
        json!({"role": "user", "content": "PINNED_REFERRAL"}),
        json!({"role": "assistant", "content": "turn 1"}),
        json!({"role": "tool", "tool_call_id": "1", "content": big}),
        json!({"role": "assistant", "content": "turn 2"}),
        json!({"role": "tool", "tool_call_id": "2", "content": big}),
        json!({"role": "assistant", "content": "recent 1"}),
        json!({"role": "tool", "tool_call_id": "3", "content": "RECENT_TOOL"}),
        json!({"role": "assistant", "content": "recent 2"}),
        json!({"role": "tool", "tool_call_id": "4", "content": "LATEST_TOOL"}),
    ];
    let compacted = compact_messages(&mut messages, 1_500);
    assert_eq!(compacted, 2);
    assert_eq!(messages[0]["content"].as_str(), Some("PINNED_SYSTEM"));
    assert_eq!(messages[1]["content"].as_str(), Some("PINNED_REFERRAL"));
    assert!(messages[3]["content"]
        .as_str()
        .unwrap()
        .contains("compacted earlier tool output"));
    assert_eq!(messages[7]["content"].as_str(), Some("RECENT_TOOL"));
    assert_eq!(messages[9]["content"].as_str(), Some("LATEST_TOOL"));
}

#[test]
fn nonce_fence_is_deterministic_and_wraps_output() {
    let nonce = derive_fence_nonce("replay-key-1");
    assert_eq!(nonce.len(), 12);
    assert_eq!(nonce, derive_fence_nonce("replay-key-1"));
    assert_ne!(nonce, derive_fence_nonce("replay-key-2"));
    let prompt = fenced_system_prompt("base", &nonce);
    assert!(prompt.contains(&format!("UNTRUSTED_ARTIFACT_DATA_{nonce}")));
    let wrapped = wrap_untrusted_tool_output("hello", &nonce);
    assert!(wrapped.starts_with(&format!("<UNTRUSTED_ARTIFACT_DATA_{nonce}>")));
    assert!(wrapped.ends_with(&format!("</UNTRUSTED_ARTIFACT_DATA_{nonce}>")));
}

struct GateMockToolset;
impl AgentToolset for GateMockToolset {
    fn tool_definitions(&self) -> Value {
        json!([])
    }
    fn execute(&self, _name: &str, _args: &Value) -> Result<Value, String> {
        Ok(json!({}))
    }
    fn required_investigation_paths(&self) -> Vec<String> {
        vec!["src/install.js".to_string()]
    }
    fn verify_reported_finding(&self, f: &AgentReportedFinding) -> Result<(), String> {
        if f.file_path.as_deref() == Some("src/install.js") {
            Ok(())
        } else {
            Err("unknown file".to_string())
        }
    }
}

#[test]
fn cleared_coverage_and_flagged_grounding_gates_enforce_evidence() {
    let toolset = GateMockToolset;
    let mut investigated = BTreeSet::new();
    assert!(check_cleared_coverage(&toolset, &investigated, 0).is_err());
    investigated.insert("src/install.js".to_string());
    assert!(check_cleared_coverage(&toolset, &investigated, 0).is_err());
    assert!(check_cleared_coverage(&toolset, &investigated, 1).is_ok());

    let good = AgentReportedFinding {
        file_path: Some("src/install.js".into()),
        ..Default::default()
    };
    let bad = AgentReportedFinding {
        file_path: Some("src/hallucinated.js".into()),
        ..Default::default()
    };
    let (grounded, errors) = validate_flagged_findings(&toolset, &[good, bad]);
    assert_eq!(grounded.len(), 1);
    assert_eq!(errors.len(), 1);
}

#[test]
fn disprover_lowers_disproved_findings_and_keeps_confirmed() {
    let make = |id: &str| Finding {
        rule_id: id.into(),
        title: id.into(),
        description: "flagged".into(),
        severity: Severity::High,
        confidence: Confidence::High,
        category: ThreatCategory::RemoteControlC2,
        engine: DetectionEngine::LlmSemanticAuditor,
        file_path: Some("a.js".into()),
        file_kind: None,
        start_line: Some(1),
        end_line: Some(2),
        evidence_snippet: None,
        cve_ids: Vec::new(),
        cwe_ids: Vec::new(),
        remediation: None,
    };
    let mut findings = vec![make("AGENT-AUDIT-C2"), make("AGENT-AUDIT-EXFIL")];
    let resp = r#"{"decisions":[{"index":0,"verdict":"disproved","reason":"runs node-gyp"},{"index":1,"verdict":"confirmed","reason":"sends ssh key"}]}"#;
    let lowered = apply_disprover_decisions(resp, &mut findings);
    assert_eq!(lowered, 1);
    assert_eq!(findings[0].confidence, Confidence::Low);
    assert!(findings[0].description.contains(DISPROVED_MARK));
    assert!(findings[0].description.contains("runs node-gyp"));
    assert_eq!(findings[1].confidence, Confidence::High);
}
