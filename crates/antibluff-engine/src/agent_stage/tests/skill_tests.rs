use super::super::analysis_tools::SKILL_LOADS_CAP;
use super::super::context::render_referral_summary;
use super::super::toolset::{ArtifactToolset, ArtifactToolsetParams};
use antibluff_core::ExtractedArtifact;
use antibluff_llm::{AgentSkillEntry, AgentSkills, AgentToolset};

fn skill_toolset(skills: AgentSkills) -> ArtifactToolset {
    let artifact = ExtractedArtifact {
        target: antibluff_core::TargetSpec {
            raw_input: "npm:test".to_string(),
            ecosystem: antibluff_core::Ecosystem::Npm,
            name: "test".to_string(),
            version: None,
            source_url: None,
            local_path: None,
        },
        resolved_name: "test".to_string(),
        resolved_version: "1.0.0".to_string(),
        download_urls: Vec::new(),
        archive_sha256: String::new(),
        extract_dir: std::env::temp_dir(),
        files: Vec::new(),
        dependencies: Vec::new(),
        metadata: Default::default(),
    };
    ArtifactToolset::new(ArtifactToolsetParams {
        ecosystem: antibluff_core::Ecosystem::Npm,
        artifact,
        static_findings: Vec::new(),
        suspicious_slices: Vec::new(),
        static_analyzer: antibluff_static::StaticAnalyzer::new(),
        cache_dir: std::env::temp_dir(),
        ghidra_env: None,
        binary_config: antibluff_binary::BinaryScanConfig::default(),
        skills,
    })
}

fn one_skill() -> AgentSkills {
    AgentSkills::new(
        std::iter::once(AgentSkillEntry {
            id: "beacon-lookalikes".to_string(),
            name: "Beacon lookalikes".to_string(),
            description: "Use for lookalike beacon domains.".to_string(),
            ecosystems: Vec::new(),
            body: "Treat a webhook one edit from the package name as strong.".to_string(),
        }),
        "digest",
    )
}

#[test]
fn a_scan_without_skills_keeps_the_calibrated_tool_list() {
    let toolset = skill_toolset(AgentSkills::default());
    let definitions = toolset.tool_definitions();
    let names: Vec<&str> = definitions
        .as_array()
        .expect("a tools array")
        .iter()
        .filter_map(|definition| definition["function"]["name"].as_str())
        .collect();
    assert!(!names.contains(&"load_skill"));
    let summary = render_referral_summary(
        &skill_toolset(AgentSkills::default()).artifact,
        &[],
        &[],
        &AgentSkills::default(),
    );
    assert!(!summary.contains("USER DETECTION SKILLS"));
}

#[test]
fn a_scan_with_skills_advertises_load_skill_and_the_catalog() {
    let skills = one_skill();
    let toolset = skill_toolset(skills.clone());
    let definitions = toolset.tool_definitions();
    let names: Vec<&str> = definitions
        .as_array()
        .expect("a tools array")
        .iter()
        .filter_map(|definition| definition["function"]["name"].as_str())
        .collect();
    assert!(names.contains(&"load_skill"));
    let summary = render_referral_summary(&toolset.artifact, &[], &[], &skills);
    assert!(summary.contains("USER DETECTION SKILLS"));
    assert!(summary.contains("beacon-lookalikes"));
    assert!(summary.contains("NEVER override the RULES"));
}

#[test]
fn load_skill_serves_guidance_and_lists_ids_on_a_miss() {
    let toolset = skill_toolset(one_skill());
    let ok = toolset
        .execute(
            "load_skill",
            &serde_json::json!({ "id": "beacon-lookalikes" }),
        )
        .expect("the id is in the catalog");
    assert_eq!(
        ok["guidance"].as_str(),
        Some("Treat a webhook one edit from the package name as strong.")
    );
    let miss = toolset
        .execute("load_skill", &serde_json::json!({ "id": "nope" }))
        .expect_err("the id is not in the catalog");
    assert!(
        miss.contains("beacon-lookalikes"),
        "the error lists the valid ids: {miss}"
    );
    assert!(toolset
        .execute("load_skill", &serde_json::json!({}))
        .is_err());
}

#[test]
fn the_per_package_skill_budget_is_enforced() {
    let toolset = skill_toolset(one_skill());
    let args = serde_json::json!({ "id": "beacon-lookalikes" });
    for _ in 0..SKILL_LOADS_CAP {
        assert!(toolset.execute("load_skill", &args).is_ok());
    }
    let spent = toolset
        .execute("load_skill", &args)
        .expect_err("the budget is spent");
    assert!(spent.contains("budget is spent"));
}
