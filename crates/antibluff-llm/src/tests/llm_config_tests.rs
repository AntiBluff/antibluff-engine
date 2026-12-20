use crate::LlmConfig;
use antibluff_core::TokenSpend;
use serde_json::json;

#[test]
fn parse_openai_usage_accepts_both_token_spellings() {
    let openai = json!({
        "choices": [],
        "usage": { "prompt_tokens": 120, "completion_tokens": 30 }
    });
    assert_eq!(
        crate::auditor::parse_openai_usage(&openai),
        TokenSpend {
            requests: 1,
            input_tokens: 120,
            output_tokens: 30
        }
    );

    let sarvam = json!({
        "usage": { "input_tokens": 90, "output_tokens": 12 }
    });
    assert_eq!(
        crate::auditor::parse_openai_usage(&sarvam),
        TokenSpend {
            requests: 1,
            input_tokens: 90,
            output_tokens: 12
        }
    );
}

#[test]
fn parse_openai_usage_counts_a_missing_block_as_one_request() {
    let doc = json!({ "choices": [] });
    assert_eq!(
        crate::auditor::parse_openai_usage(&doc),
        TokenSpend {
            requests: 1,
            input_tokens: 0,
            output_tokens: 0
        }
    );
}

#[test]
fn llm_config_from_settings_matches_the_env_resolution_rules() {
    let sarvam = LlmConfig::from_settings(
        false,
        "https://api.sarvam.ai/v2",
        Some("key"),
        "deepseekv4.1-flash-1017",
        0.0,
        6,
        120,
        None,
        None,
    );
    assert!(sarvam.enabled);
    assert_eq!(sarvam.base_url, "https://api.sarvam.ai/v2/chat/completions");
    assert_eq!(sarvam.reasoning_effort.as_deref(), Some("none"));
    assert_eq!(sarvam.max_tokens, Some(8192));

    let openai = LlmConfig::from_settings(
        false,
        "https://api.openai.com/v1",
        Some("key"),
        "gpt-4o",
        0.0,
        6,
        60,
        None,
        None,
    );
    assert!(openai.enabled);
    assert_eq!(
        openai.base_url,
        "https://api.openai.com/v1/chat/completions"
    );
    assert_eq!(openai.reasoning_effort, None);
    assert_eq!(openai.max_tokens, None);

    let local = LlmConfig::from_settings(
        false,
        "http://127.0.0.1:11434/v1",
        None,
        "llama3",
        0.0,
        6,
        120,
        None,
        None,
    );
    assert!(local.enabled);

    let off = LlmConfig::from_settings(
        false,
        "https://api.openai.com/v1",
        None,
        "gpt-4o",
        0.0,
        6,
        120,
        None,
        None,
    );
    assert!(!off.enabled);
    assert!(!off.disabled_by_caller);

    let disabled = LlmConfig::from_settings(
        true,
        "https://api.sarvam.ai/v2",
        Some("key"),
        "m",
        0.0,
        6,
        120,
        None,
        None,
    );
    assert!(!disabled.enabled);
    assert!(disabled.disabled_by_caller);
}
