//! Tests for local loopback SystemOne configuration and dedicated LLM_API_KEY resolution.

use antibluff_llm::agent::AgentConfig;
use antibluff_llm::jev::{JevConfig, JevProtocol};
use antibluff_llm::LlmConfig;
use std::sync::Mutex;

static ENV_LOCK: Mutex<()> = Mutex::new(());

const MANAGED_ENV_VARS: &[&str] = &[
    "ANTIBLUFF_AUDITOR",
    "JEV_PROTOCOL",
    "JEV_BASE_URL",
    "JEV_API_KEY",
    "JEV_MODEL",
    "JEV_PART_CHARS",
    "JEV_MAX_PROMPT_TOKENS",
    "SARVAM_API_KEY",
    "OPENAI_API_KEY",
    "LLM_BASE_URL",
    "ANTIBLUFF_LLM_BASE_URL",
    "LLM_API_KEY",
    "ANTIBLUFF_LLM_API_KEY",
    "LLM_MODEL",
    "LLM_REASONING_EFFORT",
    "LLM_MAX_TOKENS",
    "AGENT_BASE_URL",
    "ANTIBLUFF_AGENT_BASE_URL",
    "AGENT_API_KEY",
    "ANTIBLUFF_AGENT_API_KEY",
    "AGENT_MODEL",
];

fn with_clean_env<F: FnOnce()>(pairs: &[(&str, &str)], f: F) {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let saved: Vec<(&str, Option<String>)> = MANAGED_ENV_VARS
        .iter()
        .map(|&k| (k, std::env::var(k).ok()))
        .collect();

    for &k in MANAGED_ENV_VARS {
        std::env::remove_var(k);
    }
    for &(k, v) in pairs {
        std::env::set_var(k, v);
    }

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));

    for (k, v) in saved {
        match v {
            Some(val) => std::env::set_var(k, val),
            None => std::env::remove_var(k),
        }
    }

    if let Err(payload) = result {
        std::panic::resume_unwind(payload);
    }
}

#[test]
fn systemone_loopback_endpoints_enable_without_api_key() {
    for url in [
        "http://127.0.0.1:11434/v1/systemone",
        "http://localhost:11434/v1/systemone",
        "http://[::1]:11434/v1/systemone",
    ] {
        with_clean_env(
            &[
                ("JEV_PROTOCOL", "systemone"),
                ("JEV_BASE_URL", url),
                ("JEV_MODEL", "tev1"),
            ],
            || {
                let cfg = JevConfig::from_env_or_flags(false, Some("jev"));
                assert!(
                    cfg.enabled,
                    "expected loopback SystemOne to enable for {url}"
                );
                assert_eq!(cfg.protocol, JevProtocol::SystemOne);
                assert_eq!(cfg.api_key, None);
                assert_eq!(cfg.model, "tev1");
            },
        );
    }
}

#[test]
fn remote_systemone_still_requires_api_key() {
    with_clean_env(
        &[
            ("JEV_PROTOCOL", "systemone"),
            ("JEV_BASE_URL", "https://api.sarvam.ai/v2/systemone"),
        ],
        || {
            let cfg = JevConfig::from_env_or_flags(false, Some("jev"));
            assert!(!cfg.enabled);
            assert_eq!(cfg.api_key, None);
        },
    );
}

#[test]
fn llm_api_key_does_not_collide_with_jev_or_sarvam_keys() {
    with_clean_env(
        &[
            ("JEV_PROTOCOL", "systemone"),
            ("JEV_BASE_URL", "http://127.0.0.1:11434/v1/systemone"),
            ("LLM_BASE_URL", "http://127.0.0.1:1337/v1"),
            ("LLM_API_KEY", "local-llm-token"),
            ("SARVAM_API_KEY", "sarvam-key"),
        ],
        || {
            let llm = LlmConfig::from_env_or_flags(false, None, None, None, None);
            assert!(llm.enabled);
            assert_eq!(llm.api_key.as_deref(), Some("local-llm-token"));

            // CLI --llm-key flag still overrides LLM_API_KEY.
            let llm_override =
                LlmConfig::from_env_or_flags(false, None, Some("cli-flag-token"), None, None);
            assert_eq!(llm_override.api_key.as_deref(), Some("cli-flag-token"));

            // Jev still uses JEV_API_KEY / SARVAM_API_KEY and ignores LLM_API_KEY.
            let jev = JevConfig::from_env_or_flags(false, Some("jev"));
            assert_eq!(jev.api_key.as_deref(), Some("sarvam-key"));
        },
    );

    // Without SARVAM_API_KEY, Jev stays keyless on loopback while LLM gets LLM_API_KEY.
    with_clean_env(
        &[
            ("JEV_PROTOCOL", "systemone"),
            ("JEV_BASE_URL", "http://127.0.0.1:11434/v1/systemone"),
            ("LLM_BASE_URL", "http://127.0.0.1:1337/v1"),
            ("LLM_API_KEY", "local-llm-token"),
        ],
        || {
            let jev = JevConfig::from_env_or_flags(false, Some("hybrid"));
            assert!(jev.enabled);
            assert_eq!(jev.api_key, None);

            let llm = LlmConfig::from_env_or_flags(false, None, None, None, None);
            assert!(llm.enabled);
            assert_eq!(llm.api_key.as_deref(), Some("local-llm-token"));

            let agent = AgentConfig::from_env_or_flags(false, Some("hybrid"));
            assert!(agent.enabled);
            assert_eq!(agent.api_key.as_deref(), Some("local-llm-token"));
        },
    );
}

#[test]
fn llm_config_uses_strict_loopback_check() {
    let ipv6_local = LlmConfig::from_settings(
        false,
        "http://[::1]:1337/v1",
        None,
        "local-model",
        0.0,
        6,
        120,
        None,
        None,
    );
    assert!(ipv6_local.enabled);

    let spoofed = LlmConfig::from_settings(
        false,
        "https://evil-localhost.com/v1",
        None,
        "remote-model",
        0.0,
        6,
        120,
        None,
        None,
    );
    assert!(!spoofed.enabled);
}

#[test]
fn local_jev_part_chars_and_non_sarvam_reasoning_effort_are_honored() {
    with_clean_env(
        &[
            ("JEV_PROTOCOL", "systemone"),
            ("JEV_BASE_URL", "http://127.0.0.1:11434/v1/systemone"),
            ("JEV_PART_CHARS", "2800"),
            ("LLM_BASE_URL", "http://127.0.0.1:1337/v1"),
            ("LLM_REASONING_EFFORT", "none"),
            ("LLM_MAX_TOKENS", "4096"),
        ],
        || {
            let jev = JevConfig::from_env_or_flags(false, Some("jev"));
            assert_eq!(jev.part_chars, 2800);

            let chunks = antibluff_llm::jev::questions::code_parts_with_limit(
                &"a".repeat(6100),
                jev.part_chars,
            );
            assert!(chunks.len() >= 3);
            assert!(chunks.iter().all(|c| c.len() <= 2800));

            let llm = LlmConfig::from_env_or_flags(false, None, None, None, None);
            assert_eq!(llm.reasoning_effort.as_deref(), Some("none"));
            assert_eq!(llm.max_tokens, Some(4096));
        },
    );
}

#[test]
fn jev_max_prompt_tokens_defaults_and_env_overrides() {
    with_clean_env(
        &[
            ("JEV_PROTOCOL", "systemone"),
            ("JEV_BASE_URL", "http://127.0.0.1:11434/v1/systemone"),
        ],
        || {
            let jev = JevConfig::from_env_or_flags(false, Some("jev"));
            assert_eq!(
                jev.max_prompt_tokens,
                antibluff_llm::jev::questions::DEFAULT_SYSTEMONE_MAX_PROMPT_TOKENS
            );
        },
    );

    with_clean_env(
        &[
            ("JEV_PROTOCOL", "openai"),
            ("JEV_BASE_URL", "http://127.0.0.1:1337/v1"),
        ],
        || {
            let jev = JevConfig::from_env_or_flags(false, Some("jev"));
            assert_eq!(jev.max_prompt_tokens, 0);
        },
    );

    with_clean_env(
        &[
            ("JEV_PROTOCOL", "systemone"),
            ("JEV_BASE_URL", "http://127.0.0.1:11434/v1/systemone"),
            ("JEV_MAX_PROMPT_TOKENS", "0"),
        ],
        || {
            let jev = JevConfig::from_env_or_flags(false, Some("jev"));
            assert_eq!(jev.max_prompt_tokens, 0);
        },
    );

    with_clean_env(
        &[
            ("JEV_PROTOCOL", "systemone"),
            ("JEV_BASE_URL", "http://127.0.0.1:11434/v1/systemone"),
            ("JEV_MAX_PROMPT_TOKENS", "100"),
        ],
        || {
            let jev = JevConfig::from_env_or_flags(false, Some("jev"));
            assert_eq!(jev.max_prompt_tokens, 256);
        },
    );
}
