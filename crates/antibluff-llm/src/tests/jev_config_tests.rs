use crate::jev::{JevConfig, JevProtocol};

#[test]
fn jev_config_from_settings_clamps_and_defaults_like_the_env_path() {
    let cfg = JevConfig::from_settings(
        true,
        "https://api.sarvam.ai/v2/systemone",
        Some("key".to_string()),
        "sarvam-prism",
        f64::NAN,
        0,
        6,
        600_000,
        0,
        0,
        0.45,
        0.45,
        0.4,
        true,
    );
    assert!(cfg.enabled);
    assert_eq!(cfg.base_url, "https://api.sarvam.ai/v2/systemone");
    assert_eq!(cfg.model, "sarvam-prism");
    assert_eq!(
        cfg.temperature, 0.0,
        "a non-finite temperature reads as 0.0"
    );
    assert_eq!(cfg.concurrency, 1, "concurrency is clamped to at least 1");
    assert_eq!(cfg.timeout_secs, 1, "timeouts are clamped to at least 1s");
    assert_eq!(cfg.round_timeout_secs, 1);
    assert!(cfg.overrule_static);

    let defaults = JevConfig::from_settings(
        true,
        "  ",
        Some("   ".to_string()),
        "",
        0.0,
        8,
        6,
        600_000,
        90,
        300,
        0.45,
        0.45,
        0.4,
        true,
    );
    assert_eq!(
        defaults.base_url, "https://api.sarvam.ai/v2/systemone",
        "empty base URL falls back to the default endpoint"
    );
    assert_eq!(defaults.model, "sarvam-prism");
    assert_eq!(defaults.api_key, None, "a blank key is treated as no key");
    assert_eq!(defaults.protocol, JevProtocol::SystemOne);
}

#[test]
fn jev_protocol_names_round_trip_and_unknown_names_stay_on_systemone() {
    assert_eq!(JevProtocol::from_name("systemone"), JevProtocol::SystemOne);
    assert_eq!(JevProtocol::from_name("openai"), JevProtocol::OpenAiChat);
    assert_eq!(
        JevProtocol::from_name("  OpenAI-Chat "),
        JevProtocol::OpenAiChat
    );
    assert_eq!(JevProtocol::from_name("chat"), JevProtocol::OpenAiChat);
    assert_eq!(JevProtocol::from_name("openrouter"), JevProtocol::SystemOne);
    assert_eq!(JevProtocol::from_name(""), JevProtocol::SystemOne);
    assert_eq!(JevProtocol::SystemOne.as_name(), "systemone");
    assert_eq!(JevProtocol::OpenAiChat.as_name(), "openai");
}

#[test]
fn a_chat_protocol_config_normalizes_its_url_and_keeps_the_questions() {
    let cfg = JevConfig::from_settings(
        true,
        "https://openrouter.ai/api/v1",
        Some("key".to_string()),
        "some-provider/some-model",
        0.7,
        4,
        6,
        600_000,
        90,
        300,
        0.45,
        0.45,
        0.4,
        true,
    )
    .with_protocol(JevProtocol::OpenAiChat);
    assert_eq!(cfg.protocol, JevProtocol::OpenAiChat);
    assert_eq!(
        cfg.temperature, 0.7,
        "the chat protocol carries the configured temperature"
    );
    assert_eq!(
        cfg.chat_url(),
        "https://openrouter.ai/api/v1/chat/completions"
    );

    let blank = JevConfig::from_settings(
        true,
        "",
        Some("key".to_string()),
        "gpt-4o-mini",
        0.0,
        4,
        6,
        600_000,
        90,
        300,
        0.45,
        0.45,
        0.4,
        true,
    )
    .with_protocol(JevProtocol::OpenAiChat);
    assert_eq!(
        blank.chat_url(),
        "https://api.openai.com/v1/chat/completions"
    );
}
