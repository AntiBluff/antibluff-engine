//! The Jev port must behave exactly like the harness every measured result came from
//! (`antibluff_jev/scripts/jev_questions.py`): same request bytes, same split of long code,
//! same verdict for the same answers.
//!
//! The fixtures are written by `antibluff_jev/scripts/make_engine_fixtures.py`. The package
//! facts, slice fields and generated code below are repeated there; change both together.

#[path = "jev_parity/arrangement.rs"]
mod arrangement;
#[path = "jev_parity/decisions.rs"]
mod decisions;
#[path = "jev_parity/requests.rs"]
mod requests;

use antibluff_llm::jev::questions::{default_questions, AuditUnit, PackageState, ResolvedQuestion};

fn fixture(name: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn questions() -> Vec<ResolvedQuestion> {
    default_questions()
}

fn package() -> PackageState {
    PackageState {
        name: "left-padder".into(),
        version: "1.4.2".into(),
        ecosystem: "npm".into(),
        how_it_runs:
            "Node.js package. Install-time lifecycle scripts run with the developer's privileges."
                .into(),
        declared_summary: "Pads strings on the left \u{2014} \"fast\"".into(),
        declared_author: "(none declared)".into(),
        declared_repository: "https://example.test/left-padder".into(),
        verified_trusted_publisher: "no".into(),
    }
}

fn unit(code: String, end_line: usize) -> AuditUnit {
    AuditUnit {
        id: "slice-0".into(),
        file_path: "package/lib/index.js".into(),
        language: "javascript".into(),
        start_line: 3,
        end_line,
        trigger_reason: "Environment data reaches a network sink".into(),
        sources: vec!["process.env".into()],
        sinks: vec![
            "https.request".into(),
            "vector_sim:NET(send, anchor=post, sim=0.81)".into(),
        ],
        code,
        code_truncated: false,
        strong_static_linked: false,
        swept: false,
    }
}

fn long_code() -> String {
    (0..400)
        .map(|i| format!("const v{i} = require('mod{i}'); // \u{e9}{}\n", i * 7 % 13))
        .collect()
}
