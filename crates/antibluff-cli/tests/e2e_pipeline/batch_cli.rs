use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;

fn write_npm_fixture(root: &Path, name: &str, body: &str) -> std::path::PathBuf {
    let dir = root.join(name);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("package.json"),
        format!(r#"{{"name":"{name}","version":"1.0.0","main":"index.js"}}"#),
    )
    .unwrap();
    fs::write(dir.join("index.js"), body).unwrap();
    dir
}

#[test]
fn scan_batch_cli_streams_jsonl_and_resumes_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let cache_dir = tmp.path().join("cache");
    let pkg_a = write_npm_fixture(tmp.path(), "alpha", "export const a = 1;\n");
    let pkg_b = write_npm_fixture(tmp.path(), "beta", "export const b = 2;\n");

    let targets_path = tmp.path().join("targets.jsonl");
    fs::write(
        &targets_path,
        format!(
            "{{\"target\":\"npm:{}\",\"id\":\"pkg-a\",\"label\":\"benign\"}}\n\
             {{\"target\":\"npm:{}\",\"id\":\"pkg-b\",\"label\":\"benign\"}}\n",
            pkg_a.display(),
            pkg_b.display()
        ),
    )
    .unwrap();

    let out_path = tmp.path().join("results.jsonl");
    let summary_path = tmp.path().join("summary.json");
    let bin = env!("CARGO_BIN_EXE_antibluff");

    let status = Command::new(bin)
        .args([
            "scan-batch",
            "--targets",
            targets_path.to_str().unwrap(),
            "--jobs",
            "2",
            "--cache-dir",
            cache_dir.to_str().unwrap(),
            "--cache-shards",
            "2",
            "--output",
            out_path.to_str().unwrap(),
            "--summary-output",
            summary_path.to_str().unwrap(),
            "--no-osv",
            "--no-ghidra",
            "--no-registry-metadata",
            "--no-llm",
        ])
        .status()
        .expect("run antibluff scan-batch");
    assert!(status.success(), "scan-batch exited with {status}");

    let lines: Vec<Value> = fs::read_to_string(&out_path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert!(lines.iter().all(|v| v["status"] == "ok"));
    assert!(lines.iter().all(|v| v["metadata"]["label"] == "benign"));

    let summary: Value = serde_json::from_str(&fs::read_to_string(&summary_path).unwrap()).unwrap();
    assert_eq!(summary["total"], 2);
    assert_eq!(summary["succeeded"], 2);
    assert_eq!(summary["failed"], 0);
    assert_eq!(summary["cache_hits"], 0);

    // Re-running with `--resume` against the same output skips both completed targets.
    let resume_summary = tmp.path().join("summary-resume.json");
    let status = Command::new(bin)
        .args([
            "scan-batch",
            "--targets",
            targets_path.to_str().unwrap(),
            "--jobs",
            "2",
            "--cache-dir",
            cache_dir.to_str().unwrap(),
            "--cache-shards",
            "2",
            "--output",
            out_path.to_str().unwrap(),
            "--resume",
            "--summary-output",
            resume_summary.to_str().unwrap(),
            "--no-osv",
            "--no-ghidra",
            "--no-registry-metadata",
            "--no-llm",
        ])
        .status()
        .expect("run antibluff scan-batch --resume");
    assert!(status.success());

    let resumed: Value =
        serde_json::from_str(&fs::read_to_string(&resume_summary).unwrap()).unwrap();
    assert_eq!(resumed["total"], 0);
    assert_eq!(resumed["succeeded"], 0);
    assert_eq!(fs::read_to_string(&out_path).unwrap().lines().count(), 2);

    // Re-running to a fresh output file hits the shared sharded report cache for both targets.
    let cached_out = tmp.path().join("results-cached.jsonl");
    let cached_summary = tmp.path().join("summary-cached.json");
    let status = Command::new(bin)
        .args([
            "scan-batch",
            "--targets",
            targets_path.to_str().unwrap(),
            "--jobs",
            "2",
            "--cache-dir",
            cache_dir.to_str().unwrap(),
            "--cache-shards",
            "2",
            "--output",
            cached_out.to_str().unwrap(),
            "--summary-output",
            cached_summary.to_str().unwrap(),
            "--no-osv",
            "--no-ghidra",
            "--no-registry-metadata",
            "--no-llm",
        ])
        .status()
        .expect("run antibluff scan-batch cached");
    assert!(status.success());

    let cached: Value =
        serde_json::from_str(&fs::read_to_string(&cached_summary).unwrap()).unwrap();
    assert_eq!(cached["total"], 2);
    assert_eq!(cached["succeeded"], 2);
    assert_eq!(cached["cache_hits"], 2);
}
