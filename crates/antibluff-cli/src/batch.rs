use crate::cli::ScanBatchArgs;
use crate::scan::{build_pipeline, build_scan_options};
use antibluff_engine::{BatchConfig, BatchOutcome, BatchStatus, BatchTarget};
use anyhow::{bail, Context, Result};
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::Path;
use std::sync::Arc;

pub async fn run_scan_batch(args: ScanBatchArgs) -> Result<()> {
    let mut targets = load_batch_targets(&args.targets)?;
    if targets.is_empty() {
        bail!("{} has no targets to scan", args.targets.display());
    }

    let mut skipped = 0usize;
    if args.resume {
        if let Some(ref out_path) = args.output {
            if out_path.exists() {
                let completed = load_completed_targets(out_path)?;
                let before = targets.len();
                targets.retain(|item| !completed.contains(&item.target));
                skipped = before - targets.len();
                if skipped > 0 {
                    eprintln!(
                        "Resuming batch: skipped {} already-completed target(s) from {}",
                        skipped,
                        out_path.display()
                    );
                }
            }
        }
    }

    let pipeline = Arc::new(build_pipeline(&args.common, args.cache_dir.as_deref())?);
    let scan_opts = build_scan_options(&args.common);
    let batch_cfg = BatchConfig {
        concurrency: args.jobs.max(1),
        timeout_secs: args.timeout,
        use_report_cache: !args.no_report_cache,
        cache_shards: args.cache_shards.max(1),
        prewarm_osv: !args.no_osv_prewarm,
    };

    let mut writer: Box<dyn Write> = match args.output.as_deref() {
        Some(path) => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            let file = if args.resume && path.exists() {
                OpenOptions::new().create(true).append(true).open(path)?
            } else {
                File::create(path)?
            };
            Box::new(BufWriter::new(file))
        }
        None => Box::new(BufWriter::new(io::stdout().lock())),
    };

    let total_to_run = targets.len();
    let mut completed_count = 0usize;
    let mut write_error: Option<anyhow::Error> = None;

    let summary = pipeline
        .execute_batch(targets, &scan_opts, &batch_cfg, |outcome| {
            completed_count += 1;
            if write_error.is_none() {
                if let Err(err) = write_outcome_line(&mut *writer, outcome) {
                    write_error = Some(err);
                }
            }
            let verdict_or_status = match (&outcome.status, &outcome.report) {
                (BatchStatus::Ok, Some(report)) => {
                    if report.cache_hit {
                        format!(
                            "{} (score {}, cache_hit)",
                            report.verdict, report.risk_score
                        )
                    } else {
                        format!("{} (score {})", report.verdict, report.risk_score)
                    }
                }
                (BatchStatus::Ok, None) => "ok".to_string(),
                (BatchStatus::Timeout, _) => "timeout".to_string(),
                (BatchStatus::Error, _) => format!(
                    "error: {}",
                    outcome.error.as_deref().unwrap_or("unknown error")
                ),
            };
            eprintln!(
                "[{completed_count}/{total_to_run}] {} -> {} ({}ms)",
                outcome.target, verdict_or_status, outcome.elapsed_ms
            );
        })
        .await;

    writer.flush()?;
    if let Some(err) = write_error {
        return Err(err);
    }

    if let Some(ref summary_path) = args.summary_output {
        if let Some(parent) = summary_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(summary_path, serde_json::to_string_pretty(&summary)?)?;
    }

    let verdicts = if summary.verdict_counts.is_empty() {
        "none".to_string()
    } else {
        summary
            .verdict_counts
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    eprintln!(
        "Batch complete: total={} (resumed_skipped={}) ok={} failed={} timeout={} cache_hits={} osv_prewarmed={} verdicts=[{}] wall={}ms",
        summary.total,
        skipped,
        summary.succeeded,
        summary.failed,
        summary.timed_out,
        summary.cache_hits,
        summary.osv_prewarmed,
        verdicts,
        summary.wall_ms
    );

    Ok(())
}

fn write_outcome_line(writer: &mut dyn Write, outcome: &BatchOutcome) -> Result<()> {
    serde_json::to_writer(&mut *writer, outcome)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}

/// Load batch targets from a JSONL file or plain-text list.
///
/// JSONL objects may provide the target string under `"target"`, `"spec"`, or `"package"`.
/// Any additional fields on the JSON object are preserved in `BatchTarget::metadata`.
pub(crate) fn load_batch_targets(path: &Path) -> Result<Vec<BatchTarget>> {
    let file = File::open(path)
        .with_context(|| format!("Failed to open targets file {}", path.display()))?;
    let reader = BufReader::new(file);
    let mut targets = Vec::new();

    for (line_idx, line_res) in reader.lines().enumerate() {
        let line = line_res.with_context(|| {
            format!("Failed reading line {} of {}", line_idx + 1, path.display())
        })?;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('{') {
            let value: Value = serde_json::from_str(trimmed).with_context(|| {
                format!(
                    "Invalid JSON on line {} of {}",
                    line_idx + 1,
                    path.display()
                )
            })?;
            let Some(obj) = value.as_object() else {
                bail!(
                    "Expected JSON object on line {} of {}",
                    line_idx + 1,
                    path.display()
                );
            };
            let target = extract_target_string(obj).with_context(|| {
                format!(
                    "Missing target field (`target`, `spec`, or `package`) on line {} of {}",
                    line_idx + 1,
                    path.display()
                )
            })?;
            let id = obj.get("id").and_then(Value::as_str).map(str::to_string);
            let mut extra = Map::new();
            for (k, v) in obj {
                if matches!(k.as_str(), "target" | "spec" | "package" | "id") {
                    continue;
                }
                extra.insert(k.clone(), v.clone());
            }
            let metadata = if extra.is_empty() {
                None
            } else {
                Some(Value::Object(extra))
            };
            targets.push(BatchTarget {
                target,
                id,
                metadata,
            });
        } else {
            targets.push(BatchTarget::new(trimmed));
        }
    }

    Ok(targets)
}

fn extract_target_string(obj: &Map<String, Value>) -> Option<String> {
    for key in ["target", "spec", "package"] {
        if let Some(val) = obj.get(key).and_then(Value::as_str) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    if let (Some(eco), Some(name)) = (
        obj.get("ecosystem").and_then(Value::as_str),
        obj.get("name").and_then(Value::as_str),
    ) {
        let eco = eco.trim();
        let name = name.trim();
        if !eco.is_empty() && !name.is_empty() {
            if let Some(ver) = obj
                .get("version")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                let sep = if eco.eq_ignore_ascii_case("pypi") {
                    "=="
                } else {
                    "@"
                };
                return Some(format!("{eco}:{name}{sep}{ver}"));
            }
            return Some(format!("{eco}:{name}"));
        }
    }
    None
}

pub(crate) fn load_completed_targets(path: &Path) -> Result<HashSet<String>> {
    let file = File::open(path)
        .with_context(|| format!("Failed to open resume output {}", path.display()))?;
    let reader = BufReader::new(file);
    let mut completed = HashSet::new();
    for line in reader.lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            let is_ok = val
                .get("status")
                .and_then(Value::as_str)
                .is_some_and(|s| s == "ok");
            if is_ok {
                if let Some(target) = val.get("target").and_then(Value::as_str) {
                    completed.insert(target.to_string());
                }
            }
        }
    }
    Ok(completed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_jsonl_and_plaintext_targets_with_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("targets.jsonl");
        fs::write(
            &file,
            r#"
# comment line
{"target": "npm:lodash@4.17.21", "id": "t1", "label": "benign", "rank": 1}
{"ecosystem": "pypi", "name": "requests", "version": "2.32.3"}
npm:express@4.19.2
"#,
        )
        .unwrap();

        let loaded = load_batch_targets(&file).unwrap();
        assert_eq!(loaded.len(), 3);
        assert_eq!(loaded[0].target, "npm:lodash@4.17.21");
        assert_eq!(loaded[0].id.as_deref(), Some("t1"));
        assert_eq!(
            loaded[0]
                .metadata
                .as_ref()
                .and_then(|m| m.get("label"))
                .and_then(Value::as_str),
            Some("benign")
        );
        assert_eq!(loaded[1].target, "pypi:requests==2.32.3");
        assert_eq!(loaded[2].target, "npm:express@4.19.2");
    }

    #[test]
    fn resume_loader_collects_only_ok_targets() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("out.jsonl");
        fs::write(
            &file,
            r#"{"target":"npm:a@1.0.0","status":"ok","elapsed_ms":10}
{"target":"npm:b@1.0.0","status":"error","error":"boom","elapsed_ms":5}
{"target":"npm:c@1.0.0","status":"timeout","error":"timeout","elapsed_ms":30000}
not-json-partial-line
"#,
        )
        .unwrap();

        let completed = load_completed_targets(&file).unwrap();
        assert!(completed.contains("npm:a@1.0.0"));
        assert!(!completed.contains("npm:b@1.0.0"));
        assert!(!completed.contains("npm:c@1.0.0"));
    }
}
