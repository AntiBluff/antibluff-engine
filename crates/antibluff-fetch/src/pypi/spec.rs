use antibluff_core::{DependencySpec, Ecosystem, TargetSpec};
use serde_json::Value;

const WHEEL_PREFERENCES: &[&str] = &[
    "macosx",
    "arm64",
    "universal2",
    "manylinux",
    "win_amd64",
    "none-any",
];

pub(super) fn select_best_wheel(urls: &[Value]) -> Option<&Value> {
    let wheels: Vec<&Value> = urls
        .iter()
        .filter(|u| u.get("packagetype").and_then(Value::as_str) == Some("bdist_wheel"))
        .collect();
    if wheels.is_empty() {
        return None;
    }

    // Prefer native macOS arm64 / universal2 wheels (on macOS) so compiled .so/.dylib extensions are unpacked,
    // then manylinux native wheels, then pure-python none-any wheels.
    for &pref in WHEEL_PREFERENCES {
        if let Some(&w) = wheels.iter().find(|u| {
            u.get("filename")
                .and_then(Value::as_str)
                .is_some_and(|s| s.contains(pref))
        }) {
            return Some(w);
        }
    }

    Some(wheels[0])
}

pub(super) fn normalize_pypi_target(target: &TargetSpec) -> (String, Option<String>) {
    if let Some(url) = &target.source_url {
        if let Ok(parsed) = url::Url::parse(url) {
            let segments: Vec<&str> = parsed
                .path_segments()
                .map(|s| s.filter(|x| !x.is_empty()).collect())
                .unwrap_or_default();
            // e.g. https://pypi.org/project/requests/2.31.0/
            if let Some(idx) = segments.iter().position(|&s| s == "project") {
                let rem = &segments[idx + 1..];
                if let Some((&name, rest)) = rem.split_first() {
                    let ver = rest.first().map(|v| (*v).to_string());
                    return (name.to_string(), ver);
                }
            }
        }
    }
    (target.name.clone(), target.version.clone())
}

pub(super) fn parse_pep508_simple(spec: &str) -> Option<DependencySpec> {
    // Ignore conditional extra dependencies like `; extra == 'dev'`
    if spec.contains("extra ==") || spec.contains("extra==") {
        return None;
    }
    let base = spec.split(';').next()?.trim();
    if let Some((name, ver)) = base.split_once("==") {
        let clean_name = name.split('[').next()?.trim();
        let clean_ver = ver.split(',').next()?.trim().trim_end_matches(')');
        if !clean_name.is_empty() && !clean_ver.is_empty() {
            return Some(DependencySpec {
                name: clean_name.to_string(),
                version_req: clean_ver.to_string(),
                ecosystem: Ecosystem::PyPi,
                is_dev: false,
            });
        }
    }
    None
}
