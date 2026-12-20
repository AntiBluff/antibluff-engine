//! Native-build toolchain command classification and local entrypoint re-export checks.

use antibluff_core::ArtifactFile;
use regex::Regex;
use serde_json::Value;
use std::sync::OnceLock;

/// Native-addon build toolchain invocations (`prebuild-install || node-gyp rebuild`) are how
/// compiled packages install; they only run local build descriptors and fetch prebuilt binaries
/// from the package's own release assets.
pub fn is_native_build_toolchain_command(
    cmd_lower: &str,
    scripts: &serde_json::Map<String, Value>,
) -> bool {
    const TOOLCHAIN_PREFIXES: &[&str] = &[
        "prebuild-install",
        "node-gyp rebuild",
        "node-gyp configure",
        "node-gyp build",
        "node-gyp-build",
        "node-gyp-build-optional-packages",
        "node-pre-gyp install",
        "node-pre-gyp rebuild",
        "@mapbox/node-pre-gyp install",
        "npx node-pre-gyp install",
        "cmake-js compile",
        "cmake-js rebuild",
        "cmake-js build",
        "prebuildify",
        "napi-build-utils",
        "neon build",
        "cargo-cp-artifact",
        "exit 0",
        "true",
    ];
    fn split_chain(s: &str) -> Vec<&str> {
        s.split("||")
            .flat_map(|part| part.split("&&"))
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .collect()
    }
    let is_toolchain_seg = |seg: &str| {
        TOOLCHAIN_PREFIXES.iter().any(|p| {
            seg.strip_prefix(p)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
        })
    };
    let is_local_script_helper_seg = |seg: &str| {
        let Some(rest) = seg.strip_prefix("node ") else {
            return false;
        };
        let Some(script_tok) = rest.split_whitespace().next() else {
            return false;
        };
        !script_tok.starts_with('-')
            && !script_tok.contains("..")
            && (script_tok.ends_with(".js")
                || script_tok.ends_with(".mjs")
                || script_tok.ends_with(".cjs"))
    };
    let check_chain = |chain: &[&str]| -> bool {
        !chain.is_empty()
            && chain.iter().any(|s| is_toolchain_seg(s))
            && chain
                .iter()
                .all(|s| is_toolchain_seg(s) || is_local_script_helper_seg(s))
    };

    let segments = split_chain(cmd_lower);
    if check_chain(&segments) {
        return true;
    }
    !segments.is_empty()
        && segments.iter().all(|seg| {
            if is_toolchain_seg(seg) {
                return true;
            }
            // `npm run build` where `build` is itself a toolchain command (optionally paired
            // with local `node scripts/*.mjs` stage/check helpers).
            let sub = seg
                .strip_prefix("npm run ")
                .or_else(|| seg.strip_prefix("npm run-script "))
                .or_else(|| seg.strip_prefix("yarn run "))
                .or_else(|| seg.strip_prefix("pnpm run "))
                .and_then(|rest| rest.split_whitespace().next());
            sub.and_then(|name| scripts.get(name).and_then(Value::as_str))
                .is_some_and(|resolved| {
                    let r = resolved.to_ascii_lowercase();
                    let sub_segs = split_chain(&r);
                    check_chain(&sub_segs)
                })
        })
}

/// True when `main_body` contains at least one relative `require('./x')` / `from './x'` and every
/// such target resolves to a file shipped in the package (`x`, `x.js`, `x.cjs`, `x.mjs`, `x.json`,
/// or `x/index.js`).
pub(crate) fn main_reexports_existing_local_modules(
    main_body: &str,
    main_rel_path: &str,
    files: &[&ArtifactFile],
) -> bool {
    static REL_REQ_RE: OnceLock<Regex> = OnceLock::new();
    let re = REL_REQ_RE.get_or_init(|| {
        Regex::new(r#"(?:require\(\s*|from\s+)['"](\.{1,2}/[^'"\n]+)['"]"#)
            .expect("valid relative require regex")
    });
    let main_dir = main_rel_path.rsplit_once('/').map_or("", |(d, _)| d);
    let mut seen_any = false;
    for cap in re.captures_iter(main_body) {
        let Some(target) = cap.get(1) else { continue };
        seen_any = true;
        let mut segs: Vec<&str> = main_dir.split('/').filter(|s| !s.is_empty()).collect();
        for part in target.as_str().split('/') {
            match part {
                "." | "" => {}
                ".." => {
                    segs.pop();
                }
                other => segs.push(other),
            }
        }
        let base = segs.join("/");
        let candidates = [
            base.clone(),
            format!("{base}.js"),
            format!("{base}.cjs"),
            format!("{base}.mjs"),
            format!("{base}.json"),
            format!("{base}/index.js"),
        ];
        let resolves = files.iter().any(|f| {
            candidates.iter().any(|c| {
                f.relative_path == *c
                    || f.relative_path
                        .strip_suffix(c.as_str())
                        .is_some_and(|prefix| prefix.ends_with('/'))
            })
        });
        if !resolves {
            return false;
        }
    }
    seen_any
}
