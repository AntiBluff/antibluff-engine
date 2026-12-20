use super::version::resolve_npm_version;
use serde_json::json;

fn doc() -> serde_json::Value {
    json!({
        "dist-tags": { "latest": "3.3.2", "next": "4.0.0-beta.4" },
        "versions": {
            "1.7.3": {}, "2.6.13": {}, "2.7.0": {}, "3.0.0": {}, "3.3.2": {},
            "4.0.0-beta.4": {}, "not-a-version": {}
        }
    })
}

#[test]
fn exact_version_and_dist_tags_are_taken_verbatim() {
    assert_eq!(
        resolve_npm_version(&doc(), "p", Some("2.6.13")).unwrap(),
        "2.6.13"
    );
    assert_eq!(resolve_npm_version(&doc(), "p", None).unwrap(), "3.3.2");
    assert_eq!(
        resolve_npm_version(&doc(), "p", Some("next")).unwrap(),
        "4.0.0-beta.4"
    );
}

#[test]
fn ranges_resolve_to_the_highest_satisfying_release() {
    for (range, expect) in [
        ("2", "2.7.0"),
        ("^2", "2.7.0"),
        ("~2.6", "2.6.13"),
        ("2.x", "2.7.0"),
        ("3.X", "3.3.2"),
        (">=1 <3", "2.7.0"),
        ("1 || 2", "2.7.0"),
        ("*", "3.3.2"),
    ] {
        assert_eq!(
            resolve_npm_version(&doc(), "p", Some(range)).unwrap(),
            expect,
            "{range}"
        );
    }
}

#[test]
fn unsatisfiable_or_unknown_versions_fail_clearly() {
    let err = resolve_npm_version(&doc(), "p", Some("9"))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("No published version of 'p' satisfies '9'"),
        "{err}"
    );
    let err = resolve_npm_version(&doc(), "p", Some("0.0.3-ci-main-20230824.2"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("not found in npm registry"), "{err}");
    let err = resolve_npm_version(&doc(), "p", Some("1.0 - 1.5"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("not found in npm registry"), "{err}");
}
