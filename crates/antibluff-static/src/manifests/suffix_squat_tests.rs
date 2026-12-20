use super::*;

#[test]
fn detects_version_like_suffix_squat_of_known_package() {
    assert_eq!(
        detect_suffix_squat_of_known_package("react-dnd-html5-backend-14")
            .map(|(b, _)| b.to_string()),
        Some("react-dnd-html5-backend".to_string())
    );
    assert_eq!(
        detect_suffix_squat_of_known_package("typescript-next").map(|(b, _)| b.to_string()),
        Some("typescript".to_string())
    );
}

#[test]
fn platform_wrappers_and_real_packages_are_exempt() {
    // The legitimate platform-binary distribution pattern.
    assert!(detect_suffix_squat_of_known_package("esbuild-linux-arm64").is_none());
    assert!(detect_suffix_squat_of_known_package("something-darwin-universal").is_none());
    // A candidate that is itself a known package is not a squat of its prefix.
    assert!(detect_suffix_squat_of_known_package("react-router-dom").is_none());
    // Exact match, scoped name, long suffixes.
    assert!(detect_suffix_squat_of_known_package("typescript").is_none());
    assert!(detect_suffix_squat_of_known_package("@scope/react-dnd-14").is_none());
    assert!(detect_suffix_squat_of_known_package("react-dnd-html5-backend-helper").is_none());
}
