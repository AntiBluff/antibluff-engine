//! Path and filename matchers supporting `classify_file_role`.

/// CI pipeline definitions and repository tooling configuration (`.gitlab-ci.yml`,
/// `.github/workflows/*.yml`, `Jenkinsfile`, `.travis.yml`, ...). They routinely reference CI
/// secrets (`${CI_REGISTRY_PASSWORD}`, `secrets.NPM_TOKEN`) and shell downloaders, and are
/// executed by the CI system on the maintainer's side, never by the package consumer.
#[must_use]
pub fn is_ci_or_repo_config_path(lower_path: &str, fname: &str) -> bool {
    lower_path.contains("/.github/")
        || lower_path.starts_with(".github/")
        || lower_path.contains("/.circleci/")
        || lower_path.starts_with(".circleci/")
        || lower_path.contains("/.gitlab/")
        || lower_path.starts_with(".gitlab/")
        || lower_path.contains("/.buildkite/")
        || lower_path.starts_with(".buildkite/")
        || matches!(
            fname,
            ".gitlab-ci.yml"
                | ".gitlab-ci.yaml"
                | ".travis.yml"
                | ".travis.yaml"
                | "jenkinsfile"
                | "azure-pipelines.yml"
                | "azure-pipelines.yaml"
                | "appveyor.yml"
                | ".appveyor.yml"
                | "bitbucket-pipelines.yml"
                | "cloudbuild.yaml"
                | "cloudbuild.yml"
                | ".drone.yml"
                | "codecov.yml"
                | ".codecov.yml"
                | ".pre-commit-config.yaml"
                | "renovate.json"
                | ".releaserc"
                | ".releaserc.json"
                | ".releaserc.yml"
                | "release.config.js"
                | ".mergify.yml"
                | "dependabot.yml"
                | "netlify.toml"
                | "vercel.json"
        )
}

pub(super) fn is_test_or_doc_dir(lower: &str) -> bool {
    is_test_dir(lower)
        || is_doc_dir(lower)
        || lower.contains("/demos/")
        || lower.contains("/demo/")
        || lower.starts_with("demos/")
        || lower.starts_with("demo/")
}

pub(super) fn is_doc_dir(lower: &str) -> bool {
    lower.contains("/doc/")
        || lower.contains("/docs/")
        || lower.contains("/man/")
        || lower.contains("/examples/")
        || lower.contains("/example/")
        || lower.contains("/samples/")
        || lower.contains("/tutorials/")
        || lower.contains("/benchmarks/")
        || lower.contains("/_static/")
        || lower.contains("/_templates/")
        || lower.contains("/typeshed/")
        || lower.contains("/typeshed-fallback/")
        || lower.starts_with("doc/")
        || lower.starts_with("docs/")
        || lower.starts_with("man/")
        || lower.starts_with("examples/")
        || lower.starts_with("example/")
        || lower.starts_with("samples/")
        || lower.starts_with("benchmarks/")
}

pub(super) fn is_test_filename(fname: &str) -> bool {
    fname.starts_with("test_")
        || fname.starts_with("_test_")
        || fname.starts_with("test.")
        || fname.starts_with("tests.")
        || fname.ends_with("_test.py")
        || fname.ends_with("_test.js")
        || fname.ends_with("_test.ts")
        || fname.ends_with("_test.lua")
        || fname.ends_with("_spec.lua")
        || fname.ends_with("_spec.js")
        || fname.ends_with("_spec.ts")
        || fname.ends_with("_test.sh")
        || fname.ends_with("_test.zsh")
        || fname.contains(".test.")
        || fname.contains(".spec.")
        || matches!(
            fname,
            "conftest.py"
                | "test.py"
                | "tests.py"
                | "test.js"
                | "tests.js"
                // Shared test-support helper modules shipped by large libraries
                // (`numpy/testing`, `skimage/_shared/testing.py`, `pandas/testing.py`).
                // Capped at Medium by the non-delivery role, not skipped.
                | "testing.py"
                | "testing_utils.py"
                | "testing_helpers.py"
                | "testutils.py"
                | "test_utils.py"
        )
}

pub(super) fn is_test_dir(lower: &str) -> bool {
    lower.contains("/test/")
        || lower.contains("/tests/")
        || lower.contains("/__tests__/")
        || lower.contains("/spec/")
        || lower.contains("/specs/")
        || lower.contains("/testing/")
        || lower.contains("/test_cases/")
        || lower.contains("/test-utils/")
        || lower.contains("/testutils/")
        || lower.contains("/testframework/")
        || lower.contains("/fixtures/")
        // A coverage report (istanbul, coverage.py) left in the package.
        || lower.contains("/lcov-report/")
        || lower.contains("/htmlcov/")
        || lower.starts_with("test/")
        || lower.starts_with("tests/")
        || lower.starts_with("__tests__/")
        || lower.starts_with("spec/")
        || lower.starts_with("specs/")
        || lower.starts_with("testing/")
        || lower.starts_with("test_cases/")
        || lower.starts_with("test-utils/")
        || lower.starts_with("testutils/")
        || lower.starts_with("testframework/")
        || lower.starts_with("fixtures/")
}

pub(super) fn is_vendored_path(lower: &str) -> bool {
    lower.contains("/vendor/")
        || lower.starts_with("vendor/")
        || lower.contains("/vendored/")
        || lower.contains("/third-party/")
        || lower.starts_with("third-party/")
        || lower.contains("/third_party/")
        || lower.starts_with("third_party/")
        || lower.contains("node_modules/.cache/")
}

/// Repository-only release/codegen/build tooling: generic directory conventions and
/// filename shapes (`release.py`, `mk_*_release.py`, `generate_*.py`, `*_generator.py`,
/// `convert_*.py`, `publish.js`, `reinstall_*.sh`, `make.sh`). Install hooks were already
/// classified above, so nothing here can hide an install-time script.
pub(super) fn is_tooling_path(base_path: &str, lower: &str, fname: &str) -> bool {
    let in_tooling_dir = lower.contains("/scripts/")
        || lower.starts_with("scripts/")
        || lower.contains("/build_scripts/")
        || lower.contains("/gulp_scripts/")
        || lower.contains("/tools/")
        || lower.starts_with("tools/")
        || lower.contains("/contrib/")
        || lower.starts_with("contrib/")
        || lower.contains("/ci/")
        || lower.starts_with("ci/")
        || lower.starts_with(".github/");

    if in_tooling_dir {
        return true;
    }

    let is_script_ext = matches!(
        fname.rsplit('.').next().unwrap_or(""),
        "py" | "js" | "cjs" | "mjs" | "ts" | "sh"
    );

    fname == "release.py"
        || (fname.starts_with("mk_") && fname.ends_with("_release.py"))
        || fname.starts_with("generate_")
        || fname.starts_with("gen_")
        || fname.ends_with("_generator.py")
        || fname.starts_with("convert_")
        || matches!(
            fname,
            "publish.js"
                | "publish.py"
                | "publish.sh"
                | "make.sh"
                | "makefile"
                | "gulpfile.js"
                | "gruntfile.js"
                | "build.py"
                | "build.js"
        )
        || fname.starts_with("reinstall_")
        // Build scripts (`build_lib.py`, `build_ext.py`, `build.js`): repository-only
        // release tooling that reads CI tokens and calls registry/vendor APIs to build
        // the artifact. Role-capped at Medium, never skipped, so a dropper named
        // `build.py` in a code-less squat package is still reported.
        || (fname.starts_with("build_") && is_script_ext)
        // CamelCase build scripts (`buildCodiconNames.js`, `buildParserTables.py`) are
        // the same repository-only convention. `fname` is lowercased, so the capital
        // letter after `build` is checked against the raw name; that keeps runtime
        // files named like `builder.js` out of the role.
        || (base_path
            .rsplit('/')
            .next()
            .unwrap_or(base_path)
            .get(5..)
            .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_uppercase()))
            && fname.starts_with("build")
            && is_script_ext)
}
