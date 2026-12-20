//! Popular npm package reference table and suffix-squat detection.

/// Popular npm packages that are frequent typosquat/dependency-confusion targets (very
/// high weekly downloads, repeatedly impersonated in suffix-squat campaigns). This is
/// reference data for the prefix+suffix mimicry check, exactly analogous to
/// `CANONICAL_PRIMITIVES`: legitimate-name references are how typosquat defense works.
/// Only names of at least 8 characters participate (short names have too many legitimate
/// prefixed relatives), and a candidate that is itself on this list is never flagged.
pub(crate) const POPULAR_NPM_PACKAGES: &[&str] = &[
    // React ecosystem
    "react-dom",
    "react-dnd",
    "react-dnd-html5-backend",
    "react-router",
    "react-router-dom",
    "react-bootstrap",
    "react-icons",
    "react-select",
    "react-table",
    "react-spinners",
    "styled-components",
    "prop-types",
    "react-hot-toast",
    "react-hook-form",
    // Build tooling
    "typescript",
    "webpack-dev-server",
    "webpack-merge",
    "babel-loader",
    "babel-preset-env",
    "regenerator-runtime",
    "tailwindcss",
    "autoprefixer",
    "node-sass",
    "core-js-pure",
    "source-map-support",
    // Test frameworks
    "jest-environment",
    "jest-config",
    "jest-cli",
    "chai-as-promised",
    "playwright-core",
    "puppeteer-core",
    "cypress-file-upload",
    // HTTP / network
    "node-fetch",
    "cross-fetch",
    "isomorphic-fetch",
    "superagent",
    "axios-retry",
    "socket.io-client",
    "form-data",
    "http-proxy",
    "https-proxy-agent",
    "http-proxy-agent",
    // Server frameworks
    "express-session",
    "express-rate-limit",
    "express-validator",
    "body-parser",
    "cookie-parser",
    "compression",
    "connect-flash",
    "fastify-cli",
    "koa-router",
    "koa-bodyparser",
    // Utilities
    "lodash.merge",
    "lodash.debounce",
    "lodash.clonedeep",
    "underscore.string",
    "moment-timezone",
    "date-fns-tz",
    "short-uuid",
    "yargs-parser",
    "dotenv-expand",
    "cross-env",
    "deep-equal",
    "object-assign",
    "json-stringify-safe",
    "string-template",
    "file-saver",
    "copy-webpack-plugin",
    // Databases / ORMs
    "mongoose-sequence",
    "sequelize-cli",
    "pg-promise",
    "redis-memory-server",
    "mongodb-memory-server",
    // Logging
    "winston-daily",
    "pino-pretty",
    "morgan-debug",
    // Crypto / auth
    "jsonwebtoken",
    "passport-local",
    "bcrypt-nodejs",
    "oauth2-server",
    // Payments / cloud
    "firebase-functions",
    "firebase-admin",
    "googleapis-common",
    "azure-storage",
    "stripe-webhooks",
    // DevOps / release
    "semantic-release",
    "lint-staged",
    "conventional-changelog",
    "npm-check-updates",
    "concurrently",
    // Styling / UI
    "font-awesome",
    "material-icons",
    "bootstrap-icons",
    "antd-mobile",
    "foundation-sites",
    "bulma-extensions",
    "semantic-ui-css",
    // Misc high-download
    "whatwg-fetch",
    "abort-controller",
    "event-source-polyfill",
    "core-js-stable",
    "url-search-params-polyfill",
    "browser-resolve",
    "requirejs-text",
];

/// Whether `own_name` is a known popular package plus a short trailing token
/// (`react-dnd-html5-backend` + `-14`, `typescript` + `-next`). Returns the popular base
/// and the suffix. Platform/architecture wrapper suffixes are exempt (the legitimate
/// `esbuild-linux-arm64` distribution pattern), and names that are themselves on the
/// popular list never match.
pub(crate) fn detect_suffix_squat_of_known_package(
    own_name: &str,
) -> Option<(&'static str, String)> {
    let lower = own_name.to_ascii_lowercase();
    if lower.starts_with('@') {
        return None;
    }
    let candidate = lower.rsplit('/').next().unwrap_or(&lower);
    for &base in POPULAR_NPM_PACKAGES {
        if base.len() < 8 || candidate.len() <= base.len() || !candidate.starts_with(base) {
            continue;
        }
        // A candidate that is itself a known package (`react-router-dom`) is not a squat.
        if POPULAR_NPM_PACKAGES.contains(&candidate) {
            continue;
        }
        let suffix = &candidate[base.len()..];
        if suffix.len() > 5 {
            continue;
        }
        let stripped = suffix.trim_start_matches(['-', '_', '.']);
        if stripped.is_empty() || stripped.len() > 4 {
            continue;
        }
        if !stripped.chars().all(|c| c.is_ascii_alphanumeric()) {
            continue;
        }
        // Platform/architecture wrapper suffixes are the legitimate binary-distribution
        // pattern, not mimicry.
        if matches!(
            stripped,
            "linux"
                | "darwin"
                | "win32"
                | "macos"
                | "arm"
                | "arm64"
                | "x64"
                | "ia32"
                | "musl"
                | "android"
                | "universal"
                | "node"
                | "wasm"
                | "web"
                | "browser"
                | "electron"
        ) {
            continue;
        }
        return Some((base, suffix.to_string()));
    }
    None
}
