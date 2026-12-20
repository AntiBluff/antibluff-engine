//! Loose version ordering and release-line selection shared across ecosystems.

use std::cmp::Ordering;

/// Loose version ordering shared by npm (semver) and PyPI (PEP 440) release histories.
/// Tokens are split on `.`, `-`, `+`; numeric tokens compare numerically, alphabetic ones
/// lexically, and a trailing alphabetic token (`rc`, `beta`, `dev`, `a`) marks a pre-release
/// that sorts *below* the bare version it precedes (`1.0.0-rc.1 < 1.0.0 < 1.0.0.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum VersionToken {
    Num(u64),
    Alpha(String),
}

pub(crate) fn version_tokens(v: &str) -> Vec<VersionToken> {
    let v = v.trim().trim_start_matches(['v', 'V']);
    let mut out = Vec::new();
    for raw in v.split(['.', '-', '+']) {
        if raw.is_empty() {
            continue;
        }
        // `1.0rc1` / `2b3` -> split digit/alpha runs
        let mut cur = String::new();
        let mut cur_digit: Option<bool> = None;
        for ch in raw.chars() {
            let d = ch.is_ascii_digit();
            if cur_digit.is_some_and(|cd| cd != d) {
                out.push(token(&cur));
                cur.clear();
            }
            cur_digit = Some(d);
            cur.push(ch);
        }
        if !cur.is_empty() {
            out.push(token(&cur));
        }
    }
    out
}

fn token(s: &str) -> VersionToken {
    match s.parse::<u64>() {
        Ok(n) => VersionToken::Num(n),
        Err(_) => VersionToken::Alpha(s.to_ascii_lowercase()),
    }
}

pub(crate) fn compare_versions(a: &str, b: &str) -> Ordering {
    let ta = version_tokens(a);
    let tb = version_tokens(b);
    let n = ta.len().min(tb.len());
    for i in 0..n {
        let ord = match (&ta[i], &tb[i]) {
            (VersionToken::Num(x), VersionToken::Num(y)) => x.cmp(y),
            (VersionToken::Alpha(x), VersionToken::Alpha(y)) => x.cmp(y),
            // `1.0.0.1` (numeric continuation) > `1.0.0-rc` (pre-release marker)
            (VersionToken::Num(_), VersionToken::Alpha(_)) => Ordering::Greater,
            (VersionToken::Alpha(_), VersionToken::Num(_)) => Ordering::Less,
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    match ta.len().cmp(&tb.len()) {
        Ordering::Equal => Ordering::Equal,
        Ordering::Greater => match ta[n] {
            VersionToken::Alpha(_) => Ordering::Less,
            VersionToken::Num(_) => Ordering::Greater,
        },
        Ordering::Less => match tb[n] {
            VersionToken::Alpha(_) => Ordering::Greater,
            VersionToken::Num(_) => Ordering::Less,
        },
    }
}

/// The release a user would have had before `current`: the highest version that sorts below it
/// and was not published after it. Comparing against the *most recently published* version
/// instead would pit a `4.x` maintenance release against `5.x`, or a stable build against a
/// nightly, and make every normal release look like a rewrite.
pub(crate) fn previous_release<'a>(
    current: &str,
    current_published_at: Option<&str>,
    candidates: impl Iterator<Item = (&'a str, Option<&'a str>)>,
) -> Option<&'a str> {
    let current_is_stable = !is_prerelease(current);
    let mut best_stable: Option<&'a str> = None;
    let mut best_any: Option<&'a str> = None;
    for (ver, published_at) in candidates {
        if ver == current || compare_versions(ver, current) != Ordering::Less {
            continue;
        }
        if let (Some(cur_ts), Some(ts)) = (current_published_at, published_at) {
            if ts > cur_ts {
                continue;
            }
        }
        if best_any.is_none_or(|b| compare_versions(ver, b) == Ordering::Greater) {
            best_any = Some(ver);
        }
        if !is_prerelease(ver)
            && best_stable.is_none_or(|b| compare_versions(ver, b) == Ordering::Greater)
        {
            best_stable = Some(ver);
        }
    }
    // A stable release is compared with the previous *stable* release; nightlies / dev builds
    // published in between are a different line.
    if current_is_stable {
        best_stable.or(best_any)
    } else {
        best_any
    }
}

/// A release line is established once one of its releases has been public this long.
pub const ESTABLISHED_RELEASE_MIN_AGE_DAYS: i64 = 30;

/// The established release of `current`: what [`previous_release`] picks among the releases
/// published on or before `cutoff` (an RFC 3339 timestamp, [`established_cutoff`]). A package
/// that releases every week always has a previous release a few days old; this is the release
/// users have actually had for a while.
pub(crate) fn established_release<'a>(
    current: &str,
    current_published_at: Option<&str>,
    cutoff: &str,
    candidates: impl Iterator<Item = (&'a str, Option<&'a str>)>,
) -> Option<&'a str> {
    previous_release(
        current,
        current_published_at,
        candidates.filter(|(_, ts)| ts.is_some_and(|ts| ts <= cutoff)),
    )
}

/// Timestamp a release must not be newer than to count as established.
pub(crate) fn established_cutoff() -> String {
    (chrono::Utc::now() - chrono::Duration::days(ESTABLISHED_RELEASE_MIN_AGE_DAYS))
        .format("%Y-%m-%dT%H:%M:%S")
        .to_string()
}

/// `dev`, `rc`, `alpha`, `beta`, `a`, `b`, `pre`, `canary`, `next`, ... anything alphabetic other
/// than a PEP 440 `post` marker.
pub(crate) fn is_prerelease(v: &str) -> bool {
    version_tokens(v)
        .iter()
        .any(|t| matches!(t, VersionToken::Alpha(a) if a != "post"))
}
