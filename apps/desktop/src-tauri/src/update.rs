//! Manual check for a newer desktop release on GitHub.
//!
//! Never runs on its own: called only when the owner clicks "Check for
//! updates" in Settings. Connects only to GitHub's releases API over HTTPS
//! with redirects disabled, enforces a strict timeout and response size
//! bound, inspects only desktop release tags (`desktop-vX.Y.Z`), and
//! constructs the release page URL from the parsed version rather than
//! trusting any URL returned by the API. Nothing is downloaded or run.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::CommandError;

const RELEASES_API_URL: &str =
    "https://api.github.com/repos/tksuns12/open-secret-manager/releases?per_page=20";
const RELEASE_URL_PREFIX: &str =
    "https://github.com/tksuns12/open-secret-manager/releases/tag/desktop-v";
const TAG_PREFIX: &str = "desktop-v";
const CHECK_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RESPONSE_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheck {
    pub current: String,
    pub latest: String,
    pub available: bool,
    pub release_url: String,
    pub published_at: Option<String>,
}

#[derive(Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    published_at: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Version(u64, u64, u64);

impl Version {
    fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split('.');
        let major = parse_segment(parts.next()?)?;
        let minor = parse_segment(parts.next()?)?;
        let patch = parse_segment(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self(major, minor, patch))
    }

    fn parse_desktop_tag(tag: &str) -> Option<Self> {
        Self::parse(tag.strip_prefix(TAG_PREFIX)?)
    }

    fn display(self) -> String {
        format!("{}.{}.{}", self.0, self.1, self.2)
    }

    fn release_url(self) -> String {
        format!("{RELEASE_URL_PREFIX}{}.{}.{}", self.0, self.1, self.2)
    }
}

fn parse_segment(segment: &str) -> Option<u64> {
    if segment.is_empty() || !segment.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    if segment.len() > 1 && segment.starts_with('0') {
        return None;
    }
    segment.parse::<u64>().ok()
}

fn parse_date(iso: &str) -> Option<String> {
    let bytes = iso.as_bytes();
    if bytes.len() < 10 {
        return None;
    }
    let date = &bytes[..10];
    let valid_digits = date[0..4].iter().all(u8::is_ascii_digit)
        && date[4] == b'-'
        && date[5..7].iter().all(u8::is_ascii_digit)
        && date[7] == b'-'
        && date[8..10].iter().all(u8::is_ascii_digit);
    if !valid_digits {
        return None;
    }
    let month: u8 = std::str::from_utf8(&date[5..7]).ok()?.parse().ok()?;
    let day: u8 = std::str::from_utf8(&date[8..10]).ok()?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    std::str::from_utf8(date).ok().map(str::to_owned)
}

fn is_release_url(url: &str) -> bool {
    url.strip_prefix(RELEASE_URL_PREFIX)
        .and_then(Version::parse)
        .is_some()
}

fn update_error(message: impl Into<String>) -> CommandError {
    CommandError {
        code: "update_check_failed",
        message: message.into(),
    }
}

fn evaluate_releases(current_version: &str, body: &[u8]) -> Result<UpdateCheck, CommandError> {
    if body.len() > MAX_RESPONSE_BYTES {
        return Err(update_error("GitHub returned more data than expected"));
    }
    let current = Version::parse(current_version)
        .ok_or_else(|| update_error("this build's version could not be read"))?;
    let releases: Vec<GithubRelease> = serde_json::from_slice(body)
        .map_err(|_| update_error("GitHub's release list could not be read"))?;

    let mut best: Option<(Version, Option<String>)> = None;
    for release in releases {
        if release.draft || release.prerelease {
            continue;
        }
        let Some(version) = Version::parse_desktop_tag(&release.tag_name) else {
            continue;
        };
        if best.as_ref().is_none_or(|(best_v, _)| version > *best_v) {
            let published = release.published_at.as_deref().and_then(parse_date);
            best = Some((version, published));
        }
    }

    let (latest, published_at) =
        best.ok_or_else(|| update_error("no desktop release was listed on GitHub"))?;
    Ok(UpdateCheck {
        current: current.display(),
        latest: latest.display(),
        available: latest > current,
        release_url: latest.release_url(),
        published_at,
    })
}

/// This build's own desktop version (`X.Y.Z`), without touching the network.
#[tauri::command]
pub fn app_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// Contacts GitHub's releases API once to compare the latest published
/// `desktop-vX.Y.Z` tag against this build's version.
#[tauri::command]
pub async fn check_for_updates() -> Result<UpdateCheck, CommandError> {
    let _ = osm_vault_peer::tls_crypto_provider().install_default();
    let client = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(CHECK_TIMEOUT)
        .user_agent(format!("open-secret-manager/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|_| update_error("could not start an HTTPS connection"))?;

    let mut response = client
        .get(RELEASES_API_URL)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send()
        .await
        .map_err(|_| update_error("could not reach GitHub"))?;

    if !response.status().is_success() {
        return Err(update_error(format!(
            "GitHub answered HTTP {}",
            response.status().as_u16()
        )));
    }
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
    {
        return Err(update_error("GitHub returned more data than expected"));
    }

    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| update_error("the connection to GitHub ended early"))?
    {
        if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err(update_error("GitHub returned more data than expected"));
        }
        body.extend_from_slice(&chunk);
    }

    evaluate_releases(env!("CARGO_PKG_VERSION"), &body)
}

/// Copies a validated desktop release URL to the clipboard. Refuses any
/// string that is not a canonical `desktop-vX.Y.Z` release page of this
/// repository.
#[tauri::command]
pub fn copy_release_url(url: String) -> Result<(), CommandError> {
    if !is_release_url(&url) {
        return Err(CommandError {
            code: "invalid_item",
            message: "not a release link for this app".into(),
        });
    }
    let mut clipboard = arboard::Clipboard::new().map_err(|_| CommandError {
        code: "clipboard_unavailable",
        message: "clipboard is unavailable".into(),
    })?;
    clipboard.set_text(url).map_err(|_| CommandError {
        code: "clipboard_unavailable",
        message: "clipboard is unavailable".into(),
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn picks_highest_published_desktop_release_and_ignores_android_drafts_and_prereleases() {
        let json = br#"[
            {"tag_name": "android-v0.9.0", "draft": false, "prerelease": false, "published_at": "2026-12-01T00:00:00Z"},
            {"tag_name": "desktop-v0.2.0", "draft": true, "prerelease": false, "published_at": "2026-12-01T00:00:00Z"},
            {"tag_name": "desktop-v0.1.6", "draft": false, "prerelease": true, "published_at": "2026-12-01T00:00:00Z"},
            {"tag_name": "desktop-v0.1.4", "draft": false, "prerelease": false, "published_at": "2026-11-30T03:50:00Z"},
            {"tag_name": "desktop-v0.1.5", "draft": false, "prerelease": false, "published_at": "2026-12-05T10:20:00Z", "html_url": "https://evil.example/phish"},
            {"tag_name": "desktop-v0.1.3", "draft": false, "prerelease": false, "published_at": "2026-11-18T00:00:00Z"}
        ]"#;
        let result = evaluate_releases("0.1.4", json).unwrap();
        assert_eq!(
            result,
            UpdateCheck {
                current: "0.1.4".into(),
                latest: "0.1.5".into(),
                available: true,
                release_url:
                    "https://github.com/tksuns12/open-secret-manager/releases/tag/desktop-v0.1.5"
                        .into(),
                published_at: Some("2026-12-05".into()),
            }
        );
    }

    #[test]
    fn reports_up_to_date_when_current_matches_or_exceeds_latest() {
        let json = br#"[
            {"tag_name": "desktop-v0.1.4", "draft": false, "prerelease": false, "published_at": "2026-11-30T03:50:00Z"}
        ]"#;
        let same = evaluate_releases("0.1.4", json).unwrap();
        assert!(!same.available);
        assert_eq!(same.latest, "0.1.4");

        let ahead = evaluate_releases("0.1.5", json).unwrap();
        assert!(!ahead.available);
        assert_eq!(ahead.current, "0.1.5");
        assert_eq!(ahead.latest, "0.1.4");
    }

    #[test]
    fn numeric_semver_comparison_handles_multi_digit_components() {
        let json = br#"[
            {"tag_name": "desktop-v0.1.9", "draft": false, "prerelease": false},
            {"tag_name": "desktop-v0.1.10", "draft": false, "prerelease": false}
        ]"#;
        let result = evaluate_releases("0.1.9", json).unwrap();
        assert!(result.available);
        assert_eq!(result.latest, "0.1.10");
    }

    #[test]
    fn refuses_malformed_empty_or_oversized_responses() {
        assert_eq!(
            evaluate_releases("0.1.4", b"[]").unwrap_err().code,
            "update_check_failed"
        );
        assert_eq!(
            evaluate_releases("0.1.4", b"not json").unwrap_err().code,
            "update_check_failed"
        );
        let huge = vec![b' '; MAX_RESPONSE_BYTES + 1];
        assert_eq!(
            evaluate_releases("0.1.4", &huge).unwrap_err().code,
            "update_check_failed"
        );
    }

    #[test]
    fn version_and_release_url_validators_reject_non_canonical_inputs() {
        assert_eq!(
            Version::parse_desktop_tag("desktop-v0.1.4"),
            Some(Version(0, 1, 4))
        );
        assert_eq!(Version::parse_desktop_tag("desktop-v0.01.4"), None);
        assert_eq!(Version::parse_desktop_tag("desktop-v0.1.4-beta"), None);
        assert_eq!(Version::parse_desktop_tag("android-v0.1.4"), None);
        assert_eq!(Version::parse_desktop_tag("desktop-v0.1"), None);

        assert!(is_release_url(
            "https://github.com/tksuns12/open-secret-manager/releases/tag/desktop-v0.1.4"
        ));
        assert!(!is_release_url(
            "https://github.com/tksuns12/open-secret-manager/releases/tag/desktop-v0.1.4?foo=bar"
        ));
        assert!(!is_release_url(
            "https://evil.example/tksuns12/open-secret-manager/releases/tag/desktop-v0.1.4"
        ));
        assert_eq!(
            copy_release_url("https://evil.example".into())
                .unwrap_err()
                .code,
            "invalid_item"
        );
    }

    #[test]
    fn app_version_parses_as_canonical_semver() {
        assert!(Version::parse(&app_version()).is_some());
    }

    #[tokio::test]
    #[ignore = "connects to external cloudflare.com over the internet to verify RFC 10024 X25519MLKEM768 interop"]
    async fn live_cloudflare_negotiates_x25519mlkem768_with_libcrux_provider() {
        let _ = osm_vault_peer::tls_crypto_provider().install_default();
        let client = reqwest::Client::builder()
            .https_only(true)
            .min_tls_version(reqwest::tls::Version::TLS_1_3)
            .timeout(CHECK_TIMEOUT)
            .build()
            .expect("reqwest client");
        let body = client
            .get("https://cloudflare.com/cdn-cgi/trace")
            .send()
            .await
            .expect("cloudflare request")
            .error_for_status()
            .expect("cloudflare 200")
            .text()
            .await
            .expect("trace text");
        assert!(
            body.lines().any(|line| line == "tls=TLSv1.3"),
            "expected TLSv1.3 in trace:\n{body}"
        );
        assert!(
            body.lines().any(|line| line == "kex=X25519MLKEM768"),
            "expected kex=X25519MLKEM768 in trace:\n{body}"
        );
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic_and_always_produce_canonical_release_url(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
            if let Ok(check) = evaluate_releases("0.1.4", &data) {
                prop_assert!(is_release_url(&check.release_url));
                prop_assert!(Version::parse(&check.latest).is_some());
                if let Some(date) = check.published_at {
                    prop_assert_eq!(date.len(), 10);
                }
            }
        }
    }
}
