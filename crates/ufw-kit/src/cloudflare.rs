//! Cloudflare IP ranges and the presets built from them.
//!
//! The published ranges at <https://www.cloudflare.com/ips/> change over
//! time, so the trustworthy source is the live text lists. [`fetch_cloudflare_ranges`]
//! (behind the `http` feature) fetches both lists, caches them on disk with a
//! TTL, and degrades to [`EMBEDDED_IPV4_SNAPSHOT_2024`] when the network is
//! unreachable; [`RangeSource`] on the returned [`CloudflareRanges`] tells the
//! caller which happened so UIs can warn about the frozen snapshot.
//!
//! [`cloudflare_ssh_lockdown`] scopes inbound SSH to Cloudflare ranges plus
//! caller-supplied admin CIDRs; [`cloudflare_proxy`] scopes 80/443 the same
//! way. Both stamp managed comments under the `toride:` namespace so the
//! rules are discoverable and removable as a group; every index segment in
//! those comments is terminated with a trailing `:`, so a contains-based
//! delete of one comment can never also match a wider index's comment.

use std::path::Path;
use std::time::Duration;

use ipnet::IpNet;

use crate::error::{Error, Result};
use crate::presets::Preset;
use crate::spec::{Action, Address, Direction, Protocol, RuleSpec};

/// Cloudflare's published IPv4 list.
pub const IPS_V4_URL: &str = "https://www.cloudflare.com/ips-v4";

/// Cloudflare's published IPv6 list.
pub const IPS_V6_URL: &str = "https://www.cloudflare.com/ips-v6";

/// How long a cached range list stays trusted.
pub const CACHE_TTL: Duration = Duration::from_hours(168);

/// Cache file name for the IPv4 list, inside the caller-chosen cache dir.
pub const CACHE_FILE_V4: &str = "cloudflare-ips-v4.txt";

/// Cache file name for the IPv6 list, inside the caller-chosen cache dir.
pub const CACHE_FILE_V6: &str = "cloudflare-ips-v6.txt";

/// Comment namespace every rule written by this crate's managed flows uses.
pub const MANAGED_COMMENT_PREFIX: &str = "toride:";

/// Comment prefix of rules written by [`cloudflare_ssh_lockdown`].
pub const CF_SSH_COMMENT_PREFIX: &str = "toride:cf-ssh:";

/// Comment prefix of rules written by [`cloudflare_proxy`].
pub const CF_PROXY_COMMENT_PREFIX: &str = "toride:cf-proxy:";

/// Cloudflare IPv4 ranges frozen from <https://www.cloudflare.com/ips/> in
/// 2024. Only the offline fallback for [`fetch_cloudflare_ranges`]; a
/// [`RangeSource::Embedded`] result means these may be stale.
pub const EMBEDDED_IPV4_SNAPSHOT_2024: &[&str] = &[
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
];

/// Where a [`CloudflareRanges`] value came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeSource {
    /// Fetched from the network (or read from a fresh on-disk cache).
    Live,
    /// Network unreachable; the embedded 2024 IPv4 snapshot.
    Embedded,
}

/// Cloudflare's published ranges, plus how they were obtained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudflareRanges {
    /// IPv4 CIDRs.
    pub v4: Vec<IpNet>,
    /// IPv6 CIDRs (empty when the v6 list was unavailable).
    pub v6: Vec<IpNet>,
    /// Live or embedded-fallback provenance.
    pub source: RangeSource,
}

/// Parse one `ips-v4`/`ips-v6` text body into CIDRs.
///
/// Blank lines and `#` comments are skipped; any other non-parseable line
/// is an error rather than a silent skip.
///
/// # Errors
///
/// Returns [`Error::Validation`] for any non-blank line that is not a
/// valid CIDR.
pub fn parse_ranges(text: &str) -> Result<Vec<IpNet>> {
    let mut nets = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let net = line
            .parse::<IpNet>()
            .map_err(|_| Error::Validation(format!("invalid Cloudflare range: {line}")))?;
        nets.push(net);
    }
    Ok(nets)
}

/// The offline fallback: embedded 2024 IPv4 snapshot, no IPv6.
pub fn embedded_fallback() -> CloudflareRanges {
    let v4 = EMBEDDED_IPV4_SNAPSHOT_2024
        .iter()
        .map(|r| {
            r.parse::<IpNet>()
                .expect("embedded snapshot CIDRs are valid")
        })
        .collect();
    CloudflareRanges {
        v4,
        v6: Vec::new(),
        source: RangeSource::Embedded,
    }
}

/// Read a cached pair of range lists if the IPv4 file exists and is younger
/// than `ttl`. The IPv6 file is optional: a missing or stale v6 file yields
/// empty `v6` while `v4` is still served from cache.
pub fn load_cached(cache_dir: &Path, ttl: Duration) -> Option<CloudflareRanges> {
    let v4 = fresh_list(cache_dir, CACHE_FILE_V4, ttl)?;
    if v4.is_empty() {
        return None;
    }
    let v6 = fresh_list(cache_dir, CACHE_FILE_V6, ttl).unwrap_or_default();
    Some(CloudflareRanges {
        v4,
        v6,
        source: RangeSource::Live,
    })
}

/// Persist both lists as cache files (atomic temp-file rename per file).
///
/// # Errors
///
/// Returns [`Error::Io`] when the directory cannot be created or a list
/// cannot be written.
pub fn write_cache(cache_dir: &Path, ranges: &CloudflareRanges) -> Result<()> {
    std::fs::create_dir_all(cache_dir).map_err(|e| Error::Io(e.to_string()))?;
    write_list(cache_dir, CACHE_FILE_V4, &ranges.v4)?;
    write_list(cache_dir, CACHE_FILE_V6, &ranges.v6)?;
    Ok(())
}

fn fresh_list(cache_dir: &Path, file: &str, ttl: Duration) -> Option<Vec<IpNet>> {
    let path = cache_dir.join(file);
    let modified = std::fs::metadata(&path).ok()?.modified().ok()?;
    if modified.elapsed().ok()? >= ttl {
        return None;
    }
    parse_ranges(&std::fs::read_to_string(&path).ok()?).ok()
}

static PART_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn write_list(cache_dir: &Path, file: &str, nets: &[IpNet]) -> Result<()> {
    let mut body = String::with_capacity(nets.len() * 20);
    for net in nets {
        body.push_str(&net.to_string());
        body.push('\n');
    }
    let counter = PART_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let part = cache_dir.join(format!("{file}.{}.{counter}.part", std::process::id()));
    if let Err(e) = std::fs::write(&part, body) {
        let _ = std::fs::remove_file(&part);
        return Err(Error::Io(e.to_string()));
    }
    if let Err(e) = std::fs::rename(&part, cache_dir.join(file)) {
        let _ = std::fs::remove_file(&part);
        return Err(Error::Io(e.to_string()));
    }
    Ok(())
}

#[cfg(feature = "http")]
async fn get_text(client: &reqwest::Client, url: &str) -> Option<String> {
    let response = client.get(url).send().await.ok()?;
    let response = response.error_for_status().ok()?;
    response.text().await.ok()
}

/// [`fetch_cloudflare_ranges`] with a built-in client: the same timeout,
/// redirect, and user-agent posture as the workspace's registry HTTP
/// fetchers, so callers that only need the ranges never take a reqwest
/// dependency themselves.
#[cfg(feature = "http")]
pub async fn fetch_cloudflare_ranges_with_defaults(cache_dir: Option<&Path>) -> CloudflareRanges {
    let client = reqwest::Client::builder()
        .user_agent(format!("ufw-kit/{}", env!("CARGO_PKG_VERSION")))
        .redirect(reqwest::redirect::Policy::limited(5))
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    fetch_cloudflare_ranges(&client, cache_dir).await
}

/// Fetch both published lists, serving from the on-disk cache when fresh.
///
/// Network degradations never fail the call: when the IPv4 list cannot be
/// fetched or parsed, the embedded 2024 snapshot comes back with
/// [`RangeSource::Embedded`]. A v6-only failure yields `v6: []` with
/// [`RangeSource::Live`], so callers can warn about the dual-stack gap.
/// Cache writes are best-effort and ignored on failure.
#[cfg(feature = "http")]
pub async fn fetch_cloudflare_ranges(
    client: &reqwest::Client,
    cache_dir: Option<&Path>,
) -> CloudflareRanges {
    if let Some(dir) = cache_dir
        && let Some(cached) = load_cached(dir, CACHE_TTL)
    {
        return cached;
    }

    let (v4_text, v6_text) =
        tokio::join!(get_text(client, IPS_V4_URL), get_text(client, IPS_V6_URL),);

    let Some(text) = v4_text else {
        return embedded_fallback();
    };
    let Ok(v4) = parse_ranges(&text) else {
        return embedded_fallback();
    };
    if v4.is_empty() {
        return embedded_fallback();
    }

    let v6 = v6_text
        .and_then(|t| parse_ranges(&t).ok())
        .unwrap_or_default();
    let ranges = CloudflareRanges {
        v4,
        v6,
        source: RangeSource::Live,
    };
    if let Some(dir) = cache_dir {
        let _ = write_cache(dir, &ranges);
    }
    ranges
}

/// Inbound SSH (22/tcp) allowed only from Cloudflare ranges plus `admin`
/// CIDRs.
///
/// Applying this preset without reaching SSH through Cloudflare (tunnel or
/// Spectrum) or one of `admin` locks the operator out; the caller owns that
/// policy and must refuse empty sources. Rule comments look like
/// `toride:cf-ssh:cf4:<idx>:` (also `cf6`/`admin`), the terminated index
/// keeping substring deletes scoped to one range.
///
/// # Errors
///
/// Returns [`Error::Validation`] when ranges and `admin` are all empty.
pub fn cloudflare_ssh_lockdown(ranges: &CloudflareRanges, admin: &[IpNet]) -> Result<Preset> {
    if ranges.v4.is_empty() && ranges.v6.is_empty() && admin.is_empty() {
        return Err(Error::Validation(
            "no Cloudflare ranges or admin CIDRs: an SSH lockdown without allow \
             sources guarantees a lockout"
                .into(),
        ));
    }

    let mut rules = Vec::new();
    for (idx, net) in ranges.v4.iter().enumerate() {
        rules.push(ssh_allow_from(
            net,
            format!("{CF_SSH_COMMENT_PREFIX}cf4:{idx}:"),
        )?);
    }
    for (idx, net) in ranges.v6.iter().enumerate() {
        rules.push(ssh_allow_from(
            net,
            format!("{CF_SSH_COMMENT_PREFIX}cf6:{idx}:"),
        )?);
    }
    for (idx, net) in admin.iter().enumerate() {
        rules.push(ssh_allow_from(
            net,
            format!("{CF_SSH_COMMENT_PREFIX}admin:{idx}:"),
        )?);
    }

    Ok(Preset {
        id: "cloudflare-ssh-lockdown",
        name: "Cloudflare SSH Lockdown",
        description: format!(
            "Allow inbound SSH (22/tcp) only from Cloudflare ranges and {} admin \
             CIDR(s). Reach SSH through Cloudflare or an admin CIDR, or you will \
             be locked out.",
            admin.len()
        ),
        rules,
    })
}

/// HTTP (80/tcp) and HTTPS (443/tcp) allowed only from Cloudflare ranges.
///
/// The origin behind this preset must sit behind Cloudflare's proxy; direct
/// visitor IPs are dropped. Rule comments look like
/// `toride:cf-proxy:http:<idx>:` (also `https`), the terminated index
/// keeping substring deletes scoped to one range.
///
/// # Errors
///
/// Returns [`Error::Validation`] when both range lists are empty.
pub fn cloudflare_proxy(ranges: &CloudflareRanges) -> Result<Preset> {
    if ranges.v4.is_empty() && ranges.v6.is_empty() {
        return Err(Error::Validation("no Cloudflare ranges provided".into()));
    }

    let mut rules = Vec::new();
    let mut idx = 0usize;
    for net in ranges.v4.iter().chain(ranges.v6.iter()) {
        rules.push(web_allow_from(
            net,
            80,
            format!("{CF_PROXY_COMMENT_PREFIX}http:{idx}:"),
        )?);
        rules.push(web_allow_from(
            net,
            443,
            format!("{CF_PROXY_COMMENT_PREFIX}https:{idx}:"),
        )?);
        idx += 1;
    }

    Ok(Preset {
        id: "cloudflare-proxy",
        name: "Cloudflare Proxy (live ranges)",
        description: format!(
            "Allow HTTP/HTTPS only from {idx} Cloudflare range(s). Direct \
             (non-proxied) traffic to the origin is dropped."
        ),
        rules,
    })
}

fn ssh_allow_from(net: &IpNet, comment: String) -> Result<RuleSpec> {
    RuleSpec::builder(Action::Allow)
        .direction(Direction::In)
        .from(Address::Net(*net))
        .proto(Protocol::Tcp)
        .to_port(22)
        .comment(comment)
        .build()
}

fn web_allow_from(net: &IpNet, port: u16, comment: String) -> Result<RuleSpec> {
    RuleSpec::builder(Action::Allow)
        .direction(Direction::In)
        .from(Address::Net(*net))
        .proto(Protocol::Tcp)
        .to_port(port)
        .comment(comment)
        .build()
}

#[cfg(test)]
#[path = "cloudflare.test.rs"]
mod tests;
