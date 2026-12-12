use super::*;
use crate::spec::{PortSpec, ProtocolFilter};

#[test]
fn parse_ranges_reads_v4_and_v6_cidrs() {
    let text = "173.245.48.0/20\n2400:cb00::/32\n\n131.0.72.0/22\n";
    let nets = parse_ranges(text).unwrap();
    assert_eq!(nets.len(), 3);
    assert_eq!(nets[0].to_string(), "173.245.48.0/20");
    assert!(matches!(nets[1], IpNet::V6(_)));
}

#[test]
fn parse_ranges_skips_blank_and_comment_lines() {
    let nets = parse_ranges("# header\n\n   \n104.16.0.0/13\n#footer\n").unwrap();
    assert_eq!(nets.len(), 1);
}

#[test]
fn parse_ranges_rejects_invalid_line_instead_of_skipping() {
    let err = parse_ranges("173.245.48.0/20\nnot-a-network\n").unwrap_err();
    assert!(matches!(err, Error::Validation(ref m) if m.contains("not-a-network")));
}

#[test]
fn embedded_fallback_has_the_frozen_v4_snapshot_only() {
    let ranges = embedded_fallback();
    assert_eq!(ranges.source, RangeSource::Embedded);
    assert_eq!(ranges.v4.len(), EMBEDDED_IPV4_SNAPSHOT_2024.len());
    assert_eq!(ranges.v6.len(), 0);
}

#[test]
fn ssh_lockdown_covers_ranges_and_admin_cidrs() {
    let ranges = embedded_fallback();
    let admin = vec!["203.0.113.7/32".parse::<IpNet>().unwrap()];
    let preset = cloudflare_ssh_lockdown(&ranges, &admin).unwrap();

    assert_eq!(preset.id, "cloudflare-ssh-lockdown");
    let expected = ranges.v4.len() + admin.len();
    assert_eq!(preset.rules.len(), expected);

    for rule in &preset.rules {
        assert_eq!(rule.action, Action::Allow);
        assert_eq!(rule.to_port, PortSpec::Single(22));
        assert!(matches!(
            rule.protocol,
            ProtocolFilter::Specific(Protocol::Tcp)
        ));
        assert!(
            rule.comment
                .as_deref()
                .is_some_and(|c| c.starts_with(CF_SSH_COMMENT_PREFIX))
        );
    }

    let admin_rules: Vec<_> = preset
        .rules
        .iter()
        .filter(|r| r.comment.as_deref().is_some_and(|c| c.contains("admin:")))
        .collect();
    assert_eq!(admin_rules.len(), 1);
}

#[test]
fn ssh_lockdown_refuses_empty_sources() {
    let ranges = CloudflareRanges {
        v4: Vec::new(),
        v6: Vec::new(),
        source: RangeSource::Live,
    };
    let err = cloudflare_ssh_lockdown(&ranges, &[]).unwrap_err();
    assert!(matches!(err, Error::Validation(_)));
}

#[test]
fn ssh_lockdown_comments_are_unique_and_namespace_clean() {
    let ranges = embedded_fallback();
    let admin = vec![
        "203.0.113.7/32".parse::<IpNet>().unwrap(),
        "198.51.100.0/24".parse::<IpNet>().unwrap(),
    ];
    let preset = cloudflare_ssh_lockdown(&ranges, &admin).unwrap();

    let comments: Vec<_> = preset
        .rules
        .iter()
        .filter_map(|r| r.comment.as_deref())
        .collect();
    let unique: std::collections::HashSet<_> = comments.iter().collect();
    assert_eq!(unique.len(), comments.len());
    assert!(
        comments
            .iter()
            .all(|c| c.starts_with(MANAGED_COMMENT_PREFIX)
                && !c.starts_with(CF_PROXY_COMMENT_PREFIX))
    );
}

/// Deletes match comments by substring, so every managed comment's index
/// segment must be terminated: an unterminated `cf4:1` would also match
/// `cf4:10` and over-delete that range's rule group.
#[test]
fn lockdown_comments_do_not_collide_across_indices() {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    let mut admin = Vec::new();
    for i in 0..12u32 {
        v4.push(format!("10.{i}.0.0/16").parse::<IpNet>().unwrap());
        v6.push(format!("2400:cb00:{i}::/48").parse::<IpNet>().unwrap());
        admin.push(format!("203.0.113.{i}/32").parse::<IpNet>().unwrap());
    }
    let ranges = CloudflareRanges {
        v4,
        v6,
        source: RangeSource::Live,
    };
    let preset = cloudflare_ssh_lockdown(&ranges, &admin).unwrap();

    let comments: Vec<String> = preset
        .rules
        .iter()
        .filter_map(|r| r.comment.clone())
        .collect();
    assert_eq!(comments[0], "toride:cf-ssh:cf4:0:");
    assert_eq!(comments[12], "toride:cf-ssh:cf6:0:");
    assert_eq!(comments[24], "toride:cf-ssh:admin:0:");
    for a in &comments {
        for b in &comments {
            assert!(
                a == b || !b.contains(a.as_str()),
                "{a:?} must not match inside {b:?}"
            );
        }
    }
}

#[test]
fn proxy_preset_pairs_http_and_https_per_range() {
    let ranges = embedded_fallback();
    let preset = cloudflare_proxy(&ranges).unwrap();

    assert_eq!(preset.id, "cloudflare-proxy");
    assert_eq!(preset.rules.len(), ranges.v4.len() * 2);

    let port_80_rules = preset
        .rules
        .iter()
        .filter(|r| matches!(r.to_port, PortSpec::Single(80)))
        .count();
    let port_443_rules = preset
        .rules
        .iter()
        .filter(|r| matches!(r.to_port, PortSpec::Single(443)))
        .count();
    assert_eq!(port_80_rules, ranges.v4.len());
    assert_eq!(port_443_rules, ranges.v4.len());
}

/// Same substring-collision contract as the lockdown comments: with more
/// than ten ranges, an unterminated `http:1` would also match `http:10`.
#[test]
fn proxy_comments_do_not_collide_across_indices() {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for i in 0..12u32 {
        v4.push(format!("10.{i}.0.0/16").parse::<IpNet>().unwrap());
        v6.push(format!("2400:cb00:{i}::/48").parse::<IpNet>().unwrap());
    }
    let ranges = CloudflareRanges {
        v4,
        v6,
        source: RangeSource::Live,
    };
    let preset = cloudflare_proxy(&ranges).unwrap();

    let comments: Vec<String> = preset
        .rules
        .iter()
        .filter_map(|r| r.comment.clone())
        .collect();
    assert_eq!(comments[0], "toride:cf-proxy:http:0:");
    assert_eq!(comments[1], "toride:cf-proxy:https:0:");
    for a in &comments {
        for b in &comments {
            assert!(
                a == b || !b.contains(a.as_str()),
                "{a:?} must not match inside {b:?}"
            );
        }
    }
}

#[test]
fn proxy_preset_includes_v6_ranges_when_present() {
    let ranges = CloudflareRanges {
        v4: vec!["173.245.48.0/20".parse::<IpNet>().unwrap()],
        v6: vec!["2400:cb00::/32".parse::<IpNet>().unwrap()],
        source: RangeSource::Live,
    };
    let preset = cloudflare_proxy(&ranges).unwrap();
    assert_eq!(preset.rules.len(), 4);
    let v6_rules = preset
        .rules
        .iter()
        .filter(|r| matches!(r.from_addr, Address::Net(IpNet::V6(_))))
        .count();
    assert_eq!(v6_rules, 2);
}

#[test]
fn proxy_preset_refuses_empty_ranges() {
    let ranges = CloudflareRanges {
        v4: Vec::new(),
        v6: Vec::new(),
        source: RangeSource::Live,
    };
    let err = cloudflare_proxy(&ranges).unwrap_err();
    assert!(matches!(err, Error::Validation(_)));
}

#[test]
fn cache_round_trip_serves_live_ranges_within_ttl() {
    let dir = tempfile::tempdir().unwrap();
    let ranges = CloudflareRanges {
        v4: vec!["173.245.48.0/20".parse::<IpNet>().unwrap()],
        v6: vec!["2400:cb00::/32".parse::<IpNet>().unwrap()],
        source: RangeSource::Live,
    };
    write_cache(dir.path(), &ranges).unwrap();

    let loaded = load_cached(dir.path(), CACHE_TTL).unwrap();
    assert_eq!(loaded.source, RangeSource::Live);
    assert_eq!(loaded.v4, ranges.v4);
    assert_eq!(loaded.v6, ranges.v6);
}

#[test]
fn cache_zero_ttl_makes_everything_stale() {
    let dir = tempfile::tempdir().unwrap();
    let ranges = CloudflareRanges {
        v4: vec!["173.245.48.0/20".parse::<IpNet>().unwrap()],
        v6: Vec::new(),
        source: RangeSource::Live,
    };
    write_cache(dir.path(), &ranges).unwrap();
    assert!(load_cached(dir.path(), Duration::ZERO).is_none());
}

#[test]
fn cache_without_v4_file_is_a_miss() {
    let dir = tempfile::tempdir().unwrap();
    assert!(load_cached(dir.path(), CACHE_TTL).is_none());
}

#[test]
fn cache_keeps_v4_when_v6_file_is_missing() {
    let dir = tempfile::tempdir().unwrap();
    write_list(dir.path(), CACHE_FILE_V4, &[parse_v4()]).unwrap();

    let loaded = load_cached(dir.path(), CACHE_TTL).unwrap();
    assert_eq!(loaded.v4, vec![parse_v4()]);
    assert_eq!(loaded.v6.len(), 0);
}

#[cfg(feature = "http")]
#[test]
fn fetch_serves_fresh_cache_without_network() {
    let dir = tempfile::tempdir().unwrap();
    let ranges = CloudflareRanges {
        v4: vec!["173.245.48.0/20".parse::<IpNet>().unwrap()],
        v6: Vec::new(),
        source: RangeSource::Live,
    };
    write_cache(dir.path(), &ranges).unwrap();

    let client = reqwest::Client::new();
    let fetched = tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(fetch_cloudflare_ranges(&client, Some(dir.path())));
    assert_eq!(fetched, ranges);
}

/// Concurrent cache writers must not clobber a shared fixed `.part` file:
/// each write uses its own temp name, renames onto the target, and leaves
/// no `.part` behind.
#[test]
fn concurrent_cache_writes_do_not_clobber_each_other() {
    let dir = tempfile::tempdir().unwrap();
    let ranges = CloudflareRanges {
        v4: vec![parse_v4()],
        v6: vec!["2400:cb00::/32".parse::<IpNet>().unwrap()],
        source: RangeSource::Live,
    };
    let mut handles = Vec::new();
    for _ in 0..8 {
        let path = dir.path().to_path_buf();
        let ranges = ranges.clone();
        handles.push(std::thread::spawn(move || {
            write_cache(&path, &ranges).unwrap();
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
    let loaded = load_cached(dir.path(), CACHE_TTL).unwrap();
    assert_eq!(loaded.v4, ranges.v4);
    assert_eq!(loaded.v6, ranges.v6);
    let leftovers: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| {
            std::path::Path::new(name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("part"))
        })
        .collect();
    assert!(
        leftovers.is_empty(),
        "temp files must not be left behind: {leftovers:?}"
    );
}

fn parse_v4() -> IpNet {
    "173.245.48.0/20".parse::<IpNet>().unwrap()
}
