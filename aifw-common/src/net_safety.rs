//! SSRF guards for outbound HTTP from the daemon.
//!
//! Several classes of outbound request are operator-configurable and therefore
//! reachable by anyone with admin API access: DDNS IP-echo URLs, ACME export
//! webhooks, IDS ruleset feeds, alias URL-tables, and DNS blocklists. Without
//! these checks, a compromised admin account can steer the daemon at
//! 127.0.0.1, RFC1918, cloud metadata endpoints, or `file://` local paths.
//!
//! DNS rebinding: [`validate_outbound_url`] alone is a pre-flight — the HTTP
//! client re-resolves at connect time, so a rebinding resolver can hand it a
//! different (internal) address. Callers that need full protection use
//! [`resolve_outbound_url`] and pin the client to the checked addresses
//! (`reqwest::ClientBuilder::resolve_to_addrs`), and disable redirects so a
//! public endpoint can't bounce the request somewhere internal.
//!
//! Usage: call [`validate_outbound_url`] (or [`resolve_outbound_url`] to pin)
//! before constructing the request.

use std::net::{IpAddr, SocketAddr};

/// A URL that passed the SSRF checks, plus the exact addresses that were
/// checked. Pin the HTTP client to `addrs` for `host` so the connection
/// can't land anywhere else.
#[derive(Debug, Clone)]
pub struct CheckedTarget {
    /// Host exactly as it appears in the URL (IPv6 literals keep brackets).
    pub host: String,
    /// Every address the host resolved to; all passed the public-IP check.
    pub addrs: Vec<SocketAddr>,
}

/// Validate that `url_str` is safe to send an outbound HTTPS request to.
///
/// Enforced:
/// - scheme must be `https`
/// - host must resolve to one or more globally-routable addresses
/// - loopback, private (RFC1918), link-local, CGNAT, ULA, multicast,
///   reserved, unspecified, and IPv4-mapped-private addresses are refused
pub async fn validate_outbound_url(url_str: &str) -> Result<(), String> {
    resolve_outbound_url(url_str).await.map(|_| ())
}

/// Same checks as [`validate_outbound_url`], returning the checked addresses
/// so the caller can pin its connection to them.
pub async fn resolve_outbound_url(url_str: &str) -> Result<CheckedTarget, String> {
    let url = url::Url::parse(url_str).map_err(|e| format!("invalid URL: {e}"))?;
    if url.scheme() != "https" {
        return Err(format!(
            "only https:// URLs are allowed (got {})",
            url.scheme()
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| "URL has no host".to_string())?;
    let port = url.port_or_known_default().unwrap_or(443);

    // `host_str` keeps the brackets on IPv6 literals.
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        ensure_public(ip)?;
        return Ok(CheckedTarget {
            host: host.to_string(),
            addrs: vec![SocketAddr::new(ip, port)],
        });
    }

    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("DNS lookup {host}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("{host} did not resolve"));
    }
    for sa in &addrs {
        ensure_public(sa.ip())?;
    }
    Ok(CheckedTarget {
        host: host.to_string(),
        addrs,
    })
}

/// True if `ip` is a globally routable address (the inverse of the
/// SSRF block list used by [`validate_outbound_url`]).
pub fn is_public(ip: IpAddr) -> bool {
    !is_blocked(ip)
}

/// Non-public IPv4 space: unspecified, RFC1918, CGNAT, loopback,
/// link-local, IETF protocol assignments, documentation, benchmarking,
/// multicast, reserved + broadcast.
const NON_PUBLIC_V4: &[([u8; 4], u8)] = &[
    ([0, 0, 0, 0], 8),
    ([10, 0, 0, 0], 8),
    ([100, 64, 0, 0], 10),
    ([127, 0, 0, 0], 8),
    ([169, 254, 0, 0], 16),
    ([172, 16, 0, 0], 12),
    ([192, 0, 0, 0], 24),
    ([192, 0, 2, 0], 24),
    ([192, 168, 0, 0], 16),
    ([198, 18, 0, 0], 15),
    ([198, 51, 100, 0], 24),
    ([203, 0, 113, 0], 24),
    ([224, 0, 0, 0], 4),
    ([240, 0, 0, 0], 4),
];

/// Non-public IPv6 space: unspecified, loopback, IPv4-mapped, NAT64,
/// discard, Teredo and 6to4 (both embed an IPv4 address, so they can reach
/// private v4 space), documentation, ULA, link-local, multicast.
const NON_PUBLIC_V6: &[([u16; 8], u8)] = &[
    ([0, 0, 0, 0, 0, 0, 0, 0], 128),
    ([0, 0, 0, 0, 0, 0, 0, 1], 128),
    ([0, 0, 0, 0, 0, 0xffff, 0, 0], 96),
    ([0x64, 0xff9b, 0, 0, 0, 0, 0, 0], 96),
    ([0x100, 0, 0, 0, 0, 0, 0, 0], 64),
    ([0x2001, 0, 0, 0, 0, 0, 0, 0], 32),
    ([0x2002, 0, 0, 0, 0, 0, 0, 0], 16),
    ([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], 32),
    ([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7),
    ([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10),
    ([0xff00, 0, 0, 0, 0, 0, 0, 0], 8),
];

/// `(first, last)` address of `ip/len` as integers (IPv4 widened to u128).
pub fn prefix_range(ip: IpAddr, len: u8) -> (u128, u128) {
    let (bits, value) = match ip {
        IpAddr::V4(v4) => (32u32, u128::from(u32::from(v4))),
        IpAddr::V6(v6) => (128u32, u128::from(v6)),
    };
    let len = u32::from(len).min(bits);
    let host_bits = bits - len;
    let host_mask: u128 = if host_bits == 0 {
        0
    } else if host_bits == 128 {
        u128::MAX
    } else {
        (1u128 << host_bits) - 1
    };
    let first = value & !host_mask;
    (first, first | host_mask)
}

/// True if no address in `ip/len` falls in non-public space — i.e. the
/// whole prefix is globally routable. Used to keep third-party blocklists
/// from black-holing LAN, loopback or bogon ranges.
pub fn is_public_prefix(ip: IpAddr, len: u8) -> bool {
    let (first, last) = prefix_range(ip, len);
    let overlaps = |r: (u128, u128)| first <= r.1 && r.0 <= last;
    match ip {
        IpAddr::V4(_) => !NON_PUBLIC_V4
            .iter()
            .any(|(o, l)| overlaps(prefix_range(IpAddr::from(*o), *l))),
        IpAddr::V6(_) => !NON_PUBLIC_V6
            .iter()
            .any(|(s, l)| overlaps(prefix_range(IpAddr::V6(std::net::Ipv6Addr::from(*s)), *l))),
    }
}

fn ensure_public(ip: IpAddr) -> Result<(), String> {
    if is_blocked(ip) {
        Err(format!("blocked: {ip} is not a public address"))
    } else {
        Ok(())
    }
}

/// One source of truth with [`is_public_prefix`] (#776 review: the two used
/// to be separate lists and drifted — NAT64, discard, 192.0.0.0/24 and most
/// of 0.0.0.0/8 slipped through here). IPv4-compatible / -mapped IPv6
/// addresses fold back to the IPv4 check.
fn is_blocked(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4() {
                // `::` and `::1` are "IPv4-compatible" to std; keep them v6.
                if !v6.is_unspecified() && !v6.is_loopback() {
                    return is_blocked(IpAddr::V4(v4));
                }
            }
            !is_public_prefix(ip, 128)
        }
        IpAddr::V4(_) => !is_public_prefix(ip, 32),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn public_prefix_rejects_any_overlap_with_private_space() {
        let p = |s: &str, l: u8| is_public_prefix(s.parse().unwrap(), l);
        assert!(p("1.10.16.0", 20));
        assert!(p("8.8.8.8", 32));
        assert!(!p("10.1.0.0", 16));
        assert!(!p("0.0.0.0", 8));
        // 100.0.0.0/8 is mostly public but contains CGNAT 100.64/10.
        assert!(!p("100.0.0.0", 8));
        assert!(!p("192.168.1.7", 32));
        assert!(p("2a00:1450::", 32));
        assert!(!p("fd00::", 8));
        assert!(!p("2001:db8::1", 128));
        assert!(!p("::ffff:10.0.0.1", 128));
    }

    #[test]
    fn blocks_the_ranges_that_used_to_slip_through() {
        for a in [
            "0.1.2.3",
            "192.0.0.8",
            "64:ff9b::a00:1",
            "100::1",
            "2002:a00:1::1",
            "2001:0:4136:e378::1",
            "::ffff:192.168.1.1",
            "::",
            "::1",
        ] {
            assert!(is_blocked(a.parse().unwrap()), "{a} must be blocked");
        }
        for a in [
            "1.1.1.1",
            "8.8.4.4",
            "2606:4700:4700::1111",
            "2a00:1450:4001::1",
        ] {
            assert!(!is_blocked(a.parse().unwrap()), "{a} must be allowed");
        }
    }

    #[test]
    fn prefix_range_masks_host_bits() {
        let (a, b) = prefix_range("10.1.2.3".parse().unwrap(), 24);
        assert_eq!(a, u128::from(u32::from(Ipv4Addr::new(10, 1, 2, 0))));
        assert_eq!(b, u128::from(u32::from(Ipv4Addr::new(10, 1, 2, 255))));
        let (a, b) = prefix_range("::".parse().unwrap(), 0);
        assert_eq!((a, b), (0, u128::MAX));
    }

    #[test]
    fn blocks_loopback_v4() {
        assert!(is_blocked(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
    }

    #[test]
    fn blocks_rfc1918() {
        for ip in [
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(192, 168, 1, 1),
        ] {
            assert!(is_blocked(IpAddr::V4(ip)), "should block {ip}");
        }
    }

    #[test]
    fn blocks_link_local_v4() {
        assert!(is_blocked(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
    }

    #[test]
    fn blocks_cgnat() {
        assert!(is_blocked(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(is_blocked(IpAddr::V4(Ipv4Addr::new(100, 127, 255, 255))));
        assert!(!is_blocked(IpAddr::V4(Ipv4Addr::new(100, 63, 255, 255))));
        assert!(!is_blocked(IpAddr::V4(Ipv4Addr::new(100, 128, 0, 1))));
    }

    #[test]
    fn blocks_ipv6_loopback_and_ula() {
        assert!(is_blocked(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(is_blocked(IpAddr::V6("fc00::1".parse().unwrap())));
        assert!(is_blocked(IpAddr::V6("fd12:3456::1".parse().unwrap())));
    }

    #[test]
    fn blocks_link_local_v6() {
        assert!(is_blocked(IpAddr::V6("fe80::1".parse().unwrap())));
    }

    #[test]
    fn blocks_ipv4_mapped_rfc1918() {
        let v6: Ipv6Addr = "::ffff:10.0.0.1".parse().unwrap();
        assert!(is_blocked(IpAddr::V6(v6)));
    }

    #[test]
    fn allows_public_v4() {
        assert!(!is_blocked(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
        assert!(!is_blocked(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    }

    #[test]
    fn allows_public_v6() {
        assert!(!is_blocked(IpAddr::V6(
            "2606:4700:4700::1111".parse().unwrap()
        )));
    }

    #[tokio::test]
    async fn rejects_http_scheme() {
        let err = validate_outbound_url("http://example.com/")
            .await
            .unwrap_err();
        assert!(err.contains("https"));
    }

    #[tokio::test]
    async fn rejects_file_scheme() {
        let err = validate_outbound_url("file:///etc/passwd")
            .await
            .unwrap_err();
        assert!(err.contains("https"));
    }

    #[tokio::test]
    async fn rejects_literal_loopback() {
        let err = validate_outbound_url("https://127.0.0.1/")
            .await
            .unwrap_err();
        assert!(err.contains("not a public"));
    }

    #[tokio::test]
    async fn rejects_bracketed_v6_loopback() {
        let err = resolve_outbound_url("https://[::1]:8443/")
            .await
            .unwrap_err();
        assert!(err.contains("not a public"));
    }

    #[tokio::test]
    async fn literal_ip_target_is_pinned_to_itself() {
        let t = resolve_outbound_url("https://1.1.1.1/").await.unwrap();
        assert_eq!(t.host, "1.1.1.1");
        assert_eq!(t.addrs, vec!["1.1.1.1:443".parse().unwrap()]);
    }

    #[tokio::test]
    async fn rejects_literal_metadata_ip() {
        let err = validate_outbound_url("https://169.254.169.254/latest/meta-data/")
            .await
            .unwrap_err();
        assert!(err.contains("not a public"));
    }
}
