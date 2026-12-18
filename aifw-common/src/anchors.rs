//! pf anchor names AiFw owns (#198).
//!
//! Every engine loads into its own anchor so AiFw never touches the system
//! ruleset outside these hooks; `aifw-setup` writes the matching `anchor`/
//! `nat-anchor`/`rdr-anchor` lines into `pf.conf`, and the API/daemon heal
//! them if missing. Convention: `aifw` for the base filter ruleset,
//! `aifw-<domain>` for everything else. New engines take their anchor from
//! here (constructor default) and expose `with_anchor()` only for tests.

/// Base filter ruleset (`RuleEngine`); traffic-shaping queues attach here too.
pub const FILTER: &str = "aifw";
/// NAT / rdr / binat / `af-to` rules (`NatEngine`).
pub const NAT: &str = "aifw-nat";
/// WireGuard / IPsec pass rules (`VpnEngine`).
pub const VPN: &str = "aifw-vpn";
/// Geo-IP block / allow-list rules (`GeoIpEngine`); tables live at root.
pub const GEOIP: &str = "aifw-geoip";
/// CARP / pfsync pass rules (`ClusterEngine`).
pub const HA: &str = "aifw-ha";
/// TLS inspection redirect rules (`TlsEngine`).
pub const TLS: &str = "aifw-tls";
/// Multi-WAN policy-based routing (`PolicyEngine`).
pub const PBR: &str = "aifw-pbr";
/// Multi-WAN reply-to rules (`PolicyEngine`).
pub const MWAN_REPLY: &str = "aifw-mwan-reply";
/// Multi-WAN leak-detection block rules (`LeakEngine`).
pub const MWAN_LEAK: &str = "aifw-mwan-leak";
/// `block`/`match` rules contributed by plugins (`aifw_plugins::rules`).
pub const PLUGINS: &str = "aifw-plugins";
/// Suffix appended to the filter anchor for connection rate-limit rules
/// (`ShapingEngine`): `aifw-ratelimit`.
pub const RATELIMIT_SUFFIX: &str = "-ratelimit";
/// Connection rate-limit rules under the default filter anchor.
pub const RATELIMIT: &str = "aifw-ratelimit";

/// Filter-class anchors `pf.conf` must hook (`anchor "…"`), in evaluation
/// order. AiFw anchors decide packets with `quick` rules, and the base
/// ruleset (`FILTER`) ends in a catch-all `block … quick`, so **an anchor
/// hooked after `FILTER` only ever sees what `FILTER` let fall through —
/// in practice nothing** (#735). Anchors that exist to *block* must
/// therefore come before every anchor holding `pass quick` rules:
///
/// 1. `PLUGINS` — threat-feed and plugin drops.
/// 2. `GEOIP` — country blocks / allow-list (block-only rules).
/// 3. `RATELIMIT` — legacy and kept empty: rate limits now load inside
///    `FILTER` (#736), where their overload tables and blocks lead the
///    anchor and each limit rides on the pass rules it covers.
/// 4. `HA` — CARP / pfsync passes (narrow, protocol-specific), ahead of
///    `FILTER`'s catch-all block so cluster traffic on an interface without
///    a matching filter rule isn't dropped (#737).
/// 5. Multi-WAN (`PBR`, `MWAN_LEAK`, `MWAN_REPLY`) — route-to / reply-to
///    decisions, made with `pass quick`, before general filtering.
/// 6. `FILTER`, then the per-domain anchors.
///
/// `NAT` additionally needs `nat-anchor`/`rdr-anchor` hooks. `aifw-setup`
/// writes this list; the API heals missing hooks and reorders existing
/// ones from it (`aifw-api/src/pf_conf_patch.rs`).
pub const FILTER_HOOKS: &[&str] = &[
    PLUGINS, GEOIP, RATELIMIT, HA, PBR, MWAN_LEAK, MWAN_REPLY, FILTER, NAT, VPN, TLS,
];

/// Root-ruleset blocks for the brute-force and AI-response tables. Placed
/// right after the [`OVERLOAD_BLOCKS_AFTER`] hook: after the HA passes (a
/// false positive must not cut CARP/pfsync between peers) and ahead of
/// multi-WAN and the filter, whose `quick` rules would otherwise decide
/// every packet first (before #736 these sat after every anchor and never
/// matched).
pub const ROOT_OVERLOAD_BLOCKS: &[&str] = &[
    "block in quick from <bruteforce>",
    "block in quick from <ai_blocked>",
];

/// The filter hook the root overload blocks follow (see
/// [`ROOT_OVERLOAD_BLOCKS`]).
pub const OVERLOAD_BLOCKS_AFTER: &str = HA;

/// Rate-limit anchor derived from a filter anchor.
pub fn ratelimit_anchor(filter_anchor: &str) -> String {
    format!("{filter_anchor}{RATELIMIT_SUFFIX}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn convention_holds() {
        assert_eq!(FILTER, "aifw");
        for a in FILTER_HOOKS {
            assert!(
                *a == FILTER || a.starts_with("aifw-"),
                "{a} breaks the aifw-<domain> convention"
            );
        }
        assert_eq!(ratelimit_anchor(FILTER), RATELIMIT);
        let mut all: Vec<&str> = FILTER_HOOKS.to_vec();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), FILTER_HOOKS.len(), "duplicate anchor names");
    }

    /// #735: block-only anchors must be evaluated before any anchor whose
    /// `pass quick` rules would decide the packet first.
    #[test]
    fn blocking_anchors_precede_pass_quick_anchors() {
        let pos = |a: &str| {
            FILTER_HOOKS
                .iter()
                .position(|h| *h == a)
                .unwrap_or_else(|| panic!("{a} missing from FILTER_HOOKS"))
        };
        assert_eq!(pos(PLUGINS), 0, "plugin drops must run first");
        for pass_quick in [PBR, MWAN_LEAK, MWAN_REPLY, FILTER, NAT, VPN, TLS, HA] {
            assert!(
                pos(GEOIP) < pos(pass_quick),
                "{GEOIP} must be hooked before {pass_quick}"
            );
        }
    }

    /// #737: CARP / pfsync passes must be seen before `FILTER`'s catch-all
    /// `block … quick`; #736: the legacy rate-limit anchor sits with the
    /// block-only anchors, never behind `FILTER`.
    #[test]
    fn ha_and_ratelimit_precede_filter() {
        let pos = |a: &str| FILTER_HOOKS.iter().position(|h| *h == a).unwrap();
        assert!(pos(HA) < pos(FILTER), "{HA} must be hooked before {FILTER}");
        assert!(pos(RATELIMIT) < pos(FILTER));
        assert!(pos(GEOIP) < pos(HA), "geo-IP drops still apply first");
    }
}
