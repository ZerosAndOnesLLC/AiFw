//! Geo-IP policy compiler (#735): turns the stored per-country rules into
//! at most three merged pf tables and three block rules.
//!
//! Why merged tables: pf evaluates the ruleset for every packet that
//! doesn't match a state, so with one table and rule per country a SYN
//! flood costs one table lookup per blocked country per packet. Merging
//! the countries into one aggregated table per direction makes it a single
//! radix lookup however many countries are listed, and aggregating the
//! union shrinks the tables (pf's `table-entries` limit is shared with the
//! threat feeds).
//!
//! Geo-IP only ever *blocks*. The anchor is evaluated ahead of the filter
//! rules, so a `pass` here would bypass them; "allow" means an allow-list:
//! inbound WAN traffic from outside the allowed countries is dropped and
//! the rest continues to the filter rules.
//!
//! The tables live at root and the anchor only references them: a `table`
//! line inside the anchor would shadow them with an empty copy (#704).

use crate::geoip::{
    CountryCode, GeoIpAction, GeoIpDirection, GeoIpRule, GeoIpRuleStatus, aggregate_cidrs,
};
use serde::Serialize;
use std::net::IpAddr;

/// Countries blocked inbound.
pub const TABLE_BLOCK_IN: &str = "aifw_geoip_block_in";
/// Countries blocked outbound.
pub const TABLE_BLOCK_OUT: &str = "aifw_geoip_block_out";
/// Allow-listed countries plus [`BYPASS_RANGES`] and the WAN subnets.
pub const TABLE_ALLOW_IN: &str = "aifw_geoip_allow_in";
/// Every table the policy can fill, for flushing / status.
pub const TABLES: [&str; 3] = [TABLE_BLOCK_IN, TABLE_BLOCK_OUT, TABLE_ALLOW_IN];

/// Label on the inbound block rule.
pub const LABEL_BLOCK_IN: &str = "geoip-block-in";
/// Label on the allow-list rule.
pub const LABEL_ALLOWLIST: &str = "geoip-allowlist";
/// Label on the outbound block rule.
pub const LABEL_BLOCK_OUT: &str = "geoip-block-out";
/// Every rule label the policy can emit.
pub const RULE_LABELS: &[&str] = &[LABEL_BLOCK_IN, LABEL_ALLOWLIST, LABEL_BLOCK_OUT];

/// Ranges that are never geo-located and must never be cut off by
/// allow-list mode: private, CGNAT, loopback, link-local, multicast and
/// their IPv6 counterparts. Upstream modems, ISP gateways on CGNAT, DHCP
/// and CARP peers live here.
pub const BYPASS_RANGES: &[(&str, u8)] = &[
    ("10.0.0.0", 8),
    ("100.64.0.0", 10),
    ("127.0.0.0", 8),
    ("169.254.0.0", 16),
    ("172.16.0.0", 12),
    ("192.168.0.0", 16),
    ("224.0.0.0", 4),
    ("::1", 128),
    ("fc00::", 7),
    ("fe80::", 10),
    ("ff00::", 8),
];

/// Enforcement mode the stored rules add up to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GeoIpMode {
    /// No active rules
    Off,
    /// Only block rules
    Blocklist,
    /// Only allow rules
    Allowlist,
    /// Allow-list plus explicit blocks (blocks also cover outbound)
    Both,
}

/// The compiled policy: aggregated table contents and the WAN interfaces
/// the rules bind to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GeoIpPlan {
    /// Contents of [`TABLE_BLOCK_IN`]
    pub block_in: Vec<(IpAddr, u8)>,
    /// Contents of [`TABLE_BLOCK_OUT`]
    pub block_out: Vec<(IpAddr, u8)>,
    /// Contents of [`TABLE_ALLOW_IN`]; `None` when no allow rule is active
    /// (allow-list mode off). Never `Some(empty)`: bypass ranges are always
    /// included.
    pub allow_in: Option<Vec<(IpAddr, u8)>>,
    /// Interfaces the rules are bound to; empty = all interfaces
    pub wan_ifaces: Vec<String>,
    /// Active rules whose country has no networks in the loaded database
    pub empty_countries: Vec<CountryCode>,
    /// Why allow-list rules exist but allow-list mode is not enforced, if
    /// so. Enforcing it then would cut off far more than intended, so the
    /// policy fails open for the allow-list (blocks still apply).
    pub allowlist_suspended: Option<String>,
}

impl GeoIpPlan {
    /// Which enforcement mode the plan is in.
    pub fn mode(&self) -> GeoIpMode {
        let blocks = !self.block_in.is_empty() || !self.block_out.is_empty();
        match (blocks, self.allow_in.is_some()) {
            (false, false) => GeoIpMode::Off,
            (true, false) => GeoIpMode::Blocklist,
            (false, true) => GeoIpMode::Allowlist,
            (true, true) => GeoIpMode::Both,
        }
    }

    /// Table name → contents for every table. Unused tables are empty, so
    /// filling all of them also clears what a previous plan left behind.
    pub fn tables(&self) -> [(&'static str, &[(IpAddr, u8)]); 3] {
        [
            (TABLE_BLOCK_IN, &self.block_in),
            (TABLE_BLOCK_OUT, &self.block_out),
            (TABLE_ALLOW_IN, self.allow_in.as_deref().unwrap_or(&[])),
        ]
    }

    /// Total table entries the plan loads.
    pub fn entry_count(&self) -> usize {
        self.tables().iter().map(|(_, t)| t.len()).sum()
    }

    /// The anchor's rules, in evaluation order. A rule is only emitted when
    /// its table has content, so an empty policy is an empty anchor.
    pub fn pf_rules(&self) -> Vec<String> {
        let on = match self.wan_ifaces.as_slice() {
            [] => String::new(),
            [one] => format!(" on {one}"),
            many => format!(" on {{ {} }}", many.join(" ")),
        };
        let mut rules = Vec::new();
        if !self.block_in.is_empty() {
            rules.push(format!(
                "block drop in quick{on} from <{TABLE_BLOCK_IN}> label \"{LABEL_BLOCK_IN}\""
            ));
        }
        if self.allow_in.is_some() {
            rules.push(format!(
                "block drop in quick{on} from ! <{TABLE_ALLOW_IN}> label \"{LABEL_ALLOWLIST}\""
            ));
        }
        if !self.block_out.is_empty() {
            // `return` so LAN clients fail fast instead of timing out.
            rules.push(format!(
                "block return out quick{on} to <{TABLE_BLOCK_OUT}> label \"{LABEL_BLOCK_OUT}\""
            ));
        }
        rules
    }
}

/// Bypass ranges as `(addr, prefix)` pairs.
pub fn bypass_ranges() -> Vec<(IpAddr, u8)> {
    BYPASS_RANGES
        .iter()
        .map(|(ip, prefix)| {
            (
                ip.parse()
                    .expect("BYPASS_RANGES holds literal, valid addresses"),
                *prefix,
            )
        })
        .collect()
}

/// Compile `rules` into a plan. `cidrs` returns a country's networks from
/// the loaded database; `wan_subnets` are added to the allow-list so the
/// WAN's own neighbours (ISP gateway, upstream router) stay reachable.
/// Disabled rules are ignored. Validation of rule combinations lives in
/// the engine; if a country is both allowed and blocked here, the block
/// wins (its rule is evaluated first).
pub fn compile_policy<'a>(
    rules: &[GeoIpRule],
    cidrs: impl Fn(&CountryCode) -> Option<&'a [(IpAddr, u8)]>,
    wan_ifaces: &[String],
    wan_subnets: &[(IpAddr, u8)],
) -> GeoIpPlan {
    let mut block_in = Vec::new();
    let mut block_out = Vec::new();
    let mut allow_in: Option<Vec<(IpAddr, u8)>> = None;
    let mut empty_countries = Vec::new();

    for rule in rules.iter().filter(|r| r.status == GeoIpRuleStatus::Active) {
        let nets = cidrs(&rule.country).unwrap_or(&[]);
        if nets.is_empty() && !empty_countries.contains(&rule.country) {
            empty_countries.push(rule.country.clone());
        }
        match rule.action {
            GeoIpAction::Block => {
                if rule.direction.inbound() {
                    block_in.extend_from_slice(nets);
                }
                if rule.direction.outbound() {
                    block_out.extend_from_slice(nets);
                }
            }
            // Allow-list entries are inbound only; the engine rejects
            // anything else, a restored snapshot is treated the same way.
            GeoIpAction::Allow => allow_in
                .get_or_insert_with(Vec::new)
                .extend_from_slice(nets),
        }
    }

    // Allow-list mode drops everything not listed, so it is only enforced
    // when the list is trustworthy: every allowed country has networks in
    // the loaded database (a missing database or an unknown code would
    // otherwise blackhole the whole WAN, operator included) and the WAN is
    // known (otherwise LAN/VPN hosts with public addresses would be cut).
    let allowed: Vec<&CountryCode> = rules
        .iter()
        .filter(|r| r.status == GeoIpRuleStatus::Active && r.action == GeoIpAction::Allow)
        .map(|r| &r.country)
        .collect();
    let missing: Vec<String> = allowed
        .iter()
        .filter(|cc| empty_countries.contains(cc))
        .map(|cc| cc.0.clone())
        .collect();
    let allowlist_suspended = if allow_in.is_none() {
        None
    } else if !missing.is_empty() {
        Some(format!(
            "allow-list not enforced: no networks in the database for {} (load the GeoLite2 database or fix the code)",
            missing.join(", ")
        ))
    } else if wan_ifaces.is_empty() {
        Some(
            "allow-list not enforced: no interface has the WAN role, and applying it on every interface would cut off LAN and VPN hosts"
                .to_string(),
        )
    } else {
        None
    };
    let allow_in = if allowlist_suspended.is_some() {
        None
    } else {
        allow_in.map(|mut allow| {
            allow.extend(bypass_ranges());
            allow.extend_from_slice(wan_subnets);
            aggregate_cidrs(allow)
        })
    };

    GeoIpPlan {
        block_in: aggregate_cidrs(block_in),
        block_out: aggregate_cidrs(block_out),
        allow_in,
        wan_ifaces: wan_ifaces.to_vec(),
        empty_countries,
        allowlist_suspended,
    }
}

/// Direction-normalised view used by the engine's write validation: an
/// allow rule must be inbound.
pub fn direction_allowed(action: GeoIpAction, direction: GeoIpDirection) -> bool {
    action == GeoIpAction::Block || direction == GeoIpDirection::In
}

// ============================================================
// Membership and verdicts
// ============================================================

/// Sorted, non-overlapping inclusive address ranges for O(log n)
/// membership tests against a compiled table (state sweeps, the lockout
/// guard, `/geoip/check`).
#[derive(Debug, Clone, Default)]
pub struct CidrSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl CidrSet {
    /// Build from CIDRs (any order, overlaps allowed).
    pub fn new(cidrs: &[(IpAddr, u8)]) -> Self {
        let mut set = CidrSet::default();
        for (ip, prefix) in aggregate_cidrs(cidrs.to_vec()) {
            match ip {
                IpAddr::V4(a) => {
                    let host = 32 - u32::from(prefix);
                    let m = if host == 32 {
                        u32::MAX
                    } else {
                        (1u32 << host) - 1
                    };
                    let s = u32::from(a);
                    set.v4.push((s, s | m));
                }
                IpAddr::V6(a) => {
                    let host = 128 - u32::from(prefix);
                    let m = if host == 128 {
                        u128::MAX
                    } else {
                        (1u128 << host) - 1
                    };
                    let s = u128::from(a);
                    set.v6.push((s, s | m));
                }
            }
        }
        set
    }

    /// Whether `ip` falls inside the set. IPv4-mapped IPv6 addresses are
    /// matched as IPv4.
    pub fn contains(&self, ip: IpAddr) -> bool {
        fn hit<T: Ord + Copy>(ranges: &[(T, T)], x: T) -> bool {
            let i = ranges.partition_point(|(s, _)| *s <= x);
            i > 0 && x <= ranges[i - 1].1
        }
        match ip {
            IpAddr::V4(a) => hit(&self.v4, u32::from(a)),
            IpAddr::V6(a) => match a.to_ipv4_mapped() {
                Some(v4) => hit(&self.v4, u32::from(v4)),
                None => hit(&self.v6, u128::from(a)),
            },
        }
    }

    /// No addresses at all.
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }
}

/// What the compiled policy does to one address arriving on / leaving via
/// the WAN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct GeoIpVerdict {
    /// New inbound connections from the address are dropped
    pub blocked_in: bool,
    /// The address is in the inbound block table
    pub in_blocklist: bool,
    /// Allow-list mode is on and the address is not on it
    pub outside_allowlist: bool,
    /// New outbound connections to the address are refused
    pub blocked_out: bool,
}

/// Membership sets for a plan, built once and queried many times.
#[derive(Debug, Clone, Default)]
pub struct PlanMatcher {
    block_in: CidrSet,
    block_out: CidrSet,
    allow_in: Option<CidrSet>,
}

impl PlanMatcher {
    /// Index `plan`'s tables.
    pub fn new(plan: &GeoIpPlan) -> Self {
        Self {
            block_in: CidrSet::new(&plan.block_in),
            block_out: CidrSet::new(&plan.block_out),
            allow_in: plan.allow_in.as_deref().map(CidrSet::new),
        }
    }

    /// The policy's verdict for `ip`.
    pub fn verdict(&self, ip: IpAddr) -> GeoIpVerdict {
        let in_blocklist = self.block_in.contains(ip);
        let outside_allowlist = self.allow_in.as_ref().is_some_and(|a| !a.contains(ip));
        GeoIpVerdict {
            blocked_in: in_blocklist || outside_allowlist,
            in_blocklist,
            outside_allowlist,
            blocked_out: self.block_out.contains(ip),
        }
    }
}

// ============================================================
// Capacity
// ============================================================

/// pf's stock `table-entries` limit.
pub const PF_DEFAULT_TABLE_ENTRIES: u64 = 200_000;
/// Headroom kept for every other table (threat feeds cap themselves at
/// 190k, aliases, overload tables) on top of what geo-IP loads.
pub const TABLE_ENTRIES_RESERVE: u64 = 200_000;
/// Rough kernel cost of one pf table entry (`pfr_kentry` + radix nodes),
/// used for the memory ceiling.
pub const TABLE_ENTRY_BYTES: u64 = 256;
/// Geo-IP tables may use at most 1/`MEMORY_FRACTION` of physical memory.
pub const MEMORY_FRACTION: u64 = 8;

/// The `table-entries` limit pf needs so `geoip_entries` fit next to every
/// other table: never below pf's default, rounded up to 50k so small rule
/// edits don't reload pf.conf each time.
pub fn required_table_entries(geoip_entries: u64) -> u64 {
    let need = geoip_entries + TABLE_ENTRIES_RESERVE;
    need.max(PF_DEFAULT_TABLE_ENTRIES).div_ceil(50_000) * 50_000
}

/// Refuse a policy whose tables would take more than
/// 1/[`MEMORY_FRACTION`] of physical memory (`physmem` bytes; `None` =
/// unknown, no check). The error names the cost so the operator can trim
/// the list.
pub fn check_memory(geoip_entries: u64, physmem: Option<u64>) -> crate::Result<()> {
    let Some(physmem) = physmem else {
        return Ok(());
    };
    let cost = geoip_entries * TABLE_ENTRY_BYTES;
    let ceiling = physmem / MEMORY_FRACTION;
    if cost > ceiling {
        return Err(crate::AifwError::Validation(format!(
            "geo-ip policy needs {geoip_entries} pf table entries (~{} MiB of kernel memory), \
             over the {} MiB allowed on this box ({}% of RAM); allow or block fewer countries",
            cost >> 20,
            ceiling >> 20,
            100 / MEMORY_FRACTION
        )));
    }
    Ok(())
}
