use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use uuid::Uuid;

/// ISO 3166-1 alpha-2 country code
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct CountryCode(pub String);

impl CountryCode {
    /// Validate and normalize a country code (trimmed, uppercased).
    /// Fails with `Validation` unless it is exactly 2 ASCII letters.
    pub fn new(code: &str) -> crate::Result<Self> {
        let code = code.trim().to_uppercase();
        if code.len() != 2 || !code.chars().all(|c| c.is_ascii_alphabetic()) {
            return Err(crate::AifwError::Validation(format!(
                "invalid country code: {code} (must be 2 letter ISO 3166-1 alpha-2)"
            )));
        }
        Ok(CountryCode(code))
    }
}

impl std::fmt::Display for CountryCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Action for geo-IP rules. Geo-IP never passes traffic itself: it runs
/// ahead of the filter rules (#735), so a pass would bypass them.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum GeoIpAction {
    /// Put the country on the inbound allow-list: once any allow rule is
    /// active, inbound WAN traffic from every *other* country is dropped.
    /// Traffic from allowed countries still goes through the filter rules.
    Allow,
    /// Drop traffic from (and optionally to) the country
    Block,
}

impl std::fmt::Display for GeoIpAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GeoIpAction::Allow => write!(f, "allow"),
            GeoIpAction::Block => write!(f, "block"),
        }
    }
}

impl GeoIpAction {
    /// Parse from a case-insensitive string ("allow"/"pass", "block"/"deny").
    /// Fails with `Validation` on anything else.
    pub fn parse(s: &str) -> crate::Result<Self> {
        match s.to_lowercase().as_str() {
            "allow" | "pass" => Ok(GeoIpAction::Allow),
            "block" | "deny" => Ok(GeoIpAction::Block),
            _ => Err(crate::AifwError::Validation(format!(
                "unknown geo-ip action: {s}"
            ))),
        }
    }
}

/// Which traffic a geo-IP *block* rule applies to, as seen from the WAN.
/// Allow-list rules are always [`GeoIpDirection::In`].
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum GeoIpDirection {
    /// Connections arriving from the country (default)
    #[default]
    In,
    /// Connections to the country (LAN clients and the firewall itself)
    Out,
    /// Both directions
    Both,
}

impl std::fmt::Display for GeoIpDirection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            GeoIpDirection::In => "in",
            GeoIpDirection::Out => "out",
            GeoIpDirection::Both => "both",
        })
    }
}

impl GeoIpDirection {
    /// Parse "in" / "out" / "both" (case-insensitive; "inbound",
    /// "outbound" accepted). Fails with `Validation` on anything else.
    pub fn parse(s: &str) -> crate::Result<Self> {
        match s.trim().to_lowercase().as_str() {
            "in" | "inbound" => Ok(GeoIpDirection::In),
            "out" | "outbound" => Ok(GeoIpDirection::Out),
            "both" => Ok(GeoIpDirection::Both),
            _ => Err(crate::AifwError::Validation(format!(
                "unknown geo-ip direction: {s} (expected in, out or both)"
            ))),
        }
    }

    /// Applies to inbound connections
    pub fn inbound(self) -> bool {
        matches!(self, GeoIpDirection::In | GeoIpDirection::Both)
    }

    /// Applies to outbound connections
    pub fn outbound(self) -> bool {
        matches!(self, GeoIpDirection::Out | GeoIpDirection::Both)
    }
}

/// A geo-IP filtering rule
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoIpRule {
    /// Unique rule ID
    pub id: Uuid,
    /// Country whose networks this rule applies to
    pub country: CountryCode,
    /// Block the country, or add it to the inbound allow-list
    pub action: GeoIpAction,
    /// Traffic a block applies to; allow-list rules are always inbound.
    /// Absent in snapshots written before #735, which only blocked inbound.
    #[serde(default)]
    pub direction: GeoIpDirection,
    /// Optional operator note. Countries share merged pf tables and rules,
    /// so it is not rendered into pf.
    pub label: Option<String>,
    /// Whether the rule is active or disabled
    pub status: GeoIpRuleStatus,
    /// Creation timestamp (UTC)
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp (UTC)
    pub updated_at: DateTime<Utc>,
}

/// Enabled/disabled state of a geo-IP rule
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum GeoIpRuleStatus {
    /// Rule is enforced in pf
    Active,
    /// Rule is stored but not pushed to pf
    Disabled,
}

impl GeoIpRule {
    /// Create an active rule with a random ID, no label, and both timestamps
    /// set to now
    pub fn new(country: CountryCode, action: GeoIpAction) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4(),
            country,
            action,
            direction: GeoIpDirection::default(),
            label: None,
            status: GeoIpRuleStatus::Active,
            created_at: now,
            updated_at: now,
        }
    }

    /// Per-country pf table used before #735 (`geoip_<cc>`). Rules now
    /// share merged tables (`geoip_policy`); this name only exists so the
    /// leftovers on upgraded appliances can be emptied.
    pub fn legacy_table_name(&self) -> String {
        format!("geoip_{}", self.country.0.to_lowercase())
    }
}

/// A CIDR network entry from the GeoLite2 database
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GeoIpEntry {
    /// Network base address
    pub network: IpAddr,
    /// CIDR prefix length
    pub prefix: u8,
    /// Country the network is registered to
    pub country: CountryCode,
}

impl std::fmt::Display for GeoIpEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

/// Geo-IP database configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoIpDbConfig {
    /// Path to the GeoLite2 CSV directory
    pub db_path: String,
    /// Auto-update interval in hours (0 = disabled)
    pub update_interval_hours: u32,
    /// License key for MaxMind downloads (optional)
    pub license_key: Option<String>,
    /// Last update timestamp
    pub last_updated: Option<DateTime<Utc>>,
}

impl Default for GeoIpDbConfig {
    fn default() -> Self {
        Self {
            db_path: "/var/db/aifw/geoip".to_string(),
            update_interval_hours: 168, // weekly
            license_key: None,
            last_updated: None,
        }
    }
}

/// Lookup result for a single IP
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoIpLookupResult {
    /// The IP that was looked up
    pub ip: IpAddr,
    /// Country the IP belongs to, or `None` if not found in the database
    pub country: Option<CountryCode>,
    /// Matching CIDR network (e.g. "1.2.3.0/24"), or `None` if not found
    pub network: Option<String>,
}

// ============================================================
// CIDR aggregation
// ============================================================

/// Aggregate CIDR networks into the smallest set of CIDRs covering exactly
/// the same addresses: overlapping and adjacent networks are merged and the
/// union is re-cut into aligned blocks. IPv4 and IPv6 are handled
/// separately (they share no address space). Output is sorted — IPv4
/// first, then by address — so identical inputs give identical tables.
/// Entries with an out-of-range prefix are dropped. O(n log n).
pub fn aggregate_cidrs(entries: Vec<(IpAddr, u8)>) -> Vec<(IpAddr, u8)> {
    let mut v4: Vec<(u128, u128)> = Vec::new();
    let mut v6: Vec<(u128, u128)> = Vec::new();
    for (ip, prefix) in entries {
        let (val, width, ranges) = match ip {
            IpAddr::V4(a) => (u128::from(u32::from(a)), 32u32, &mut v4),
            IpAddr::V6(a) => (u128::from(a), 128u32, &mut v6),
        };
        let prefix = u32::from(prefix);
        if prefix > width {
            continue;
        }
        let host = width - prefix;
        let size_minus1 = if host == 128 {
            u128::MAX
        } else {
            (1u128 << host) - 1
        };
        let start = val & !size_minus1;
        ranges.push((start, start | size_minus1));
    }
    let mut out = Vec::new();
    for (ranges, width) in [(v4, 32u32), (v6, 128u32)] {
        for (start, end) in merge_ranges(ranges) {
            range_to_cidrs(start, end, width, &mut out);
        }
    }
    out
}

/// Sort inclusive ranges and merge the ones that overlap or touch.
fn merge_ranges(mut ranges: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    ranges.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut()
            && (start <= last.1 || start - 1 == last.1)
        {
            last.1 = last.1.max(end);
            continue;
        }
        merged.push((start, end));
    }
    merged
}

/// Cut the inclusive range `start..=end` into the minimal list of aligned
/// CIDR blocks (address-family `width` bits).
fn range_to_cidrs(mut start: u128, end: u128, width: u32, out: &mut Vec<(IpAddr, u8)>) {
    loop {
        // Largest block allowed by the alignment of `start`…
        let align = if start == 0 {
            width
        } else {
            start.trailing_zeros().min(width)
        };
        // …and by the remaining length (floor(log2(end - start + 1))).
        let span = end - start;
        let fits = if span == u128::MAX {
            128
        } else {
            127 - (span + 1).leading_zeros()
        };
        let host = align.min(fits);
        let ip = if width == 32 {
            // `start` < 2^32 by construction for IPv4.
            IpAddr::V4(std::net::Ipv4Addr::from(start as u32))
        } else {
            IpAddr::V6(std::net::Ipv6Addr::from(start))
        };
        // host <= width <= 128, so the prefix fits in a u8.
        out.push((ip, (width - host) as u8));
        let size_minus1 = if host == 128 {
            u128::MAX
        } else {
            (1u128 << host) - 1
        };
        if end - start == size_minus1 {
            return;
        }
        start += size_minus1 + 1;
    }
}

/// Iterate a GeoLite2 Country CSV blocks file without collecting it.
/// Expected format: network,geoname_id,registered_country_geoname_id,...
/// Yields `(network_ip, prefix, geoname_id, registered_id)`: `geoname_id`
/// is where MaxMind locates the network, or the registered country when it
/// couldn't place it; `registered_id` is the registered country as a second
/// choice for callers whose location lookup doesn't resolve to a country
/// (a continent-level location). Without the fallbacks allow-list mode
/// would drop ranges merely because MaxMind couldn't place them (#735).
/// The header, malformed rows and rows with neither id are skipped. The
/// real release is ~1M rows, so this allocates nothing per row.
pub fn geolite2_blocks(content: &str) -> impl Iterator<Item = (IpAddr, u8, u32, Option<u32>)> + '_ {
    content.lines().skip(1).filter_map(|line| {
        let mut fields = line.split(',');
        let network = fields.next()?.trim();
        let located: Option<u32> = fields.next()?.trim().parse().ok();
        let registered: Option<u32> = fields.next().and_then(|f| f.trim().parse().ok());
        let geoname_id = located.or(registered)?;
        let (ip, prefix) = network.split_once('/')?;
        Some((
            ip.parse().ok()?,
            prefix.parse().ok()?,
            geoname_id,
            registered.filter(|r| *r != geoname_id),
        ))
    })
}

/// Parse a GeoLite2 Country CSV blocks file into a Vec (see
/// [`geolite2_blocks`] to stream it instead).
pub fn parse_geolite2_blocks_csv(content: &str) -> Vec<(IpAddr, u8, u32, Option<u32>)> {
    geolite2_blocks(content).collect()
}

/// Parse a GeoLite2 Country CSV locations file.
/// Expected format: geoname_id,locale_code,continent_code,...,country_iso_code,...
/// Returns (geoname_id, country_code)
pub fn parse_geolite2_locations_csv(content: &str) -> std::collections::HashMap<u32, String> {
    let mut map = std::collections::HashMap::new();
    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split(',').collect();
        if fields.len() < 5 {
            continue;
        }
        let geoname_id: u32 = match fields[0].trim().parse() {
            Ok(v) => v,
            Err(_) => continue,
        };
        let country_code = fields[4].trim().to_string();
        if country_code.len() == 2 {
            map.insert(geoname_id, country_code);
        }
    }
    map
}
