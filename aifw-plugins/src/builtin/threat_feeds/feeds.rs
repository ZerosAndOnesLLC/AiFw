//! The feed catalog: the threat feeds of the AiFw feed catalog in use
//! ([`aifw_core::feed_catalog::current`]) — built into the binary, and
//! replaced when the daemon applies a newer signed catalog.

/// How a feed's body is laid out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// One address or CIDR per line (plain text or JSON lines with a
    /// `cidr`/`ip` field); `#` and `;` start comments.
    Lines,
    /// DShield `block.txt`: tab-separated start, end, prefix length, …
    DShield,
}

impl Format {
    fn from_catalog(s: &str) -> Option<Self> {
        match s {
            "lines" => Some(Self::Lines),
            "dshield" => Some(Self::DShield),
            _ => None,
        }
    }
}

/// A blocklist the plugin knows how to fetch.
#[derive(Debug, Clone)]
pub struct Feed {
    /// Stable id stored in settings
    pub id: String,
    /// Display name
    pub name: String,
    /// Download URL (https)
    pub url: String,
    /// Body format
    pub format: Format,
    /// One-line description for the settings form
    pub description: String,
    /// Enabled on a fresh install
    pub default_on: bool,
}

/// Every feed in the catalog with whether it is retired. Ids are stored
/// in operator settings: the catalog never renames one, it retires it, and
/// a retired id must stay a valid setting value so a stored selection that
/// includes it isn't rejected (which would reset it to the defaults).
pub fn with_retired() -> Vec<(Feed, bool)> {
    aifw_core::feed_catalog::current()
        .threat_feeds
        .iter()
        .filter_map(|f| {
            Some((
                Feed {
                    id: f.id.clone(),
                    name: f.name.clone(),
                    url: f.url.clone(),
                    format: Format::from_catalog(&f.format)?,
                    description: f.description.clone(),
                    default_on: f.default_on && !f.retired,
                },
                f.retired,
            ))
        })
        .collect()
}

/// Every feed currently offered and downloaded (retired feeds left out).
pub fn catalog() -> Vec<Feed> {
    with_retired()
        .into_iter()
        .filter(|(_, retired)| !retired)
        .map(|(f, _)| f)
        .collect()
}

/// Look a catalog feed up by id.
pub fn find(id: &str) -> Option<Feed> {
    catalog().into_iter().find(|f| f.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_in_catalog_offers_the_known_feeds() {
        let ids: Vec<String> = catalog().into_iter().map(|f| f.id).collect();
        for id in ["spamhaus-drop", "spamhaus-drop-v6", "dshield", "feodo"] {
            assert!(ids.iter().any(|i| i == id), "{id} missing");
        }
        let feodo = find("feodo").unwrap();
        assert!(!feodo.default_on);
        assert_eq!(find("dshield").unwrap().format, Format::DShield);
        assert!(find("nope").is_none());
    }
}
