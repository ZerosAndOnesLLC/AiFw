use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::{Duration as Span, OffsetDateTime};
use tokio::sync::Mutex;

use super::feeds::{self, Format};
use super::parse::{network, parse};
use super::sanitize::{Dropped, sanitize};
use crate::context::PluginContext;
use crate::error::{PluginError, Result};
use crate::hooks::{HookAction, HookEvent, HookPoint};
use crate::http::{self, Fetched};
use crate::plugin::{ActionInfo, Plugin, PluginInfo, PluginInstance};
use crate::schema::{ListItem, PluginSettings, SelectOption, SettingField, parse_cidr};

const NAME: &str = "threat-feeds";
/// The pf table holding every blocked network.
pub const TABLE: &str = "plugin_threat_feeds";
const MAX_BODY: usize = 20 * 1024 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(60);
/// After a failed download, try again this soon (or at the normal
/// interval, if shorter).
const RETRY_AFTER_FAILURE: Span = Span::hours(1);
/// pf's default `table-entries` limit is 200k across all tables.
const MAX_ENTRIES_LIMIT: i64 = 190_000;

/// The settings exactly as the schema declares them (see
/// [`PluginSettings::deserialize`]).
#[derive(Debug, Deserialize)]
struct Settings {
    feeds: Vec<String>,
    custom_urls: Vec<String>,
    refresh_hours: i64,
    mode: String,
    direction: String,
    log_matches: bool,
    allowlist: Vec<String>,
    max_entries: i64,
    custom_auth_key: Option<String>,
    custom_auth_header: Option<String>,
}

/// A feed to download: a catalog entry or an operator URL.
#[derive(Clone)]
struct Source {
    id: String,
    name: String,
    /// The URL as configured, `{auth_key}` unexpanded: safe to show
    url: String,
    format: Format,
    /// What is actually requested: `url` with the API key applied
    fetch_url: String,
    /// Extra request headers (the API key, when it goes in a header)
    headers: Vec<(String, String)>,
    /// The API key, for scrubbing it out of error messages
    key: Option<String>,
}

/// Leaves out everything that can hold the API key
impl std::fmt::Debug for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Source")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("url", &self.url)
            .field("format", &self.format)
            .field("has_key", &self.key.is_some())
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Block,
    LogOnly,
}

#[derive(Debug, Clone)]
struct Config {
    sources: Vec<Source>,
    mode: Mode,
    both_directions: bool,
    log_matches: bool,
    refresh: Span,
    allowlist: Vec<(IpAddr, u8)>,
    max_entries: usize,
}

/// Download bookkeeping for one feed, persisted in the KV store.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct FeedMeta {
    etag: Option<String>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    last_attempt: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    last_success: Option<OffsetDateTime>,
    last_error: Option<String>,
    entries: usize,
    skipped_lines: usize,
    /// When a download last brought a different list
    #[serde(default, with = "time::serde::rfc3339::option")]
    last_changed: Option<OffsetDateTime>,
    /// The date the feed declares in its own header, as a Unix timestamp
    #[serde(default)]
    list_date: Option<i64>,
    /// The URL (as configured, key placeholder unexpanded) this state is
    /// for. When the catalog moves a feed, the old ETag and schedule no
    /// longer apply
    #[serde(default)]
    url: Option<String>,
}

impl FeedMeta {
    /// Unchanged, or self-dated, for more than 30 days
    fn stale(&self, now: OffsetDateTime) -> bool {
        aifw_core::feed_health::is_stale(
            self.last_changed.map(OffsetDateTime::unix_timestamp),
            self.list_date,
            now.unix_timestamp(),
        )
    }
}

impl FeedMeta {
    fn next_due(&self, refresh: Span) -> Option<OffsetDateTime> {
        match (
            self.last_error.is_some(),
            self.last_attempt,
            self.last_success,
        ) {
            (true, Some(attempt), _) => Some(attempt + refresh.min(RETRY_AFTER_FAILURE)),
            (_, _, Some(ok)) => Some(ok + refresh),
            _ => None, // never fetched: due now
        }
    }

    fn is_due(&self, refresh: Span, now: OffsetDateTime) -> bool {
        self.next_due(refresh).is_none_or(|due| due <= now)
    }
}

#[derive(Default)]
struct State {
    lists: BTreeMap<String, Vec<(IpAddr, u8)>>,
    meta: BTreeMap<String, FeedMeta>,
    table_entries: usize,
    dropped: Dropped,
    last_applied: Option<OffsetDateTime>,
}

/// RFC 3339 text for the status JSON (what the UI parses)
fn iso(t: Option<OffsetDateTime>) -> Option<String> {
    t.and_then(|t| {
        t.format(&time::format_description::well_known::Rfc3339)
            .ok()
    })
}

struct Inner {
    cfg: Config,
    state: Mutex<State>,
    refreshing: AtomicBool,
    client: http::Client,
}

/// Clears the "refresh running" flag however the refresh ends.
struct RefreshGuard<'a>(&'a AtomicBool);

impl Drop for RefreshGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// The Threat Intel Feeds plugin. See the module docs.
pub struct ThreatFeeds;

/// A running Threat Intel Feeds plugin.
struct Running {
    inner: Arc<Inner>,
}

/// Stable id for an operator-supplied URL (FNV-1a), so its KV state
/// survives reordering the list.
fn custom_id(url: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in url.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("custom-{h:016x}")
}

fn config(s: &PluginSettings) -> Result<Config> {
    let s: Settings = s.deserialize()?;
    let mut sources: Vec<Source> = s
        .feeds
        .iter()
        .filter_map(|id| feeds::find(id))
        .map(|f| Source {
            id: f.id,
            name: f.name,
            fetch_url: f.url.clone(),
            url: f.url,
            format: f.format,
            headers: Vec::new(),
            key: None,
        })
        .collect();
    let key = s.custom_auth_key.filter(|k| !k.is_empty());
    let header = s.custom_auth_header.filter(|h| !h.is_empty());
    if let Some(k) = &key {
        http::validate_auth_key(k).map_err(PluginError::Validation)?;
    }
    if let Some(h) = &header {
        http::validate_auth_header(h).map_err(PluginError::Validation)?;
    }
    for url in s.custom_urls {
        let (fetch_url, headers) = http::apply_auth(&url, key.as_deref(), header.as_deref())
            .map_err(|e| PluginError::Validation(format!("{url}: {e}")))?;
        sources.push(Source {
            id: custom_id(&url),
            name: url.clone(),
            url,
            format: Format::Lines,
            fetch_url,
            headers,
            key: key.clone(),
        });
    }
    Ok(Config {
        sources,
        mode: if s.mode == "log" {
            Mode::LogOnly
        } else {
            Mode::Block
        },
        both_directions: s.direction == "both",
        log_matches: s.log_matches,
        refresh: Span::hours(s.refresh_hours),
        allowlist: s.allowlist.iter().filter_map(|c| parse_cidr(c)).collect(),
        max_entries: usize::try_from(s.max_entries).unwrap_or(1).max(1),
    })
}

/// The pf rules for the current mode. They only reference the plugin's own
/// table, so pf drops (or logs) exactly what the feeds list.
fn rules(cfg: &Config) -> Vec<String> {
    let t = format!("<{TABLE}>");
    match cfg.mode {
        Mode::Block => {
            let log = if cfg.log_matches { " log" } else { "" };
            let mut r = vec![format!(
                "block drop in{log} quick from {t} label \"threat-feeds:inbound\""
            )];
            if cfg.both_directions {
                r.push(format!(
                    "block drop in{log} quick to {t} label \"threat-feeds:outbound\""
                ));
                r.push(format!(
                    "block drop out{log} quick to {t} label \"threat-feeds:outbound\""
                ));
            }
            r
        }
        Mode::LogOnly => {
            let mut r = vec![format!(
                "match in log from {t} label \"threat-feeds:inbound\""
            )];
            if cfg.both_directions {
                r.push(format!(
                    "match in log to {t} label \"threat-feeds:outbound\""
                ));
                r.push(format!(
                    "match out log to {t} label \"threat-feeds:outbound\""
                ));
            }
            r
        }
    }
}

fn encode_list(list: &[(IpAddr, u8)]) -> String {
    let mut s = String::with_capacity(list.len() * 18);
    for (ip, len) in list {
        s.push_str(&format!("{ip}/{len}\n"));
    }
    s
}

fn decode_list(s: &str) -> Vec<(IpAddr, u8)> {
    s.lines().filter_map(parse_cidr).collect()
}

fn list_key(id: &str) -> String {
    format!("list:{id}")
}

fn meta_key(id: &str) -> String {
    format!("meta:{id}")
}

impl Inner {
    fn any_due(&self, state: &State, now: OffsetDateTime) -> bool {
        self.cfg.sources.iter().any(|src| {
            state
                .meta
                .get(&src.id)
                .is_none_or(|m| m.is_due(self.cfg.refresh, now))
        })
    }

    /// Load the last good lists from the KV store — protection is back in
    /// place right after boot, before any download — and drop the stored
    /// lists of feeds that are no longer selected.
    async fn load(&self, ctx: &PluginContext) -> Result<()> {
        let keep: BTreeSet<&str> = self.cfg.sources.iter().map(|s| s.id.as_str()).collect();
        for key in ctx.kv_keys("list:").await? {
            if !keep.contains(&key[5..]) {
                ctx.kv_delete(&key).await?;
                ctx.kv_delete(&meta_key(&key[5..])).await?;
            }
        }
        let mut state = self.state.lock().await;
        for src in &self.cfg.sources {
            if let Some(meta) = ctx.kv_get_json::<FeedMeta>(&meta_key(&src.id)).await? {
                // The feed moved: download from the new URL now, without the
                // old URL's ETag. The old list stays in use until then.
                let moved = meta.url.as_deref().is_some_and(|u| u != src.url);
                if !moved {
                    state.meta.insert(src.id.clone(), meta);
                }
            }
            if let Some(list) = ctx.kv_get(&list_key(&src.id)).await? {
                state.lists.insert(src.id.clone(), decode_list(&list));
            }
        }
        Ok(())
    }

    /// Rebuild the pf table from every configured feed's current list. The
    /// state lock is held only while the entry list is built, never across
    /// the pfctl call.
    async fn apply(&self, ctx: &PluginContext) -> Result<usize> {
        let (entries, dropped) = {
            let state = self.state.lock().await;
            let all: Vec<(IpAddr, u8)> = self
                .cfg
                .sources
                .iter()
                .filter_map(|s| state.lists.get(&s.id))
                .flatten()
                .copied()
                .collect();
            sanitize(all, &self.cfg.allowlist, self.cfg.max_entries)
        };
        ctx.replace_table(TABLE, &entries).await?;
        if dropped.over_cap > 0 {
            ctx.warn(format!(
                "{} entries over the {}-entry cap were left out; raise the cap or select fewer feeds",
                dropped.over_cap, self.cfg.max_entries
            ));
        }
        let mut state = self.state.lock().await;
        state.table_entries = entries.len();
        state.dropped = dropped;
        state.last_applied = Some(OffsetDateTime::now_utc());
        Ok(entries.len())
    }

    /// Download one feed and record the outcome. Returns a one-line result.
    async fn fetch(&self, ctx: &PluginContext, src: &Source) -> String {
        let (mut meta, have_list) = {
            let state = self.state.lock().await;
            (
                state.meta.get(&src.id).cloned().unwrap_or_default(),
                state.lists.contains_key(&src.id),
            )
        };
        // Only send If-None-Match when we still hold the list it refers to.
        let etag = meta.etag.clone().filter(|_| have_list);
        let now = OffsetDateTime::now_utc();
        let outcome = self
            .client
            .get_text(&src.fetch_url, etag.as_deref(), &src.headers, MAX_BODY)
            .await;

        meta.last_attempt = Some(now);
        meta.url = Some(src.url.clone());
        let mut new_list = None;
        let result = match outcome {
            Ok(Fetched::NotModified) => {
                meta.last_success = Some(now);
                meta.last_error = None;
                "unchanged".to_string()
            }
            Ok(Fetched::Body { text, etag, .. }) => {
                let parsed = parse(src.format, &text);
                if parsed.entries.is_empty() && parsed.skipped > 0 {
                    let msg = format!(
                        "no addresses found in {} lines — has the feed format changed?",
                        parsed.skipped
                    );
                    meta.last_error = Some(msg.clone());
                    msg
                } else {
                    let changed =
                        self.state.lock().await.lists.get(&src.id) != Some(&parsed.entries);
                    if changed || meta.last_changed.is_none() {
                        meta.last_changed = Some(now);
                    }
                    meta.list_date =
                        aifw_core::feed_health::declared_date(&text, now.unix_timestamp());
                    meta.last_success = Some(now);
                    meta.last_error = None;
                    meta.etag = etag;
                    meta.entries = parsed.entries.len();
                    meta.skipped_lines = parsed.skipped;
                    let n = parsed.entries.len();
                    new_list = Some(parsed.entries);
                    format!("{n} entries")
                }
            }
            Err(e) => {
                let e = http::scrub_key(&e.to_string(), src.key.as_deref());
                meta.last_error = Some(e.clone());
                format!("failed: {e}")
            }
        };
        // Persist outside the state lock: a multi-MB write must not stall
        // the timer hook or the status view.
        if let Some(list) = &new_list
            && let Err(e) = ctx.kv_set(&list_key(&src.id), &encode_list(list)).await
        {
            ctx.warn(format!("{}: could not persist list: {e}", src.name));
        }
        if let Err(e) = ctx.kv_set_json(&meta_key(&src.id), &meta).await {
            ctx.warn(format!("{}: could not persist state: {e}", src.name));
        }
        {
            let mut state = self.state.lock().await;
            if let Some(list) = new_list {
                state.lists.insert(src.id.clone(), list);
            }
            state.meta.insert(src.id.clone(), meta.clone());
        }

        if meta.last_error.is_some() {
            ctx.warn(format!("{}: {result}", src.name));
        } else {
            ctx.info(format!("{}: {result}", src.name));
        }
        result
    }

    /// Download due feeds (all of them when `force`), then rebuild the
    /// table. Only one refresh runs at a time.
    async fn refresh(&self, ctx: &PluginContext, force: bool) -> Result<Value> {
        if self
            .refreshing
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(PluginError::Validation(
                "a refresh is already running".into(),
            ));
        }
        let _guard = RefreshGuard(&self.refreshing);
        let now = OffsetDateTime::now_utc();
        let due: Vec<Source> = {
            let state = self.state.lock().await;
            self.cfg
                .sources
                .iter()
                .filter(|s| {
                    force
                        || state
                            .meta
                            .get(&s.id)
                            .is_none_or(|m| m.is_due(self.cfg.refresh, now))
                })
                .cloned()
                .collect()
        };
        let mut results = Vec::with_capacity(due.len());
        for src in &due {
            let r = self.fetch(ctx, src).await;
            results.push(json!({"feed": src.name, "result": r}));
        }
        let entries = self.apply(ctx).await?;
        ctx.info(format!(
            "refreshed {} feed(s); {entries} networks in <{TABLE}>",
            due.len()
        ));
        Ok(json!({"feeds": results, "table_entries": entries}))
    }

    fn start_refresh(self: &Arc<Self>, ctx: &PluginContext, force: bool) {
        if self.refreshing.load(Ordering::Acquire) {
            return;
        }
        let inner = self.clone();
        let task_ctx = ctx.clone();
        ctx.spawn(async move {
            if let Err(e) = inner.refresh(&task_ctx, force).await {
                task_ctx.warn(format!("refresh failed: {e}"));
            }
        });
    }
}

#[async_trait]
impl Plugin for ThreatFeeds {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            name: NAME.to_string(),
            title: "Threat Intel Feeds".to_string(),
            version: "1.1.0".to_string(),
            description: "Blocks traffic to and from addresses on public threat-intelligence \
                          blocklists (Spamhaus DROP, abuse.ch, DShield and more), refreshed \
                          automatically."
                .to_string(),
            author: "AiFw".to_string(),
            hooks: vec![HookPoint::Timer],
        }
    }

    fn settings_schema(&self) -> Vec<SettingField> {
        let catalog = feeds::with_retired();
        // Retired feeds stay selectable values (so a stored selection that
        // includes one stays valid) but say they no longer do anything.
        let feed_options = catalog
            .iter()
            .map(|(f, retired)| {
                if *retired {
                    SelectOption::new(&f.id, &format!("{} (retired)", f.name))
                        .help("No longer offered or downloaded. Untick it.")
                } else {
                    SelectOption::new(&f.id, &f.name).help(&f.description)
                }
            })
            .collect();
        let defaults: Vec<&str> = catalog
            .iter()
            .filter(|(f, _)| f.default_on)
            .map(|(f, _)| f.id.as_str())
            .collect();
        vec![
            SettingField::multi_select("feeds", "Feeds", feed_options, &defaults)
                .help("Lists to download. Entries from every selected list are combined.")
                .group("Sources"),
            SettingField::list("custom_urls", "Custom feed URLs", ListItem::Url, 20)
                .help(
                    "Extra https:// lists with one IP address or CIDR per line. For a \
                     provider that needs an API key, put {auth_key} where the key goes in \
                     the URL, or set a key header below.",
                )
                .group("Sources"),
            SettingField::text("custom_auth_key", "API key for custom feeds", 512)
                .secret()
                .help("Replaces {auth_key} in custom feed URLs. Stored encrypted.")
                .group("Sources"),
            SettingField::text("custom_auth_header", "Send the API key in header", 64)
                .help(
                    "Optional, e.g. Auth-Key or X-Api-Key. When set, custom feeds also \
                     send the key in this header.",
                )
                .group("Sources"),
            SettingField::integer("refresh_hours", "Refresh every (hours)", 1, 168, 12)
                .help("Feed publishers ask clients not to download more than once an hour.")
                .group("Sources"),
            SettingField::select(
                "mode",
                "Action",
                vec![
                    SelectOption::new("block", "Block").help("Drop matching traffic."),
                    SelectOption::new("log", "Log only")
                        .help("Let traffic through but log it to pflog — try this first."),
                ],
                "block",
            )
            .group("Enforcement"),
            SettingField::select(
                "direction",
                "Direction",
                vec![
                    SelectOption::new("inbound", "Inbound")
                        .help("Stop listed addresses from connecting in."),
                    SelectOption::new("both", "Inbound and outbound")
                        .help("Also stop LAN hosts and the firewall from reaching them."),
                ],
                "both",
            )
            .group("Enforcement"),
            SettingField::bool("log_matches", "Log blocked packets", true)
                .help("Send blocked packets to pflog so they appear in the blocked-traffic view.")
                .visible_if("mode", "block")
                .group("Enforcement"),
            SettingField::list("allowlist", "Never block", ListItem::Cidr, 256)
                .help(
                    "Addresses or networks to keep reachable. Add the address you manage \
                     this firewall from: these blocks run before every other rule, and some \
                     feeds list residential ranges. A feed entry that overlaps any of these \
                     is skipped entirely.",
                )
                .group("Enforcement"),
            SettingField::integer(
                "max_entries",
                "Maximum entries",
                1_000,
                MAX_ENTRIES_LIMIT,
                150_000,
            )
            .help("Upper bound on the pf table size. pf allows 200,000 table entries in total.")
            .group("Advanced"),
        ]
    }

    fn validate_settings(&self, settings: &PluginSettings) -> Result<()> {
        if config(settings)?.sources.is_empty() {
            return Err(PluginError::Validation(
                "Select at least one feed or add a custom URL.".into(),
            ));
        }
        Ok(())
    }

    fn actions(&self) -> Vec<ActionInfo> {
        vec![
            ActionInfo::new(
                "refresh",
                "Refresh now",
                "Download every selected feed now, ignoring the schedule.",
            ),
            ActionInfo::new(
                "lookup",
                "Look up address",
                "Check which feeds list an address and whether it is blocked.",
            )
            .arg(SettingField::text("ip", "IP address", 64)),
        ]
    }

    async fn start(
        &self,
        settings: &PluginSettings,
        ctx: &PluginContext,
    ) -> Result<Box<dyn PluginInstance>> {
        let cfg = config(settings)?;
        let inner = Arc::new(Inner {
            client: http::Client::new(NAME, FETCH_TIMEOUT, false),
            cfg,
            state: Mutex::new(State::default()),
            refreshing: AtomicBool::new(false),
        });
        inner.load(ctx).await?;
        // Table first, then the rules that reference it.
        let restored = inner.apply(ctx).await?;
        ctx.set_rules(rules(&inner.cfg)).await?;
        if restored > 0 {
            ctx.info(format!(
                "restored {restored} networks from the last download"
            ));
        }
        let due = {
            let state = inner.state.lock().await;
            inner.any_due(&state, OffsetDateTime::now_utc())
        };
        if due {
            inner.start_refresh(ctx, false);
        }
        Ok(Box::new(Running { inner }))
    }
}

#[async_trait]
impl PluginInstance for Running {
    async fn on_hook(&self, event: &HookEvent, ctx: &PluginContext) -> HookAction {
        if event.hook != HookPoint::Timer {
            return HookAction::Continue;
        }
        let due = {
            let state = self.inner.state.lock().await;
            self.inner.any_due(&state, OffsetDateTime::now_utc())
        };
        if due {
            self.inner.start_refresh(ctx, false);
        }
        HookAction::Continue
    }

    async fn run_action(&self, action: &str, args: Value, ctx: &PluginContext) -> Result<Value> {
        let inner = &self.inner;
        match action {
            "refresh" => inner.refresh(ctx, true).await,
            "lookup" => {
                let raw = args["ip"].as_str().unwrap_or("").trim();
                let ip: IpAddr = raw.parse().map_err(|_| {
                    PluginError::Validation(format!("'{raw}' is not an IP address"))
                })?;
                let bits = if ip.is_ipv4() { 32 } else { 128 };
                let contains = |(net, len): &(IpAddr, u8)| {
                    net.is_ipv4() == ip.is_ipv4() && network(ip, *len) == (*net, *len)
                };
                let state = inner.state.lock().await;
                let listed_in: Vec<&str> = inner
                    .cfg
                    .sources
                    .iter()
                    .filter(|s| {
                        state
                            .lists
                            .get(&s.id)
                            .is_some_and(|l| l.iter().any(contains))
                    })
                    .map(|s| s.name.as_str())
                    .collect();
                let allowlisted = inner.cfg.allowlist.iter().any(contains);
                let public = aifw_common::net_safety::is_public_prefix(ip, bits);
                let blocked = !listed_in.is_empty() && !allowlisted && public;
                Ok(json!({
                    "ip": ip.to_string(),
                    "listed_in": listed_in,
                    "allowlisted": allowlisted,
                    "blocked": blocked && inner.cfg.mode == Mode::Block,
                    "logged": blocked,
                }))
            }
            other => Err(PluginError::NotFound(format!("action '{other}'"))),
        }
    }

    async fn status(&self, ctx: &PluginContext) -> Value {
        let inner = &self.inner;
        let state = inner.state.lock().await;
        let feeds: Vec<Value> = inner
            .cfg
            .sources
            .iter()
            .map(|s| {
                let meta = state.meta.get(&s.id).cloned().unwrap_or_default();
                json!({
                    "id": s.id,
                    "name": s.name,
                    "url": s.url,
                    "entries": state.lists.get(&s.id).map_or(0, Vec::len),
                    "last_success": iso(meta.last_success),
                    "last_attempt": iso(meta.last_attempt),
                    "last_error": meta.last_error,
                    "next_due": iso(meta.next_due(inner.cfg.refresh)),
                    "skipped_lines": meta.skipped_lines,
                    "last_changed": iso(meta.last_changed),
                    "list_date": meta.list_date,
                    "stale": meta.stale(OffsetDateTime::now_utc()),
                })
            })
            .collect();
        json!({
            "table": TABLE,
            "table_entries": state.table_entries,
            "pf_table_entries": ctx.table_len(TABLE).await.ok(),
            "dropped": state.dropped,
            "last_applied": iso(state.last_applied),
            "refreshing": inner.refreshing.load(Ordering::Acquire),
            "mode": if inner.cfg.mode == Mode::Block { "block" } else { "log" },
            "direction": if inner.cfg.both_directions { "both" } else { "inbound" },
            "feeds": feeds,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema;

    fn settings(v: Value) -> PluginSettings {
        settings_with_secrets(v, json!({}))
    }

    fn settings_with_secrets(v: Value, secrets: Value) -> PluginSettings {
        let schema = ThreatFeeds.settings_schema();
        let (values, secrets) = schema::normalize(
            &schema,
            v.as_object().unwrap(),
            secrets.as_object().unwrap(),
        )
        .unwrap();
        schema::effective(&schema, &values, &secrets)
    }

    #[test]
    fn defaults_select_low_false_positive_feeds() {
        let cfg = config(&settings(json!({}))).unwrap();
        let ids: Vec<&str> = cfg.sources.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, ["spamhaus-drop", "spamhaus-drop-v6", "dshield"]);
        assert_eq!(cfg.mode, Mode::Block);
        assert!(cfg.both_directions);
        assert_eq!(cfg.refresh, Span::hours(12));
        assert_eq!(cfg.max_entries, 150_000);
    }

    #[test]
    fn rules_pass_the_plugin_rule_validator() {
        for v in [
            json!({"mode": "block", "direction": "inbound", "log_matches": false}),
            json!({"mode": "block", "direction": "both"}),
            json!({"mode": "log", "direction": "both"}),
        ] {
            let r = rules(&config(&settings(v.clone())).unwrap());
            assert!(!r.is_empty());
            for rule in &r {
                crate::rules::check_rule(rule).unwrap_or_else(|e| panic!("{v}: {e}"));
            }
        }
        let inbound_block = rules(
            &config(&settings(
                json!({"mode": "block", "direction": "inbound", "log_matches": false}),
            ))
            .unwrap(),
        );
        assert_eq!(
            inbound_block,
            ["block drop in quick from <plugin_threat_feeds> label \"threat-feeds:inbound\""]
        );
    }

    #[test]
    fn requires_a_source() {
        assert!(
            ThreatFeeds
                .validate_settings(&settings(json!({"feeds": []})))
                .is_err()
        );
        assert!(
            ThreatFeeds
                .validate_settings(&settings(
                    json!({"feeds": [], "custom_urls": ["https://example.com/l.txt"]})
                ))
                .is_ok()
        );
    }

    #[test]
    fn custom_ids_are_stable_and_distinct() {
        assert_eq!(custom_id("https://a/x"), custom_id("https://a/x"));
        assert_ne!(custom_id("https://a/x"), custom_id("https://a/y"));
    }

    #[test]
    fn due_schedule() {
        let refresh = Span::hours(12);
        let now = OffsetDateTime::now_utc();
        assert!(FeedMeta::default().is_due(refresh, now), "never fetched");
        let fresh = FeedMeta {
            last_attempt: Some(now),
            last_success: Some(now),
            ..Default::default()
        };
        assert!(!fresh.is_due(refresh, now + Span::hours(11)));
        assert!(fresh.is_due(refresh, now + Span::hours(12)));
        let failed = FeedMeta {
            last_attempt: Some(now),
            last_success: Some(now - Span::hours(3)),
            last_error: Some("HTTP 503".into()),
            ..Default::default()
        };
        assert!(!failed.is_due(refresh, now + Span::minutes(30)));
        assert!(failed.is_due(refresh, now + Span::hours(1)));
    }

    #[test]
    fn feed_state_saved_by_older_versions_still_loads() {
        // chrono wrote RFC 3339 with nanoseconds and a Z suffix.
        let old = r#"{"etag":"\"x\"","last_attempt":"2026-12-19T19:30:42.123456789Z",
            "last_success":"2026-12-19T19:30:42Z","last_error":null,"entries":5,"skipped_lines":0}"#;
        let m: FeedMeta = serde_json::from_str(old).unwrap();
        assert_eq!(m.last_success.unwrap().unix_timestamp(), 1_797_708_642);
        assert!(m.last_changed.is_none() && m.list_date.is_none());
        let back: FeedMeta = serde_json::from_str(&serde_json::to_string(&m).unwrap()).unwrap();
        assert_eq!(back.last_attempt, m.last_attempt);
        assert_eq!(iso(m.last_success).as_deref(), Some("2026-12-19T19:30:42Z"));
    }

    #[tokio::test]
    async fn a_moved_feed_forgets_its_old_etag_and_schedule() {
        let t = PluginContext::for_tests(NAME).await;
        let ctx = &t.ctx;
        let fresh = |url: Option<&str>| FeedMeta {
            etag: Some("\"old\"".into()),
            last_attempt: Some(OffsetDateTime::now_utc()),
            last_success: Some(OffsetDateTime::now_utc()),
            entries: 1,
            url: url.map(str::to_string),
            ..Default::default()
        };
        let dshield = feeds::find("dshield").unwrap();
        ctx.kv_set("list:dshield", "50.16.16.211/32\n")
            .await
            .unwrap();
        ctx.kv_set_json(
            &meta_key("dshield"),
            &fresh(Some("https://old.example/block.txt")),
        )
        .await
        .unwrap();
        ctx.kv_set("list:spamhaus-drop", "1.2.3.0/24\n")
            .await
            .unwrap();
        // State saved before URLs were recorded is kept.
        ctx.kv_set_json(&meta_key("spamhaus-drop"), &fresh(None))
            .await
            .unwrap();
        let cfg = config(&settings(json!({"feeds": ["dshield", "spamhaus-drop"]}))).unwrap();
        let inner = Inner {
            client: http::Client::new(NAME, FETCH_TIMEOUT, false),
            cfg,
            state: Mutex::new(State::default()),
            refreshing: AtomicBool::new(false),
        };
        inner.load(ctx).await.unwrap();
        let state = inner.state.lock().await;
        assert!(
            !state.meta.contains_key("dshield"),
            "moved: due now, no ETag"
        );
        assert!(
            state.lists.contains_key("dshield"),
            "old list kept meanwhile"
        );
        assert!(state.meta.contains_key("spamhaus-drop"));
        assert!(inner.any_due(&state, OffsetDateTime::now_utc()));
        assert_ne!(dshield.url, "https://old.example/block.txt");
    }

    /// Mark every default feed as freshly fetched so no download is due
    /// and the test never touches the network.
    async fn mark_fresh(ctx: &PluginContext, ids: &[&str]) {
        let meta = FeedMeta {
            last_attempt: Some(OffsetDateTime::now_utc()),
            last_success: Some(OffsetDateTime::now_utc()),
            entries: 2,
            ..Default::default()
        };
        for id in ids {
            ctx.kv_set_json(&meta_key(id), &meta).await.unwrap();
        }
    }

    #[tokio::test]
    async fn restores_table_from_kv_without_network() {
        let t = PluginContext::for_tests(NAME).await;
        let ctx = &t.ctx;

        // A previous run left one feed's list behind.
        ctx.kv_set("list:dshield", "50.16.16.211/32\n10.0.0.0/8\n")
            .await
            .unwrap();
        mark_fresh(ctx, &["spamhaus-drop", "spamhaus-drop-v6", "dshield"]).await;

        let p = ThreatFeeds.start(&settings(json!({})), ctx).await.unwrap();

        let table = t.pf.get_table_entries(TABLE).await.unwrap();
        assert_eq!(table.len(), 1, "RFC1918 entry must be sanitized out");
        assert_eq!(table[0].addr.to_string(), "50.16.16.211");
        assert_eq!(
            t.pf.get_rules(aifw_common::anchors::PLUGINS)
                .await
                .unwrap()
                .len(),
            3
        );

        let status = p.status(ctx).await;
        assert_eq!(status["table_entries"], 1);
        assert_eq!(status["dropped"]["non_public"], 1);
        assert_eq!(status["refreshing"], false);

        let hit = p
            .run_action("lookup", json!({"ip": "50.16.16.211"}), ctx)
            .await
            .unwrap();
        assert_eq!(hit["listed_in"], json!(["DShield top attackers"]));
        assert_eq!(hit["blocked"], true);
        let miss = p
            .run_action("lookup", json!({"ip": "8.8.8.8"}), ctx)
            .await
            .unwrap();
        assert_eq!(miss["blocked"], false);
    }

    #[tokio::test]
    async fn start_prunes_lists_of_deselected_feeds() {
        let t = PluginContext::for_tests(NAME).await;
        let ctx = &t.ctx;
        ctx.kv_set("list:firehol-l1", "1.2.3.0/24\n").await.unwrap();
        ctx.kv_set("list:feodo", "50.16.16.211/32\n").await.unwrap();
        mark_fresh(ctx, &["firehol-l1", "feodo"]).await;

        ThreatFeeds
            .start(&settings(json!({"feeds": ["feodo"]})), ctx)
            .await
            .unwrap();

        assert_eq!(ctx.kv_keys("list:").await.unwrap(), ["list:feodo"]);
        assert_eq!(ctx.kv_keys("meta:").await.unwrap(), ["meta:feodo"]);
    }

    #[tokio::test]
    async fn fetches_a_custom_feed_and_persists_it() {
        use crate::http::testing::{Reply, TestServer};
        // The SSRF guard refuses loopback feeds; test the fetch path
        // through the HTTP client with a LAN-allowing client instead.
        let srv = TestServer::bind().await;
        // A keyed feed: key in the path and in a header.
        let url = srv.url("/v2/{auth_key}/list.txt");
        let seen = srv.run(vec![
            Reply::body(
                200,
                "# Last updated: 2026-03-04 14:28:39 UTC\nnot-an-address\n1.2.3.0/24\n5.6.7.8\n10.0.0.1\n",
            )
            .header("ETag", "\"abc\""),
        ]);
        let (fetch_url, headers) = http::apply_auth(&url, Some("k9"), Some("Auth-Key")).unwrap();
        let inner = Arc::new(Inner {
            client: http::Client::new(NAME, FETCH_TIMEOUT, true),
            cfg: Config {
                sources: vec![Source {
                    id: custom_id(&url),
                    name: url.clone(),
                    url: url.clone(),
                    format: Format::Lines,
                    fetch_url,
                    headers,
                    key: Some("k9".into()),
                }],
                mode: Mode::Block,
                both_directions: false,
                log_matches: false,
                refresh: Span::hours(12),
                allowlist: Vec::new(),
                max_entries: 1000,
            },
            state: Mutex::new(State::default()),
            refreshing: AtomicBool::new(false),
        });
        let t = PluginContext::for_tests(NAME).await;
        let out = inner.refresh(&t.ctx, true).await.unwrap();
        assert_eq!(out["table_entries"], 2, "private entry sanitized out");
        let meta: FeedMeta = t
            .ctx
            .kv_get_json(&meta_key(&custom_id(&url)))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(meta.etag.as_deref(), Some("\"abc\""));
        assert!(meta.last_changed.is_some());
        assert_eq!(meta.list_date, Some(1_772_582_400), "2026-03-04");
        assert!(
            meta.stale(OffsetDateTime::now_utc()),
            "self-dated March 2026"
        );
        assert_eq!(meta.entries, 3);
        assert_eq!(meta.skipped_lines, 1);
        assert_eq!(t.pf.get_table_entries(TABLE).await.unwrap().len(), 2);
        let head = seen.lock().await[0].0.to_ascii_lowercase();
        assert!(head.starts_with("get /v2/k9/list.txt "), "{head}");
        assert!(head.contains("auth-key: k9"), "{head}");
    }

    #[test]
    fn custom_feed_keys_are_validated_and_never_shown() {
        let url = "https://feeds.example.com/v2/{auth_key}/ips.txt";
        let err = config(&settings(json!({"custom_urls": [url]}))).unwrap_err();
        assert!(err.to_string().contains("{auth_key}"), "{err}");
        let key = json!({"custom_auth_key": "s3cret"});
        let cfg = config(&settings_with_secrets(
            json!({"custom_urls": [url], "custom_auth_header": "X-Api-Key"}),
            key.clone(),
        ))
        .unwrap();
        let src = cfg.sources.iter().find(|s| s.url == url).unwrap();
        assert_eq!(src.fetch_url, "https://feeds.example.com/v2/s3cret/ips.txt");
        assert!(!format!("{src:?}").contains("s3cret"));
        assert!(
            config(&settings_with_secrets(
                json!({"custom_urls": [url], "custom_auth_header": "Host"}),
                key,
            ))
            .is_err()
        );
    }
}

/// Live check against the real publishers — run manually with
/// `cargo test -p aifw-plugins live_catalog -- --ignored`.
#[cfg(test)]
mod live {
    use super::*;

    /// Feeds known to be out of date that we keep offering for now. A new
    /// stale feed fails the check; remove an entry once it's fixed or retired.
    const KNOWN_STALE: &[&str] = &["feodo"];

    #[tokio::test]
    #[ignore = "downloads every catalog feed from the internet"]
    async fn live_catalog_feeds_download_and_parse() {
        let client = http::Client::new(NAME, FETCH_TIMEOUT, false);
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let mut problems = Vec::new();
        for feed in feeds::catalog() {
            let text = match client.get_text(&feed.url, None, &[], MAX_BODY).await {
                Ok(Fetched::Body { text, .. }) => text,
                Ok(Fetched::NotModified) => {
                    problems.push(format!("{}: unexpected 304", feed.id));
                    continue;
                }
                Err(e) => {
                    problems.push(format!("{}: {e}", feed.id));
                    continue;
                }
            };
            let parsed = parse(feed.format, &text);
            let (kept, dropped) = sanitize(parsed.entries.clone(), &[], 190_000);
            let date = aifw_core::feed_health::declared_date(&text, now);
            let stale = aifw_core::feed_health::is_stale(None, date, now);
            println!(
                "{:<18} parsed {:>6} skipped {:>3} kept {:>6} dropped {:?}{}",
                feed.id,
                parsed.entries.len(),
                parsed.skipped,
                kept.len(),
                dropped,
                if stale { " STALE" } else { "" }
            );
            if kept.is_empty() && !KNOWN_STALE.contains(&feed.id.as_str()) {
                problems.push(format!("{}: no usable entries", feed.id));
            }
            if stale && !KNOWN_STALE.contains(&feed.id.as_str()) {
                problems.push(format!(
                    "{}: feed says it is more than 30 days old",
                    feed.id
                ));
            }
        }
        assert!(
            problems.is_empty(),
            "feed problems:\n{}",
            problems.join("\n")
        );
    }
}
