use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sqlx::sqlite::SqlitePool;
use tokio::process::Command;
use uuid::Uuid;

use crate::AppState;

// ============================================================
// DNS listen probe
// ============================================================
//
// After a service restart we want to confirm that :53 is actually answering
// queries, not just that the rc.d script exited 0. We build an SOA `.` query
// by hand (17 bytes — no DNS crate needed) and look for any non-error response.
// Both UDP and TCP are probed. UDP is the real success criterion — TCP status
// is reported but doesn't block the switch.

/// Wire-format DNS query for `SOA .` (root zone) with RD=1. 17 bytes total.
fn build_soa_root_query() -> Vec<u8> {
    let id: u16 = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0xBEEF)
        & 0xFFFF) as u16;
    let mut q = Vec::with_capacity(17);
    q.extend_from_slice(&id.to_be_bytes()); // transaction id
    q.extend_from_slice(&0x0100u16.to_be_bytes()); // flags: std query, RD=1
    q.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    q.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    q.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    q.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    q.push(0x00); // QNAME = . (root)
    q.extend_from_slice(&6u16.to_be_bytes()); // QTYPE = SOA
    q.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    q
}

/// A valid DNS response echoes our transaction id in the first 2 bytes
/// and has the QR (response) bit set in the flags.
fn response_matches(query: &[u8], resp: &[u8]) -> bool {
    resp.len() >= 12 && resp[0] == query[0] && resp[1] == query[1] && (resp[2] & 0x80) != 0
}

/// Single UDP probe against `addr` (e.g. "127.0.0.1:53") with the given timeout.
pub(crate) async fn probe_dns_udp_at(addr: &str, timeout: std::time::Duration) -> bool {
    let q = build_soa_root_query();
    let fut = async {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.ok()?;
        sock.connect(addr).await.ok()?;
        sock.send(&q).await.ok()?;
        let mut buf = [0u8; 512];
        let n = sock.recv(&mut buf).await.ok()?;
        Some(response_matches(&q, &buf[..n]))
    };
    matches!(tokio::time::timeout(timeout, fut).await, Ok(Some(true)))
}

pub(crate) async fn probe_dns_udp(timeout: std::time::Duration) -> bool {
    probe_dns_udp_at("127.0.0.1:53", timeout).await
}

/// Single TCP probe against `addr`. DNS over TCP prepends a 2-byte length field.
pub(crate) async fn probe_dns_tcp_at(addr: &str, timeout: std::time::Duration) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let q = build_soa_root_query();
    let fut = async {
        let mut stream = tokio::net::TcpStream::connect(addr).await.ok()?;
        let len = (q.len() as u16).to_be_bytes();
        stream.write_all(&len).await.ok()?;
        stream.write_all(&q).await.ok()?;
        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).await.ok()?;
        let rlen = u16::from_be_bytes(len_buf) as usize;
        if rlen == 0 || rlen > 4096 {
            return Some(false);
        }
        let mut buf = vec![0u8; rlen];
        stream.read_exact(&mut buf).await.ok()?;
        Some(response_matches(&q, &buf))
    };
    matches!(tokio::time::timeout(timeout, fut).await, Ok(Some(true)))
}

pub(crate) async fn probe_dns_tcp(timeout: std::time::Duration) -> bool {
    probe_dns_tcp_at("127.0.0.1:53", timeout).await
}

/// Poll UDP+TCP up to `deadline` total, 250 ms between attempts.
/// UDP success is the hard requirement; TCP is reported but doesn't gate.
pub(crate) async fn wait_for_dns_ready(deadline: std::time::Duration) -> (bool, bool) {
    let start = std::time::Instant::now();
    let per_try = std::time::Duration::from_millis(700);
    let mut udp_ok = false;
    let mut tcp_ok = false;
    while start.elapsed() < deadline {
        if !udp_ok {
            udp_ok = probe_dns_udp(per_try).await;
        }
        if !tcp_ok {
            tcp_ok = probe_dns_tcp(per_try).await;
        }
        if udp_ok && tcp_ok {
            break;
        }
        if udp_ok && start.elapsed() + per_try >= deadline {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    (udp_ok, tcp_ok)
}

/// Run a command with a 15-second timeout to prevent API hangs.
async fn run_cmd_timeout(program: &str, args: &[&str]) -> std::io::Result<std::process::Output> {
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        Command::new(program).args(args).output(),
    )
    .await
    .unwrap_or_else(|_| {
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "command timed out",
        ))
    })
}

/// Run a service command with timeout (no shell interpolation). Routes
/// through the `aifw-sudo-service` allowlist helper rather than the
/// broad `/usr/sbin/service *` grant (#204).
async fn service_cmd(service: &str, action: &str) {
    let _ = run_cmd_timeout(
        "/usr/local/bin/sudo",
        &["/usr/local/libexec/aifw-sudo-service", service, action],
    )
    .await;
}

/// Run sysrc safely without shell interpolation. Routes through the
/// narrow `aifw-sudo-sysrc` helper (#204).
async fn sysrc(setting: &str) {
    let _ = run_cmd_timeout(
        "/usr/local/bin/sudo",
        &["/usr/local/libexec/aifw-sudo-sysrc", setting],
    )
    .await;
}

/// Read a sysrc value — returns the raw value without the "key: " prefix.
async fn sysrc_get(key: &str) -> Option<String> {
    let out = run_cmd_timeout("/usr/sbin/sysrc", &["-n", key])
        .await
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

/// Set a sysrc key only if the current value differs from `value`.
///
/// Avoids pointless rewrites of /etc/rc.conf and makes log-grepping
/// effective — today's ops bug (#154) stemmed from unconditional writes
/// masking genuine state changes.
async fn sysrc_set_if_different(key: &str, value: &str) {
    if sysrc_get(key).await.as_deref() == Some(value) {
        return;
    }
    sysrc(&format!("{key}={value}")).await;
}

/// Copy a file to a destination via the `aifw-sudo-install` helper —
/// no shell interpolation (#204). Errors are returned and logged: this
/// used to discard them, which hid that rdns.toml was never on the
/// helper's allowlist (#783).
async fn sudo_copy(src: &str, dest: &str) -> Result<(), String> {
    match aifw_core::sudo::install(Some("0644"), None, None, src, dest).await {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => {
            let err = format!(
                "install {dest}: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            );
            tracing::error!(error = %err, "dns: writing config file failed");
            Err(err)
        }
        Err(e) => {
            tracing::error!(error = %e, dest, "dns: writing config file failed");
            Err(format!("install {dest}: {e}"))
        }
    }
}

/// Validate a domain name — alphanumeric, hyphens, dots only.
fn validate_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        && !domain.contains("..")
        && !domain.starts_with('-')
        && !domain.starts_with('.')
}

/// Sanitize a filename derived from a domain — strip anything that's not alphanumeric/hyphen/dot.
fn sanitize_zone_filename(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '.')
        .collect()
}

// ============================================================
// Types
// ============================================================

/// The resolver settings struct lives in aifw-core so config snapshots can
/// round-trip it as `FirewallConfig::dns_resolver` (#589). Same JSON shape
/// the `/api/v1/dns/resolver/config` endpoint has always spoken.
pub use aifw_core::config::DnsResolverSection as ResolverConfig;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct HostOverride {
    pub id: String,
    pub hostname: String,
    pub domain: String,
    pub record_type: String, // A, AAAA, MX, CNAME
    pub value: String,       // IP address or target
    pub mx_priority: Option<u16>,
    pub description: Option<String>,
    pub enabled: bool,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateHostOverride {
    pub hostname: String,
    pub domain: String,
    pub record_type: Option<String>,
    pub value: String,
    pub mx_priority: Option<u16>,
    pub description: Option<String>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct DomainOverride {
    pub id: String,
    pub domain: String,
    pub server: String, // IP:port of upstream DNS
    pub description: Option<String>,
    pub enabled: bool,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateDomainOverride {
    pub domain: String,
    pub server: String,
    pub description: Option<String>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct AccessListEntry {
    pub id: String,
    pub network: String, // CIDR
    pub action: String,  // allow, deny, refuse, allow_snoop
    pub description: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateAccessListEntry {
    pub network: String,
    pub action: String,
    pub description: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ResolverStatus {
    pub running: bool,
    pub version: String,
    pub total_hosts: usize,
    pub total_domains: usize,
    pub total_acls: usize,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub queries_total: u64,
    /// Which backend is actually answering on :53 — "rdns" | "unbound" | "none"
    pub backend: String,
    /// Live probe of 127.0.0.1:53 UDP
    pub listening_udp: bool,
    /// Live probe of 127.0.0.1:53 TCP
    pub listening_tcp: bool,
    /// Last successful or rolled-back switch timestamp (RFC3339)
    pub last_switch_at: Option<String>,
    /// "ok" | "ok_disabled" | "rolled_back: `<reason>`" | "failed: `<reason>`"
    pub last_switch_result: Option<String>,
    /// Mirrors the config value — when false, UDP/TCP fields fall back to
    /// service-running state and switch_backend skips the rollback check.
    pub probe_enabled: bool,
}

#[derive(Debug, Serialize)]
pub struct ApiResponse<T: Serialize> {
    pub data: T,
}
#[derive(Debug, Serialize)]
pub struct MessageResponse {
    pub message: String,
}

fn internal() -> StatusCode {
    StatusCode::INTERNAL_SERVER_ERROR
}
fn bad_request() -> StatusCode {
    StatusCode::BAD_REQUEST
}

// ============================================================
// DB Migration
// ============================================================

pub async fn migrate(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    // QUAL-C5: shared schema with aifw-setup
    sqlx::query(aifw_common::schemas::DNS_RESOLVER_CONFIG_CREATE)
        .execute(pool)
        .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS dns_host_overrides (
            id TEXT PRIMARY KEY, hostname TEXT NOT NULL, domain TEXT NOT NULL,
            record_type TEXT NOT NULL DEFAULT 'A', value TEXT NOT NULL,
            mx_priority INTEGER, description TEXT,
            enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL
        )
    "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS dns_domain_overrides (
            id TEXT PRIMARY KEY, domain TEXT NOT NULL, server TEXT NOT NULL,
            description TEXT, enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL
        )
    "#,
    )
    .execute(pool)
    .await?;

    // QUAL-C5: shared schema with aifw-setup. The shared version includes
    // an `enabled` column the previous in-place version was missing —
    // the ALTER TABLE just below brings already-deployed boxes up to date.
    sqlx::query(aifw_common::schemas::DNS_ACCESS_LISTS_CREATE)
        .execute(pool)
        .await?;
    aifw_core::schema::add_column_if_missing(
        pool,
        "dns_access_lists",
        "enabled",
        "INTEGER NOT NULL DEFAULT 1",
    )
    .await?;

    // Upgrade heal (v5.57.5): if forwarding is disabled but forwarding_servers
    // is populated, flip forwarding on. rDNS 1.12.8 has broken iterative
    // recursion — returns referrals instead of following them — so recursion-
    // only mode leaves LAN clients with 0-answer responses for anything not
    // cached. Forwarding to the user's configured upstreams is the only
    // working path until the rDNS recursion bug is fixed.
    //
    // Only runs if servers are already configured (forwarding_servers
    // non-empty). If an operator intentionally cleared both fields to
    // disable DNS entirely, we don't touch it.
    let fwd_enabled = sqlx::query_scalar::<_, String>(
        "SELECT value FROM dns_resolver_config WHERE key = 'forwarding_enabled'",
    )
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    let fwd_servers = sqlx::query_scalar::<_, String>(
        "SELECT value FROM dns_resolver_config WHERE key = 'forwarding_servers'",
    )
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    let servers_set = fwd_servers
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    if fwd_enabled.as_deref() == Some("false") && servers_set {
        let _ = sqlx::query(
            "INSERT OR REPLACE INTO dns_resolver_config (key, value) VALUES ('forwarding_enabled', 'true')"
        ).execute(pool).await;
        tracing::warn!(
            servers = fwd_servers.as_deref().unwrap_or(""),
            "auto-enabled DNS forwarding at migration: rDNS iterative recursion is broken in the shipped build; using forwarders to your configured upstreams"
        );
    }

    Ok(())
}

// ============================================================
// Config helpers
// ============================================================

pub(crate) async fn load_config(pool: &SqlitePool) -> ResolverConfig {
    let rows = sqlx::query_as::<_, (String, String)>("SELECT key, value FROM dns_resolver_config")
        .fetch_all(pool)
        .await
        .unwrap_or_default();
    let mut c = ResolverConfig::default();
    for (k, v) in rows {
        match k.as_str() {
            "backend" => c.backend = v,
            "enabled" => c.enabled = v == "true",
            "dhcp_domain" => c.dhcp_domain = v,
            "listen_interfaces" => {
                c.listen_interfaces = v
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            }
            "port" => c.port = v.parse().unwrap_or(53),
            "dnssec" => c.dnssec = v == "true",
            "dns64" => c.dns64 = v == "true",
            "dns64_prefix" => {
                if !v.is_empty() {
                    c.dns64_prefix = v
                }
            }
            "register_dhcp" => c.register_dhcp = v == "true",
            "local_zone_type" => c.local_zone_type = v,
            "outgoing_interface" => {
                c.outgoing_interface = if v.is_empty() { None } else { Some(v) }
            }
            "num_threads" => c.num_threads = v.parse().unwrap_or(2),
            "msg_cache_size" => c.msg_cache_size = v,
            "rrset_cache_size" => c.rrset_cache_size = v,
            "cache_max_ttl" => c.cache_max_ttl = v.parse().unwrap_or(86400),
            "cache_min_ttl" => c.cache_min_ttl = v.parse().unwrap_or(0),
            "prefetch" => c.prefetch = v == "true",
            "prefetch_key" => c.prefetch_key = v == "true",
            "infra_host_ttl" => c.infra_host_ttl = v.parse().unwrap_or(900),
            "unwanted_reply_threshold" => c.unwanted_reply_threshold = v.parse().unwrap_or(10000),
            "log_queries" => c.log_queries = v == "true",
            "log_replies" => c.log_replies = v == "true",
            "log_verbosity" => c.log_verbosity = v.parse().unwrap_or(1),
            "query_timeout_ms" => c.query_timeout_ms = v.parse().unwrap_or(0),
            "hide_identity" => c.hide_identity = v == "true",
            "hide_version" => c.hide_version = v == "true",
            "rebind_protection" => c.rebind_protection = v == "true",
            "private_addresses" => {
                c.private_addresses = v
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            }
            "forwarding_enabled" => c.forwarding_enabled = v == "true",
            "forwarding_servers" => {
                c.forwarding_servers = v
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            }
            "use_system_nameservers" => c.use_system_nameservers = v == "true",
            "dot_enabled" => c.dot_enabled = v == "true",
            "dot_upstream" => {
                c.dot_upstream = v
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            }
            "blocklists_enabled" => c.blocklists_enabled = v == "true",
            "blocklist_urls" => {
                c.blocklist_urls = v
                    .split('\n')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            }
            "whitelist" => {
                c.whitelist = v
                    .split('\n')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            }
            "blocklist_action" => c.blocklist_action = v,
            "blocklist_redirect_ip" => {
                c.blocklist_redirect_ip = if v.is_empty() { None } else { Some(v) }
            }
            "custom_options" => c.custom_options = v,
            "probe_enabled" => c.probe_enabled = v == "true",
            _ => {}
        }
    }
    c
}

async fn save_key(pool: &SqlitePool, key: &str, value: &str) {
    let _ = sqlx::query("INSERT OR REPLACE INTO dns_resolver_config (key, value) VALUES (?1, ?2)")
        .bind(key)
        .bind(value)
        .execute(pool)
        .await;
}

/// Persist a list of upstream DNS forwarders for the local rDNS resolver and
/// signal that an apply is pending. Validates each entry is a parseable IP.
///
/// This is the single seam used by the legacy `PUT /api/v1/dns` endpoint and
/// by the OPNsense importer's `apply_dns_servers`. Both used to write
/// `/etc/resolv.conf` directly, which bypassed rDNS entirely (the appliance's
/// own clients still went through 127.0.0.1, so RPZ / blocklists / query
/// logging silently lost coverage of the configured upstreams). Routing
/// through this helper writes the same `dns_resolver_config` keys the proper
/// `PUT /api/v1/dns/resolver/config` endpoint writes, so the actual rDNS
/// `forwarders = [...]` list reflects what the operator asked for.
pub async fn set_forwarders(state: &AppState, servers: &[String]) -> Result<(), StatusCode> {
    for s in servers {
        if s.parse::<std::net::IpAddr>().is_err() {
            return Err(StatusCode::BAD_REQUEST);
        }
    }
    let pool = &state.pool;
    save_key(pool, "forwarding_servers", &servers.join(",")).await;
    save_key(pool, "forwarding_enabled", bool_str(!servers.is_empty())).await;
    state.set_pending(|p| p.dns = true).await;
    Ok(())
}

async fn load_key(pool: &SqlitePool, key: &str) -> Option<String> {
    sqlx::query_as::<_, (String,)>("SELECT value FROM dns_resolver_config WHERE key = ?1")
        .bind(key)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .map(|(v,)| v)
}

fn bool_str(b: bool) -> &'static str {
    if b { "true" } else { "false" }
}

/// Generate unbound.conf from config + DB data
async fn generate_unbound_conf(pool: &SqlitePool) -> String {
    let c = load_config(pool).await;

    let interfaces: String = c
        .listen_interfaces
        .iter()
        .map(|i| format!("    interface: {}", i))
        .collect::<Vec<_>>()
        .join("\n");

    // chroot is intentionally empty — FreeBSD's local-unbound chroot dir is
    // created with only root.key/unbound.conf. Populating dev/ etc/ for a
    // real chroot would require nullmount or mknod and we already drop to
    // the unprivileged `unbound` user (see #155).
    //
    // do-daemonize must be yes so `service local_unbound start` returns
    // promptly — the rc.d script times out if the binary stays in
    // foreground (see #155).
    //
    // FreeBSD's base local-unbound is built without libevent; its builtin
    // mini-event loop caps at 1024 FDs total. outgoing-range is per-thread,
    // so scale it inversely with num-threads and reserve ~128 FDs for listen
    // sockets, pidfile, control socket, and logs. Clamp to a sane minimum.
    let threads = c.num_threads.max(1) as u32;
    let outgoing_range = ((1024u32.saturating_sub(128)) / threads).max(64);
    let mut server_lines = vec![
        "    username: unbound".to_string(),
        "    directory: /var/unbound".to_string(),
        "    chroot: \"\"".to_string(),
        "    pidfile: /var/run/local_unbound.pid".to_string(),
        "    auto-trust-anchor-file: /var/unbound/root.key".to_string(),
        format!("    port: {}", c.port),
        "    do-daemonize: yes".to_string(),
        format!("    outgoing-range: {}", outgoing_range),
        interfaces,
        "    access-control: 0.0.0.0/0 allow".to_string(),
        "    access-control: ::0/0 allow".to_string(),
        "    do-ip4: yes".to_string(),
        "    do-ip6: yes".to_string(),
        "    do-udp: yes".to_string(),
        "    do-tcp: yes".to_string(),
        format!(
            "    hide-identity: {}",
            if c.hide_identity { "yes" } else { "no" }
        ),
        format!(
            "    hide-version: {}",
            if c.hide_version { "yes" } else { "no" }
        ),
        format!("    prefetch: {}", if c.prefetch { "yes" } else { "no" }),
        format!(
            "    prefetch-key: {}",
            if c.prefetch_key { "yes" } else { "no" }
        ),
        format!("    num-threads: {}", c.num_threads),
        format!("    msg-cache-size: {}", c.msg_cache_size),
        format!("    rrset-cache-size: {}", c.rrset_cache_size),
        format!("    cache-max-ttl: {}", c.cache_max_ttl),
        format!("    cache-min-ttl: {}", c.cache_min_ttl),
        format!("    infra-host-ttl: {}", c.infra_host_ttl),
        format!(
            "    unwanted-reply-threshold: {}",
            c.unwanted_reply_threshold
        ),
        format!("    verbosity: {}", c.log_verbosity),
    ];

    if c.dnssec {
        server_lines
            .push("    auto-trust-anchor-file: /usr/local/etc/unbound/root.key".to_string());
    }

    if c.log_queries {
        server_lines.push("    log-queries: yes".to_string());
    }
    if c.log_replies {
        server_lines.push("    log-replies: yes".to_string());
    }

    if c.rebind_protection {
        for addr in &c.private_addresses {
            server_lines.push(format!("    private-address: {}", addr));
        }
    }

    if let Some(ref out_iface) = c.outgoing_interface {
        server_lines.push(format!("    outgoing-interface: {}", out_iface));
    }

    // Access lists from DB
    let acls = sqlx::query_as::<_, (String, String)>(
        "SELECT network, action FROM dns_access_lists ORDER BY rowid ASC",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    for (network, action) in &acls {
        server_lines.push(format!("    access-control: {} {}", network, action));
    }

    // Host overrides from DB
    let hosts = sqlx::query_as::<_, (String, String, String, String, Option<i64>)>(
        "SELECT hostname, domain, record_type, value, mx_priority FROM dns_host_overrides WHERE enabled = 1"
    ).fetch_all(pool).await.unwrap_or_default();

    let mut local_data_lines = Vec::new();
    for (hostname, domain, rtype, value, mx_pri) in &hosts {
        let fqdn = if domain.is_empty() {
            hostname.clone()
        } else {
            format!("{}.{}", hostname, domain)
        };
        match rtype.as_str() {
            "A" | "AAAA" => local_data_lines.push(format!(
                "    local-data: \"{} IN {} {}\"",
                fqdn, rtype, value
            )),
            "MX" => local_data_lines.push(format!(
                "    local-data: \"{} IN MX {} {}\"",
                fqdn,
                mx_pri.unwrap_or(10),
                value
            )),
            "CNAME" => {
                local_data_lines.push(format!("    local-data: \"{} IN CNAME {}\"", fqdn, value))
            }
            "TXT" => {
                local_data_lines.push(format!("    local-data: '{} IN TXT \"{}\"'", fqdn, value))
            }
            _ => {}
        }
        // Also add PTR for A records
        if rtype == "A" {
            let octets: Vec<&str> = value.split('.').collect();
            if octets.len() == 4 {
                let ptr = format!(
                    "{}.{}.{}.{}.in-addr.arpa",
                    octets[3], octets[2], octets[1], octets[0]
                );
                local_data_lines.push(format!("    local-data-ptr: \"{} {}\"", value, fqdn));
                let _ = ptr;
            }
        }
    }

    // DHCP lease registration (query rDHCP API for active leases)
    if c.register_dhcp
        && let Ok(output) = tokio::process::Command::new("curl")
            .args([
                "-sf",
                "--max-time",
                "3",
                "http://127.0.0.1:9967/api/v1/leases?state=bound&limit=10000",
            ])
            .output()
            .await
        && output.status.success()
    {
        let body = String::from_utf8_lossy(&output.stdout);
        if let Ok(leases) = serde_json::from_str::<Vec<serde_json::Value>>(&body) {
            for lease in &leases {
                let ip = lease["ip"].as_str().unwrap_or("");
                let hostname = lease["hostname"].as_str().unwrap_or("");
                if !ip.is_empty() && !hostname.is_empty() {
                    local_data_lines.push(format!("    local-data: \"{} IN A {}\"", hostname, ip));
                    local_data_lines.push(format!("    local-data-ptr: \"{} {}\"", ip, hostname));
                }
            }
        }
    }

    // Domain overrides (forward zones)
    let domains = sqlx::query_as::<_, (String, String)>(
        "SELECT domain, server FROM dns_domain_overrides WHERE enabled = 1 ORDER BY domain, server",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let mut forward_zones = Vec::new();
    if c.dot_enabled && !c.dot_upstream.is_empty() {
        // Forward all queries via DoT
        let mut zone =
            String::from("forward-zone:\n    name: \".\"\n    forward-tls-upstream: yes\n");
        for upstream in &c.dot_upstream {
            zone.push_str(&format!("    forward-addr: {}\n", upstream));
        }
        forward_zones.push(zone);
    } else if c.forwarding_enabled {
        // Plain DNS forwarding
        let mut addrs: Vec<String> = c
            .forwarding_servers
            .iter()
            .filter(|s| !s.is_empty())
            .cloned()
            .collect();
        if c.use_system_nameservers
            && let Ok(resolv) = std::fs::read_to_string("/etc/resolv.conf")
        {
            for line in resolv.lines() {
                let line = line.trim();
                if let Some(ns) = line.strip_prefix("nameserver") {
                    let ns = ns.trim();
                    if ns != "127.0.0.1" && ns != "::1" && !addrs.contains(&ns.to_string()) {
                        addrs.push(ns.to_string());
                    }
                }
            }
        }
        if !addrs.is_empty() {
            let mut zone = String::from("forward-zone:\n    name: \".\"\n    forward-first: yes\n");
            for addr in &addrs {
                zone.push_str(&format!("    forward-addr: {}\n", addr));
            }
            forward_zones.push(zone);
        }
    }

    for (domain, server) in &domains {
        forward_zones.push(format!(
            "forward-zone:\n    name: \"{}\"\n    forward-addr: {}\n",
            domain, server
        ));
    }

    // Custom options
    let custom = if c.custom_options.is_empty() {
        String::new()
    } else {
        format!(
            "\n    # Custom options\n{}",
            c.custom_options
                .lines()
                .map(|l| format!("    {}", l))
                .collect::<Vec<_>>()
                .join("\n")
        )
    };

    // remote-control over a unix socket in /var/unbound (owned by the unbound
    // user) — needed so FreeBSD's rc.d poststart `unbound-control status`
    // probe succeeds. Without this, `service local_unbound start` reports
    // "giving up" even though the daemon is running fine.
    let remote_control = "\nremote-control:\n    control-enable: yes\n    control-interface: /var/unbound/unbound.ctl\n";

    format!(
        "# AiFw Unbound Configuration — Auto-generated\n# Do not edit manually\n\nserver:\n{}\n{}{}\n{}\n{}\n",
        server_lines.join("\n"),
        local_data_lines.join("\n"),
        custom,
        remote_control,
        forward_zones.join("\n"),
    )
}

// ============================================================
// rDNS TOML + Zone Generation
// ============================================================

/// Generate rDNS TOML configuration from the shared DB config.
async fn generate_rdns_conf(pool: &SqlitePool) -> String {
    let c = load_config(pool).await;

    let hosts_count =
        sqlx::query_as::<_, (i64,)>("SELECT COUNT(*) FROM dns_host_overrides WHERE enabled=1")
            .fetch_one(pool)
            .await
            .map(|r| r.0)
            .unwrap_or(0);
    let need_auth = hosts_count > 0 || c.register_dhcp;

    // IPv6 addresses need brackets in a socket address (`[::]:53`); the
    // bare form (`:::53`) doesn't parse and rDNS refuses to start (#781).
    let listen_udp: Vec<String> = c
        .listen_interfaces
        .iter()
        .map(|i| {
            let host = i.trim().trim_matches(['[', ']']);
            if host.contains(':') {
                format!("\"[{}]:{}\"", host, c.port)
            } else {
                format!("\"{}:{}\"", host, c.port)
            }
        })
        .collect();
    let listen_tcp = listen_udp.clone();

    let mode = if need_auth { "both" } else { "resolver" };

    let mut toml = String::from("# AiFw rDNS Configuration — Auto-generated\n\n");

    // [server]
    // PID file managed by daemon(8) wrapper — rDNS internal pidfile disabled
    toml.push_str(&format!(
        "[server]\nmode = \"{}\"\nuser = \"rdns\"\ngroup = \"rdns\"\npidfile = \"/dev/null\"\n\n",
        mode
    ));

    // [listeners]
    toml.push_str(&format!(
        "[listeners]\nudp = [{}]\ntcp = [{}]\n\n",
        listen_udp.join(", "),
        listen_tcp.join(", ")
    ));

    // [cache]
    toml.push_str(&format!(
        "[cache]\nmax_entries = 1000000\nmax_ttl = {}\nmin_ttl = {}\nnegative_ttl = 300\n\n",
        c.cache_max_ttl, c.cache_min_ttl
    ));

    // [resolver]
    toml.push_str("[resolver]\n");
    if c.forwarding_enabled && !c.forwarding_servers.is_empty() {
        let fwd: Vec<String> = c
            .forwarding_servers
            .iter()
            .map(|s| format!("\"{}\"", s))
            .collect();
        toml.push_str(&format!("forwarders = [{}]\n", fwd.join(", ")));
    } else {
        toml.push_str("forwarders = []\n");
    }
    toml.push_str(&format!(
        "dnssec = {}\nqname_minimization = true\n",
        c.dnssec
    ));
    // DNS64 (RFC 6147, #531): emit only when enabled; the prefix must match
    // the NAT64 rule prefix for the combined workflow to function. Re-check
    // the prefix here too — the handler validates on save, but a restored
    // legacy value must never reach the root-managed TOML unparsed.
    if c.dns64 {
        match validate_dns64_prefix(&c.dns64_prefix) {
            Ok(()) => toml.push_str(&format!(
                "dns64 = true\ndns64_prefix = \"{}\"\n",
                c.dns64_prefix
            )),
            Err(e) => {
                tracing::warn!(error = %e, "dns64 enabled but prefix invalid; omitting from rdns.toml")
            }
        }
    }
    if c.query_timeout_ms > 0 {
        toml.push_str(&format!("query_timeout_ms = {}\n", c.query_timeout_ms));
    }

    // Per-domain forward zones
    let domains = sqlx::query_as::<_, (String, String)>(
        "SELECT domain, server FROM dns_domain_overrides WHERE enabled = 1 ORDER BY domain, server",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    if !domains.is_empty() {
        toml.push('\n');
        for (domain, server) in &domains {
            // Extract IP from "IP:port" or just "IP"
            let ip = if server.contains(':') {
                server.split(':').next().unwrap_or(server)
            } else {
                server.as_str()
            };
            toml.push_str(&format!(
                "[[resolver.forward_zones]]\nname = \"{}\"\nforwarders = [\"{}\"]\n\n",
                domain, ip
            ));
        }
    }
    toml.push('\n');

    // [authoritative]
    if need_auth {
        toml.push_str("[authoritative]\nsource = \"zone-files\"\ndirectory = \"/usr/local/etc/rdns/zones\"\n\n");
    } else {
        toml.push_str("[authoritative]\nsource = \"none\"\n\n");
    }

    // [control]
    toml.push_str("[control]\nsocket = \"/var/run/rdns/control.sock\"\n\n");

    // [metrics]
    toml.push_str("[metrics]\nenabled = true\naddress = \"127.0.0.1:9153\"\n\n");

    // [logging] — query_log emits one INFO line per query from rDNS'
    // listeners (src/qname/qtype/rcode/transport). This is separate from
    // raising level=debug, which only exposes resolver-internal diagnostics.
    let level = if c.log_verbosity >= 2 {
        "debug"
    } else {
        "info"
    };
    toml.push_str(&format!(
        "[logging]\nlevel = \"{}\"\nformat = \"text\"\nquery_log = {}\n\n",
        level,
        if c.log_queries { "true" } else { "false" }
    ));

    // [security] — always an explicit recursion allow-list: rDNS treats an
    // empty one as an open resolver (#721).
    let allow: Vec<String> = crate::dns_recursion::allow_list(pool)
        .await
        .iter()
        .map(|n| format!("\"{n}\""))
        .collect();
    toml.push_str(&format!(
        "[security]\nsandbox = false\nrate_limit = 1000\nallow_recursion = [{}]\n\n",
        allow.join(", ")
    ));

    // [rpz] — host overrides (rewrites) + blocklists
    let host_count: i64 =
        sqlx::query_as::<_, (i64,)>("SELECT COUNT(*) FROM dns_host_overrides WHERE enabled = 1")
            .fetch_one(pool)
            .await
            .map(|r| r.0)
            .unwrap_or(0);
    if host_count > 0 {
        toml.push_str(
            "[[rpz.zones]]\nname = \"rpz.hosts\"\nfile = \"/usr/local/etc/rdns/rpz/hosts.rpz\"\n\n",
        );
    }
    if c.blocklists_enabled && !c.blocklist_urls.is_empty() {
        toml.push_str("[[rpz.zones]]\nname = \"rpz.blocklist\"\nfile = \"/usr/local/etc/rdns/rpz/blocklist.rpz\"\n\n");
    }

    toml
}

/// Generate RFC 1035 zone files for rDNS from host overrides + DHCP leases.
/// Returns Vec<(filename, content)>.
async fn generate_rdns_zones(pool: &SqlitePool) -> Vec<(String, String)> {
    let c = load_config(pool).await;
    let mut zones = Vec::new();
    let serial = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    // Collect host overrides grouped by domain
    let hosts = sqlx::query_as::<_, (String, String, String, String, Option<i64>)>(
        "SELECT hostname, domain, record_type, value, mx_priority FROM dns_host_overrides WHERE enabled = 1"
    ).fetch_all(pool).await.unwrap_or_default();

    let mut domain_records: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    let mut ptr_records: Vec<String> = Vec::new();

    for (hostname, domain, rtype, value, mx_pri) in &hosts {
        let domain_key = if domain.is_empty() {
            "local".to_string()
        } else {
            domain.clone()
        };
        let entry = domain_records.entry(domain_key.clone()).or_default();
        let name = hostname.clone();
        match rtype.as_str() {
            "A" => {
                entry.push(format!("{:<24} IN A       {}", name, value));
                // PTR record
                let octets: Vec<&str> = value.split('.').collect();
                if octets.len() == 4 {
                    let fqdn = if domain.is_empty() {
                        hostname.clone()
                    } else {
                        format!("{}.{}", hostname, domain)
                    };
                    // Exactly one trailing dot (#783): this used to render
                    // `host.domain...`, which rDNS 1.21.0 rejects — and
                    // with it the whole reverse zone.
                    ptr_records.push(format!(
                        "{}.{}.{}.{}.in-addr.arpa. IN PTR {}{}",
                        octets[3],
                        octets[2],
                        octets[1],
                        octets[0],
                        fqdn,
                        if fqdn.ends_with('.') { "" } else { "." }
                    ));
                }
            }
            "AAAA" => entry.push(format!("{:<24} IN AAAA    {}", name, value)),
            "CNAME" => entry.push(format!("{:<24} IN CNAME   {}", name, value)),
            "MX" => entry.push(format!(
                "{:<24} IN MX      {} {}",
                name,
                mx_pri.unwrap_or(10),
                value
            )),
            "TXT" => entry.push(format!("{:<24} IN TXT     \"{}\"", name, value)),
            _ => {}
        }
    }

    // Host overrides are emitted as RPZ rewrites (see generate_rdns_hosts_rpz)
    // rather than authoritative zones, so a single override like
    // aifw.example.com doesn't make rDNS authoritative for the entire
    // example.com domain and black-hole every other name under it.
    let _ = domain_records;

    // DHCP lease zone
    if c.register_dhcp {
        let dhcp_domain = if c.dhcp_domain.is_empty() {
            "local".to_string()
        } else {
            c.dhcp_domain.clone()
        };
        if let Ok(output) = tokio::process::Command::new("curl")
            .args([
                "-sf",
                "--max-time",
                "3",
                "http://127.0.0.1:9967/api/v1/leases?state=bound&limit=10000",
            ])
            .output()
            .await
            && output.status.success()
        {
            let body = String::from_utf8_lossy(&output.stdout);
            if let Ok(leases) = serde_json::from_str::<Vec<serde_json::Value>>(&body) {
                let mut zone = format!(
                    "$TTL 60\n$ORIGIN {}.\n@ IN SOA ns1.{d}. admin.{d}. {s} 3600 900 604800 60\n  IN NS  ns1.{d}.\n",
                    dhcp_domain,
                    d = dhcp_domain,
                    s = serial
                );
                for lease in &leases {
                    let ip = lease["ip"].as_str().unwrap_or("");
                    let hostname = lease["hostname"].as_str().unwrap_or("");
                    if !ip.is_empty() && !hostname.is_empty() {
                        // Sanitize hostname (no dots, lowercase)
                        let safe_host = hostname
                            .split('.')
                            .next()
                            .unwrap_or(hostname)
                            .to_lowercase();
                        zone.push_str(&format!("{:<24} IN A       {}\n", safe_host, ip));
                        // PTR
                        let octets: Vec<&str> = ip.split('.').collect();
                        if octets.len() == 4 {
                            ptr_records.push(format!(
                                "{}.{}.{}.{}.in-addr.arpa. IN PTR {}.{}.",
                                octets[3], octets[2], octets[1], octets[0], safe_host, dhcp_domain
                            ));
                        }
                    }
                }
                zones.push((format!("dhcp.{}.zone", dhcp_domain), zone));
            }
        }
    }

    // Reverse (PTR) zone — group by /24 subnet
    if !ptr_records.is_empty() {
        let mut reverse_zones: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        for ptr in &ptr_records {
            // ptr looks like "X.C.B.A.in-addr.arpa. IN PTR host.domain."
            let parts: Vec<&str> = ptr.split('.').collect();
            if parts.len() >= 6 {
                let zone_key = format!("{}.{}.{}.in-addr.arpa", parts[1], parts[2], parts[3]);
                reverse_zones.entry(zone_key).or_default().push(ptr.clone());
            }
        }
        for (zone_name, records) in &reverse_zones {
            let mut zone = format!(
                "$TTL 300\n$ORIGIN {}.\n@ IN SOA ns1.aifw.local. admin.aifw.local. {} 3600 900 604800 300\n  IN NS  ns1.aifw.local.\n",
                zone_name, serial
            );
            for record in records {
                // Extract just the host part relative to the zone
                let parts: Vec<&str> = record.splitn(2, ".in-addr.arpa").collect();
                if let Some(host_part) = parts.first() {
                    let zone_origin = format!(".{}", zone_name);
                    let relative = host_part
                        .strip_suffix(&zone_origin.replace(".in-addr.arpa", ""))
                        .unwrap_or(host_part);
                    // Just write the full record
                    zone.push_str(record);
                    zone.push('\n');
                    let _ = relative;
                }
            }
            zones.push((format!("{}.zone", zone_name), zone));
        }
    }

    zones
}

/// Generate an RPZ zone that rewrites host overrides (A/AAAA/CNAME) to the
/// configured values without making rDNS authoritative for the parent domain.
/// Queries for unlisted names fall through to forwarders / recursion.
async fn generate_rdns_hosts_rpz(pool: &SqlitePool) -> Option<String> {
    let hosts = sqlx::query_as::<_, (String, String, String, String)>(
        "SELECT hostname, domain, record_type, value FROM dns_host_overrides WHERE enabled = 1",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    if hosts.is_empty() {
        return None;
    }

    let serial = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut zone = format!(
        "$TTL 60\n@ IN SOA localhost. admin.localhost. {} 3600 900 604800 60\n  IN NS  localhost.\n",
        serial
    );

    for (hostname, domain, rtype, value) in &hosts {
        let fqdn = if domain.is_empty() {
            hostname.clone()
        } else {
            format!("{}.{}", hostname, domain)
        };
        match rtype.as_str() {
            "A" => zone.push_str(&format!("{} A {}\n", fqdn, value)),
            "AAAA" => zone.push_str(&format!("{} AAAA {}\n", fqdn, value)),
            "CNAME" => zone.push_str(&format!("{} CNAME {}\n", fqdn, value)),
            // MX / TXT aren't supported by rDNS's RPZ engine as rewrites;
            // skip silently — these are rare for host overrides.
            _ => {}
        }
    }

    Some(zone)
}

/// Download blocklists and generate an RPZ zone file for rDNS.
async fn generate_rdns_rpz(pool: &SqlitePool) -> Option<String> {
    let c = load_config(pool).await;
    if !c.blocklists_enabled || c.blocklist_urls.is_empty() {
        return None;
    }

    let serial = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut zone = format!(
        "$TTL 300\n@ IN SOA localhost. admin.localhost. {} 3600 900 604800 300\n  IN NS  localhost.\n",
        serial
    );

    // Whitelist entries (passthru)
    for domain in &c.whitelist {
        let d = domain.trim().trim_end_matches('.');
        if !d.is_empty() {
            zone.push_str(&format!("{} CNAME rpz-passthru.\n", d));
        }
    }

    // Download and parse blocklists
    for url in &c.blocklist_urls {
        if url.trim().is_empty() {
            continue;
        }
        let output = tokio::process::Command::new("curl")
            .args(["-sf", "--max-time", "30", url.trim()])
            .output()
            .await;
        if let Ok(o) = output
            && o.status.success()
        {
            let body = String::from_utf8_lossy(&o.stdout);
            for line in body.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
                    continue;
                }
                // hosts file format: "0.0.0.0 domain" or "127.0.0.1 domain" or just "domain"
                let domain = if line.starts_with("0.0.0.0") || line.starts_with("127.0.0.1") {
                    line.split_whitespace().nth(1).unwrap_or("")
                } else {
                    line.split_whitespace().next().unwrap_or("")
                };
                let domain = domain.trim().trim_end_matches('.');
                if domain.is_empty() || domain == "localhost" || domain == "local" {
                    continue;
                }
                match c.blocklist_action.as_str() {
                    "redirect" => {
                        let ip = c.blocklist_redirect_ip.as_deref().unwrap_or("0.0.0.0");
                        zone.push_str(&format!("{} A {}\n", domain, ip));
                    }
                    _ => zone.push_str(&format!("{} CNAME .\n", domain)),
                }
            }
        }
    }

    Some(zone)
}

// ============================================================
// Handlers
// ============================================================

pub async fn resolver_status(
    State(state): State<AppState>,
) -> Result<Json<ResolverStatus>, StatusCode> {
    let config = load_config(&state.pool).await;
    let is_rdns = config.backend == "rdns";

    let service_name = if is_rdns { "rdns" } else { "local_unbound" };
    let running = aifw_core::sudo::service(service_name, "status")
        .await
        .map(|o| o.status.success())
        .unwrap_or(false);

    let version = if is_rdns {
        // rDNS doesn't accept `--version` (errors with "unexpected argument").
        // Ask the control socket instead — it answers the `version` command
        // with a string like "rDNS 1.11.2". Use a short timeout so a wedged
        // rDNS doesn't slow down the status page.
        async fn rdns_version_via_socket() -> Option<String> {
            use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
            let stream = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                tokio::net::UnixStream::connect("/var/run/rdns/control.sock"),
            )
            .await
            .ok()?
            .ok()?;
            let (reader, mut writer) = stream.into_split();
            writer.write_all(b"version\n").await.ok()?;
            writer.flush().await.ok()?;
            let mut br = BufReader::new(reader);
            let mut line = String::new();
            let _: usize =
                tokio::time::timeout(std::time::Duration::from_secs(2), br.read_line(&mut line))
                    .await
                    .ok()?
                    .ok()?;
            let v = line.trim().to_string();
            if v.is_empty() { None } else { Some(v) }
        }
        rdns_version_via_socket()
            .await
            .unwrap_or_else(|| "rDNS".to_string())
    } else {
        let v = Command::new("unbound")
            .arg("-V")
            .output()
            .await
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string()
            })
            .unwrap_or_default();
        if v.is_empty() {
            "Unbound".to_string()
        } else {
            v
        }
    };

    let hosts = sqlx::query_as::<_, (i64,)>("SELECT COUNT(*) FROM dns_host_overrides")
        .fetch_one(&state.pool)
        .await
        .map(|r| r.0 as usize)
        .unwrap_or(0);
    let domains = sqlx::query_as::<_, (i64,)>("SELECT COUNT(*) FROM dns_domain_overrides")
        .fetch_one(&state.pool)
        .await
        .map(|r| r.0 as usize)
        .unwrap_or(0);
    let acls = sqlx::query_as::<_, (i64,)>("SELECT COUNT(*) FROM dns_access_lists")
        .fetch_one(&state.pool)
        .await
        .map(|r| r.0 as usize)
        .unwrap_or(0);

    let (cache_hits, cache_misses, queries_total) = if is_rdns {
        // rDNS stats via control socket
        Command::new("/usr/local/sbin/rdns-control")
            .args(["--socket", "/var/run/rdns/control.sock", "stats"])
            .output()
            .await
            .map(|o| {
                let s = String::from_utf8_lossy(&o.stdout);
                let mut hits = 0u64;
                let mut misses = 0u64;
                for line in s.lines() {
                    let parts: Vec<&str> = line.split('=').collect();
                    if parts.len() == 2 {
                        let val: u64 = parts[1].trim().parse().unwrap_or(0);
                        match parts[0].trim() {
                            "cache.hits" => hits = val,
                            "cache.misses" => misses = val,
                            _ => {}
                        }
                    }
                }
                (hits, misses, hits + misses)
            })
            .unwrap_or((0, 0, 0))
    } else {
        Command::new("/usr/local/bin/sudo")
            .args(["/usr/local/sbin/unbound-control", "stats_noreset"])
            .output()
            .await
            .map(|o| {
                let s = String::from_utf8_lossy(&o.stdout);
                let mut hits = 0u64;
                let mut misses = 0u64;
                let mut total = 0u64;
                for line in s.lines() {
                    if line.starts_with("total.num.cachehits=") {
                        hits = line
                            .split('=')
                            .nth(1)
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(0);
                    }
                    if line.starts_with("total.num.cachemiss=") {
                        misses = line
                            .split('=')
                            .nth(1)
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(0);
                    }
                    if line.starts_with("total.num.queries=") {
                        total = line
                            .split('=')
                            .nth(1)
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(0);
                    }
                }
                (hits, misses, total)
            })
            .unwrap_or((0, 0, 0))
    };

    // Live port-53 probe (short per-attempt timeout — status is called often).
    // Skipped when the operator has disabled probing — avoids false-negative
    // "silent" banners if the probe itself misbehaves.
    let (listening_udp, listening_tcp) = if config.probe_enabled {
        tokio::join!(
            probe_dns_udp(std::time::Duration::from_millis(500)),
            probe_dns_tcp(std::time::Duration::from_millis(500)),
        )
    } else {
        (running, running) // best available signal — service-running
    };

    let last_applied = load_key(&state.pool, "last_applied_backend")
        .await
        .filter(|s| !s.is_empty());
    let last_switch_at = load_key(&state.pool, "last_switch_at").await;
    let last_switch_result = load_key(&state.pool, "last_switch_result").await;

    // Report the backend that's actually running. Fall back to the DB's
    // desired value if we've never applied.
    let backend_reported = last_applied
        .clone()
        .unwrap_or_else(|| config.backend.clone());

    Ok(Json(ResolverStatus {
        running,
        version,
        total_hosts: hosts,
        total_domains: domains,
        total_acls: acls,
        cache_hits,
        cache_misses,
        queries_total,
        backend: backend_reported,
        listening_udp,
        listening_tcp,
        last_switch_at,
        last_switch_result,
        probe_enabled: config.probe_enabled,
    }))
}

pub async fn get_config_handler(
    State(state): State<AppState>,
) -> Result<Json<ResolverConfig>, StatusCode> {
    Ok(Json(load_config(&state.pool).await))
}

/// Validate a `dns64_prefix` value: an IPv6 address or `addr/96` (only /96
/// is supported — the same rule rDNS enforces). The value is interpolated
/// into the root-managed rdns.toml, so anything that doesn't parse is
/// rejected outright rather than escaped (#531 review M1: a quote+newline
/// payload could otherwise inject arbitrary config sections).
pub(crate) fn validate_dns64_prefix(s: &str) -> Result<(), String> {
    let (addr, len) = match s.split_once('/') {
        Some((a, l)) => (a, l),
        None => (s, "96"),
    };
    if len.trim() != "96" {
        return Err(format!(
            "dns64_prefix must be an IPv6 /96 prefix (e.g. 64:ff9b::/96), got '{s}'"
        ));
    }
    if addr.trim().parse::<std::net::Ipv6Addr>().is_err() {
        return Err(format!("dns64_prefix is not a valid IPv6 prefix: '{s}'"));
    }
    Ok(())
}

pub async fn update_config_handler(
    State(state): State<AppState>,
    Json(c): Json<ResolverConfig>,
) -> Result<Json<MessageResponse>, (StatusCode, Json<MessageResponse>)> {
    if let Err(msg) = validate_dns64_prefix(&c.dns64_prefix) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(MessageResponse { message: msg }),
        ));
    }
    let mut conn = state.pool.acquire().await.map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(MessageResponse {
                message: "database unavailable".to_string(),
            }),
        )
    })?;
    save_config_on(&mut conn, &c).await.map_err(|e| {
        tracing::error!(error = %e, "resolver config save failed");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(MessageResponse {
                message: "resolver config save failed".to_string(),
            }),
        )
    })?;
    state.set_pending(|p| p.dns = true).await;
    Ok(Json(MessageResponse {
        message: "DNS resolver config saved".to_string(),
    }))
}

/// Persist every `ResolverConfig` field into `dns_resolver_config`. Shared
/// by the `PUT /dns/resolver/config` handler and the backup restore path
/// (#589) — the latter runs it on the restore transaction, so this takes a
/// connection rather than the pool.
pub(crate) async fn save_config_on(
    conn: &mut sqlx::SqliteConnection,
    c: &ResolverConfig,
) -> Result<(), sqlx::Error> {
    for (k, v) in [
        ("backend", c.backend.clone()),
        ("enabled", bool_str(c.enabled).to_string()),
        ("dhcp_domain", c.dhcp_domain.clone()),
        ("listen_interfaces", c.listen_interfaces.join(",")),
        ("port", c.port.to_string()),
        ("dnssec", bool_str(c.dnssec).to_string()),
        ("dns64", bool_str(c.dns64).to_string()),
        ("dns64_prefix", c.dns64_prefix.clone()),
        ("register_dhcp", bool_str(c.register_dhcp).to_string()),
        ("local_zone_type", c.local_zone_type.clone()),
        (
            "outgoing_interface",
            c.outgoing_interface.clone().unwrap_or_default(),
        ),
        ("num_threads", c.num_threads.to_string()),
        ("msg_cache_size", c.msg_cache_size.clone()),
        ("rrset_cache_size", c.rrset_cache_size.clone()),
        ("cache_max_ttl", c.cache_max_ttl.to_string()),
        ("cache_min_ttl", c.cache_min_ttl.to_string()),
        ("prefetch", bool_str(c.prefetch).to_string()),
        ("prefetch_key", bool_str(c.prefetch_key).to_string()),
        ("infra_host_ttl", c.infra_host_ttl.to_string()),
        (
            "unwanted_reply_threshold",
            c.unwanted_reply_threshold.to_string(),
        ),
        ("log_queries", bool_str(c.log_queries).to_string()),
        ("log_replies", bool_str(c.log_replies).to_string()),
        ("log_verbosity", c.log_verbosity.to_string()),
        ("query_timeout_ms", c.query_timeout_ms.to_string()),
        ("hide_identity", bool_str(c.hide_identity).to_string()),
        ("hide_version", bool_str(c.hide_version).to_string()),
        (
            "rebind_protection",
            bool_str(c.rebind_protection).to_string(),
        ),
        ("private_addresses", c.private_addresses.join(",")),
        (
            "forwarding_enabled",
            bool_str(c.forwarding_enabled).to_string(),
        ),
        ("forwarding_servers", c.forwarding_servers.join(",")),
        (
            "use_system_nameservers",
            bool_str(c.use_system_nameservers).to_string(),
        ),
        ("dot_enabled", bool_str(c.dot_enabled).to_string()),
        ("dot_upstream", c.dot_upstream.join(",")),
        (
            "blocklists_enabled",
            bool_str(c.blocklists_enabled).to_string(),
        ),
        ("blocklist_urls", c.blocklist_urls.join("\n")),
        ("whitelist", c.whitelist.join("\n")),
        ("blocklist_action", c.blocklist_action.clone()),
        (
            "blocklist_redirect_ip",
            c.blocklist_redirect_ip.clone().unwrap_or_default(),
        ),
        ("custom_options", c.custom_options.clone()),
        ("probe_enabled", bool_str(c.probe_enabled).to_string()),
    ] {
        sqlx::query("INSERT OR REPLACE INTO dns_resolver_config (key, value) VALUES (?1, ?2)")
            .bind(k)
            .bind(v)
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

// ============================================================
// Backend switch — safe, probed, auto-rollback
// ============================================================

#[derive(Debug, Serialize)]
pub struct ApplyReport {
    pub backend: String, // what's actually running now
    pub enabled: bool,
    pub probe_udp: bool,
    pub probe_tcp: bool,
    pub rolled_back: bool,
    pub previous: Option<String>, // what was running before the switch attempt
    pub message: String,
}

fn backend_service(b: &str) -> Option<(&'static str, &'static str)> {
    match b {
        "rdns" => Some(("rdns", "rdns_enable")),
        "unbound" => Some(("local_unbound", "local_unbound_enable")),
        _ => None,
    }
}

/// Live rDNS config file.
const RDNS_CONF: &str = "/usr/local/etc/rdns/rdns.toml";

/// Bring the live rDNS config in line with what this release generates,
/// at API start (#781). Config files were only rewritten when an operator
/// applied DNS settings, so an appliance kept whatever an older release
/// wrote — e.g. no `[security] allow_recursion`, which rDNS 1.21.0 turns
/// into "recursion for loopback only": every LAN client gets REFUSED.
///
/// Only acts when rDNS is the enabled backend. The candidate is checked
/// with `rdns --check-config` first (rDNS 1.21.0 refuses unknown keys at
/// startup); a config it rejects is never installed. When the file is
/// unchanged nothing is written and rDNS isn't restarted.
pub async fn reconcile_rdns_config(state: &AppState) {
    if sysrc_get("rdns_enable").await.as_deref() != Some("YES") {
        return;
    }
    let wanted = generate_rdns_conf(&state.pool).await;
    let current = tokio::fs::read_to_string(RDNS_CONF)
        .await
        .unwrap_or_default();
    if current == wanted {
        return;
    }
    if let Err(e) = check_rdns_config(&wanted).await {
        tracing::error!(error = %e, "rdns: regenerated config fails rdns --check-config; keeping the installed one");
        return;
    }
    if let Err(code) = write_backend_config_files(state, "rdns").await {
        tracing::error!(%code, "rdns: writing the regenerated config failed");
        return;
    }
    // Trust the file, not the write call (#783: a refused install used to
    // be reported as a successful refresh).
    if tokio::fs::read_to_string(RDNS_CONF)
        .await
        .unwrap_or_default()
        != wanted
    {
        tracing::error!("rdns: config still differs after writing it; not restarting rdns");
        return;
    }
    let restart = aifw_core::sudo::service("rdns", "restart").await;
    if aifw_core::sudo::warn_on_fail("rdns: restart after config refresh", &restart) {
        tracing::info!("rdns: config refreshed to this release's format and rdns restarted");
    }
}

/// Validate a candidate rdns.toml with the installed rDNS. An rDNS that
/// predates `--check-config` can't judge it; that isn't an error.
async fn check_rdns_config(conf: &str) -> Result<(), String> {
    let dir =
        std::env::temp_dir().join(format!("aifw-rdns-check-{}", uuid::Uuid::new_v4().simple()));
    tokio::fs::create_dir(&dir)
        .await
        .map_err(|e| e.to_string())?;
    let path = dir.join("rdns.toml");
    let res = async {
        tokio::fs::write(&path, conf)
            .await
            .map_err(|e| e.to_string())?;
        let path = path.to_string_lossy().into_owned();
        run_cmd_timeout(
            "/usr/local/sbin/rdns",
            &["--check-config", "--config", &path],
        )
        .await
        .map_err(|e| e.to_string())
    }
    .await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
    let out = res?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    if stderr.contains("unexpected argument")
        || stderr.contains("--check-config") && stderr.contains("unrecognized")
    {
        return Ok(());
    }
    Err(stderr.trim().to_string())
}

/// Remove zone files that the current config no longer generates (#783).
/// Replaces a `sudo find … -delete` that sudoers never granted, so stale
/// zones were never cleaned up. Only removes stale files, so a zone being
/// rewritten is never briefly missing.
async fn remove_stale_rdns_zones(zones: &[(String, String)]) {
    let keep: std::collections::HashSet<String> = zones
        .iter()
        .map(|(f, _)| sanitize_zone_filename(f))
        .collect();
    let Ok(mut dir) = tokio::fs::read_dir("/usr/local/etc/rdns/zones").await else {
        return;
    };
    while let Ok(Some(entry)) = dir.next_entry().await {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.ends_with(".zone") || keep.contains(&name) || sanitize_zone_filename(&name) != name
        {
            continue;
        }
        let path = format!("/usr/local/etc/rdns/zones/{name}");
        let res = aifw_core::sudo::rm(&["-f", &path]).await;
        aifw_core::sudo::warn_on_fail("rdns: remove stale zone file", &res);
    }
}

/// Write config files for a backend. Does not touch services.
async fn write_backend_config_files(state: &AppState, backend: &str) -> Result<(), StatusCode> {
    match backend {
        "unbound" => {
            let conf = generate_unbound_conf(&state.pool).await;
            let tmp_path = "/tmp/aifw_unbound.conf";
            tokio::fs::write(tmp_path, &conf)
                .await
                .map_err(|_| internal())?;
            let res = sudo_copy(tmp_path, "/var/unbound/unbound.conf").await;
            let _ = tokio::fs::remove_file(tmp_path).await;
            res.map_err(|_| internal())?;
            let _ = aifw_core::sudo::chown_r("unbound:unbound", "/var/unbound").await;
            Ok(())
        }
        "rdns" => {
            let res = Command::new("/usr/local/bin/sudo")
                .args([
                    "mkdir",
                    "-p",
                    "/usr/local/etc/rdns/zones",
                    "/usr/local/etc/rdns/rpz",
                    "/var/run/rdns",
                    "/var/log/rdns",
                ])
                .output()
                .await;
            aifw_core::sudo::warn_on_fail("rdns: create config directories", &res);

            let conf = generate_rdns_conf(&state.pool).await;
            let tmp = "/tmp/aifw_rdns.toml";
            tokio::fs::write(tmp, &conf).await.map_err(|_| internal())?;
            let res = sudo_copy(tmp, RDNS_CONF).await;
            let _ = tokio::fs::remove_file(tmp).await;
            res.map_err(|_| internal())?;

            let zones = generate_rdns_zones(&state.pool).await;
            remove_stale_rdns_zones(&zones).await;
            for (filename, content) in &zones {
                let safe_name = sanitize_zone_filename(filename);
                if safe_name.is_empty() {
                    continue;
                }
                let tmp_zone = format!("/tmp/aifw_zone_{}", safe_name);
                let dest_zone = format!("/usr/local/etc/rdns/zones/{}", safe_name);
                tokio::fs::write(&tmp_zone, content)
                    .await
                    .map_err(|_| internal())?;
                let res = sudo_copy(&tmp_zone, &dest_zone).await;
                let _ = tokio::fs::remove_file(&tmp_zone).await;
                res.map_err(|_| internal())?;
            }

            let hosts_rpz_path = "/usr/local/etc/rdns/rpz/hosts.rpz";
            if let Some(rpz_content) = generate_rdns_hosts_rpz(&state.pool).await {
                let tmp_rpz = "/tmp/aifw_rpz_hosts.rpz";
                tokio::fs::write(tmp_rpz, &rpz_content)
                    .await
                    .map_err(|_| internal())?;
                let res = sudo_copy(tmp_rpz, hosts_rpz_path).await;
                let _ = tokio::fs::remove_file(tmp_rpz).await;
                res.map_err(|_| internal())?;
            } else {
                let res = Command::new("/usr/local/bin/sudo")
                    .args(["/bin/rm", "-f", hosts_rpz_path])
                    .output()
                    .await;
                aifw_core::sudo::warn_on_fail("rdns: remove hosts RPZ", &res);
            }

            if let Some(rpz_content) = generate_rdns_rpz(&state.pool).await {
                let tmp_rpz = "/tmp/aifw_rpz_blocklist.rpz";
                tokio::fs::write(tmp_rpz, &rpz_content)
                    .await
                    .map_err(|_| internal())?;
                let res = sudo_copy(tmp_rpz, "/usr/local/etc/rdns/rpz/blocklist.rpz").await;
                let _ = tokio::fs::remove_file(tmp_rpz).await;
                res.map_err(|_| internal())?;
            }
            Ok(())
        }
        _ => Err(bad_request()),
    }
}

/// Stop a backend's service and set its sysrc enable flag to NO.
async fn stop_backend(backend: &str) {
    let Some((svc, key)) = backend_service(backend) else {
        return;
    };
    service_cmd(svc, "stop").await;
    sysrc_set_if_different(key, "NO").await;
}

/// Start a backend's service. Returns Ok(stdout+stderr) on success,
/// Err(stdout+stderr or error string) on failure.
async fn start_backend(backend: &str) -> Result<String, String> {
    let Some((svc, key)) = backend_service(backend) else {
        return Err(format!("unknown backend: {backend}"));
    };
    sysrc_set_if_different(key, "YES").await;
    match run_cmd_timeout(
        "/usr/local/bin/sudo",
        &["/usr/local/libexec/aifw-sudo-service", svc, "restart"],
    )
    .await
    {
        Ok(o) => {
            let out = format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            )
            .trim()
            .to_string();
            if o.status.success() {
                Ok(out)
            } else {
                Err(out)
            }
        }
        Err(e) => Err(e.to_string()),
    }
}

/// Core switch primitive. Stops the previously-running backend, starts
/// the target, probes :53, and on failure rolls back to the previous.
pub(crate) async fn switch_backend(
    state: &AppState,
    target: &str,
    config: &ResolverConfig,
) -> ApplyReport {
    let previous = load_key(&state.pool, "last_applied_backend")
        .await
        .filter(|p| p == "rdns" || p == "unbound");
    let now_iso = Utc::now().to_rfc3339();

    // Disabled path — tear down everything, no probe.
    if !config.enabled {
        for b in ["rdns", "unbound"] {
            if let Some((_, key)) = backend_service(b)
                && sysrc_get(key).await.as_deref() == Some("YES")
            {
                stop_backend(b).await;
            }
        }
        save_key(&state.pool, "last_applied_backend", "none").await;
        save_key(&state.pool, "last_switch_at", &now_iso).await;
        save_key(&state.pool, "last_switch_result", "ok_disabled").await;
        state.set_pending(|p| p.dns = false).await;
        return ApplyReport {
            backend: target.to_string(),
            enabled: false,
            probe_udp: false,
            probe_tcp: false,
            rolled_back: false,
            previous,
            message: "DNS resolver stopped".to_string(),
        };
    }

    // Sanity-check the target backend is known.
    if backend_service(target).is_none() {
        return ApplyReport {
            backend: previous.clone().unwrap_or_else(|| "none".into()),
            enabled: true,
            probe_udp: false,
            probe_tcp: false,
            rolled_back: false,
            previous,
            message: format!("unknown backend: {target}"),
        };
    }

    // Generate target config files first; if they fail, nothing has been torn down.
    if let Err(code) = write_backend_config_files(state, target).await {
        save_key(&state.pool, "last_switch_at", &now_iso).await;
        save_key(
            &state.pool,
            "last_switch_result",
            "failed: config generation error",
        )
        .await;
        return ApplyReport {
            backend: previous.clone().unwrap_or_else(|| "none".into()),
            enabled: true,
            probe_udp: false,
            probe_tcp: false,
            rolled_back: false,
            previous,
            message: format!("config generation failed ({code})"),
        };
    }

    // Stop the other backend if it's currently enabled in rc.conf.
    let other = if target == "rdns" { "unbound" } else { "rdns" };
    if let Some((_, key)) = backend_service(other)
        && sysrc_get(key).await.as_deref() == Some("YES")
    {
        stop_backend(other).await;
    }

    // Start target.
    let start_result = start_backend(target).await;

    // Probe — 8 s deadline. If the operator has disabled the probe, fall back
    // to trusting the service-restart exit code (the pre-5.57 behavior).
    let (udp_ok, tcp_ok) = if config.probe_enabled {
        wait_for_dns_ready(std::time::Duration::from_secs(8)).await
    } else {
        (start_result.is_ok(), false)
    };

    if udp_ok {
        save_key(&state.pool, "last_applied_backend", target).await;
        save_key(&state.pool, "last_switch_at", &now_iso).await;
        save_key(&state.pool, "last_switch_result", "ok").await;
        state.set_pending(|p| p.dns = false).await;
        let extra = start_result
            .as_ref()
            .ok()
            .filter(|s| !s.is_empty())
            .map(|s| format!(": {s}"))
            .unwrap_or_default();
        return ApplyReport {
            backend: target.to_string(),
            enabled: true,
            probe_udp: true,
            probe_tcp: tcp_ok,
            rolled_back: false,
            previous,
            message: format!("{target} applied and healthy{extra}"),
        };
    }

    // Probe failed — attempt rollback.
    let start_err = match &start_result {
        Ok(_) => "no response on :53 after 8s".to_string(),
        Err(e) if e.is_empty() => "service start failed with no output".to_string(),
        Err(e) => e.clone(),
    };

    let Some(prev) = previous.clone() else {
        // No previous to roll back to — leave the target stopped and report.
        stop_backend(target).await;
        let reason =
            format!("{target} failed to start ({start_err}); no previous backend to restore");
        save_key(&state.pool, "last_applied_backend", "none").await;
        save_key(&state.pool, "last_switch_at", &now_iso).await;
        save_key(
            &state.pool,
            "last_switch_result",
            &format!("failed: {reason}"),
        )
        .await;
        state.set_pending(|p| p.dns = false).await;
        return ApplyReport {
            backend: "none".to_string(),
            enabled: true,
            probe_udp: false,
            probe_tcp: tcp_ok,
            rolled_back: false,
            previous: None,
            message: reason,
        };
    };

    // Roll back: stop target, regenerate previous config, start it, re-probe.
    stop_backend(target).await;
    let _ = write_backend_config_files(state, &prev).await;
    let _ = start_backend(&prev).await;
    let (prev_udp, prev_tcp) = wait_for_dns_ready(std::time::Duration::from_secs(8)).await;

    // Flip the "desired" backend field too, so UI reflects what's actually running.
    save_key(&state.pool, "backend", &prev).await;
    save_key(&state.pool, "last_applied_backend", &prev).await;
    save_key(&state.pool, "last_switch_at", &now_iso).await;
    let rb_suffix = if prev_udp {
        ""
    } else {
        " (WARNING: previous backend also not responding)"
    };
    let reason = format!("{target} failed probe ({start_err}); rolled back to {prev}{rb_suffix}");
    save_key(
        &state.pool,
        "last_switch_result",
        &format!("rolled_back: {reason}"),
    )
    .await;
    state.set_pending(|p| p.dns = false).await;

    ApplyReport {
        backend: prev.clone(),
        enabled: true,
        probe_udp: prev_udp,
        probe_tcp: prev_tcp,
        rolled_back: true,
        previous: Some(prev),
        message: reason,
    }
}

pub async fn apply_resolver(
    State(state): State<AppState>,
) -> Result<Json<ApplyReport>, StatusCode> {
    let config = load_config(&state.pool).await;
    let target = config.backend.clone();
    Ok(Json(switch_backend(&state, &target, &config).await))
}

// Service control — backend-aware. Each handler only stops the "other"
// backend if it's actually enabled, and only rewrites rc.conf values that
// are changing (see #154 — unconditional writes silently flipped rdns_enable
// on reboot).
pub async fn resolver_start(
    State(state): State<AppState>,
) -> Result<Json<ApplyReport>, StatusCode> {
    let mut config = load_config(&state.pool).await;
    config.enabled = true;
    let target = config.backend.clone();
    Ok(Json(switch_backend(&state, &target, &config).await))
}

pub async fn resolver_stop(State(state): State<AppState>) -> Result<Json<ApplyReport>, StatusCode> {
    let mut config = load_config(&state.pool).await;
    config.enabled = false;
    let target = config.backend.clone();
    Ok(Json(switch_backend(&state, &target, &config).await))
}

pub async fn resolver_restart(
    State(state): State<AppState>,
) -> Result<Json<ApplyReport>, StatusCode> {
    let mut config = load_config(&state.pool).await;
    config.enabled = true;
    let target = config.backend.clone();
    Ok(Json(switch_backend(&state, &target, &config).await))
}

// Host overrides CRUD
pub async fn list_hosts(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<Vec<HostOverride>>>, StatusCode> {
    let rows = sqlx::query_as::<_, (String,String,String,String,String,Option<i64>,Option<String>,bool,String)>(
        "SELECT id, hostname, domain, record_type, value, mx_priority, description, enabled, created_at FROM dns_host_overrides ORDER BY hostname ASC"
    ).fetch_all(&state.pool).await.map_err(|_| internal())?;
    let hosts: Vec<HostOverride> = rows
        .into_iter()
        .map(|(id, h, d, rt, v, mx, desc, en, ca)| HostOverride {
            id,
            hostname: h,
            domain: d,
            record_type: rt,
            value: v,
            mx_priority: mx.map(|v| v as u16),
            description: desc,
            enabled: en,
            created_at: ca,
        })
        .collect();
    Ok(Json(ApiResponse { data: hosts }))
}

fn validate_dns_value(record_type: &str, value: &str) -> Result<(), StatusCode> {
    match record_type {
        "A" => {
            value
                .parse::<std::net::Ipv4Addr>()
                .map_err(|_| bad_request())?;
        }
        "AAAA" => {
            value
                .parse::<std::net::Ipv6Addr>()
                .map_err(|_| bad_request())?;
        }
        "CNAME" | "NS" | "PTR" => {
            if !validate_domain(value) {
                return Err(bad_request());
            }
        }
        "MX" => {
            if !validate_domain(value) {
                return Err(bad_request());
            }
        }
        "TXT" => {
            if value.len() > 4096 {
                return Err(bad_request());
            }
        }
        _ => {
            return Err(bad_request());
        }
    }
    Ok(())
}

fn validate_acl_action(action: &str) -> bool {
    ["allow", "deny", "refuse", "allow_snoop"].contains(&action)
}

fn validate_cidr_network(s: &str) -> bool {
    if let Some((ip_str, prefix_str)) = s.split_once('/') {
        ip_str.parse::<std::net::IpAddr>().is_ok() && prefix_str.parse::<u8>().is_ok()
    } else {
        s.parse::<std::net::IpAddr>().is_ok()
    }
}

pub async fn create_host(
    State(state): State<AppState>,
    Json(req): Json<CreateHostOverride>,
) -> Result<(StatusCode, Json<ApiResponse<HostOverride>>), StatusCode> {
    if !validate_domain(&req.hostname) || !validate_domain(&req.domain) {
        return Err(bad_request());
    }
    let rt_str = req.record_type.as_deref().unwrap_or("A");
    validate_dns_value(rt_str, &req.value)?;
    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let rt = req.record_type.unwrap_or_else(|| "A".to_string());
    let enabled = req.enabled.unwrap_or(true);
    sqlx::query("INSERT INTO dns_host_overrides (id, hostname, domain, record_type, value, mx_priority, description, enabled, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)")
        .bind(&id).bind(&req.hostname).bind(&req.domain).bind(&rt).bind(&req.value)
        .bind(req.mx_priority.map(|v| v as i64)).bind(req.description.as_deref()).bind(enabled).bind(&now)
        .execute(&state.pool).await.map_err(|_| bad_request())?;
    state.set_pending(|p| p.dns = true).await;
    refresh_implicit_whitelist(&state).await;
    Ok((
        StatusCode::CREATED,
        Json(ApiResponse {
            data: HostOverride {
                id,
                hostname: req.hostname,
                domain: req.domain,
                record_type: rt,
                value: req.value,
                mx_priority: req.mx_priority,
                description: req.description,
                enabled,
                created_at: now,
            },
        }),
    ))
}

pub async fn update_host(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<CreateHostOverride>,
) -> Result<Json<ApiResponse<HostOverride>>, StatusCode> {
    if !validate_domain(&req.hostname) || !validate_domain(&req.domain) {
        return Err(bad_request());
    }
    let rt = req.record_type.as_deref().unwrap_or("A");
    validate_dns_value(rt, &req.value)?;
    let rt = rt.to_string();
    let enabled = req.enabled.unwrap_or(true);
    let r = sqlx::query("UPDATE dns_host_overrides SET hostname=?2, domain=?3, record_type=?4, value=?5, mx_priority=?6, description=?7, enabled=?8 WHERE id=?1")
        .bind(&id).bind(&req.hostname).bind(&req.domain).bind(&rt).bind(&req.value)
        .bind(req.mx_priority.map(|v| v as i64)).bind(req.description.as_deref()).bind(enabled)
        .execute(&state.pool).await.map_err(|_| internal())?;
    if r.rows_affected() == 0 {
        return Err(StatusCode::NOT_FOUND);
    }
    state.set_pending(|p| p.dns = true).await;
    refresh_implicit_whitelist(&state).await;
    Ok(Json(ApiResponse {
        data: HostOverride {
            id,
            hostname: req.hostname,
            domain: req.domain,
            record_type: rt,
            value: req.value,
            mx_priority: req.mx_priority,
            description: req.description,
            enabled,
            created_at: Utc::now().to_rfc3339(),
        },
    }))
}

pub async fn delete_host(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<MessageResponse>, StatusCode> {
    let r = sqlx::query("DELETE FROM dns_host_overrides WHERE id=?1")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal())?;
    if r.rows_affected() == 0 {
        return Err(StatusCode::NOT_FOUND);
    }
    state.set_pending(|p| p.dns = true).await;
    refresh_implicit_whitelist(&state).await;
    Ok(Json(MessageResponse {
        message: "Host override deleted".to_string(),
    }))
}

// Domain overrides CRUD
pub async fn list_domains(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<Vec<DomainOverride>>>, StatusCode> {
    let rows = sqlx::query_as::<_, (String,String,String,Option<String>,bool,String)>(
        "SELECT id, domain, server, description, enabled, created_at FROM dns_domain_overrides ORDER BY domain ASC"
    ).fetch_all(&state.pool).await.map_err(|_| internal())?;
    let domains: Vec<DomainOverride> = rows
        .into_iter()
        .map(|(id, d, s, desc, en, ca)| DomainOverride {
            id,
            domain: d,
            server: s,
            description: desc,
            enabled: en,
            created_at: ca,
        })
        .collect();
    Ok(Json(ApiResponse { data: domains }))
}

pub async fn create_domain(
    State(state): State<AppState>,
    Json(req): Json<CreateDomainOverride>,
) -> Result<(StatusCode, Json<ApiResponse<DomainOverride>>), StatusCode> {
    if !validate_domain(&req.domain) {
        return Err(bad_request());
    }
    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let enabled = req.enabled.unwrap_or(true);
    sqlx::query("INSERT INTO dns_domain_overrides (id, domain, server, description, enabled, created_at) VALUES (?1,?2,?3,?4,?5,?6)")
        .bind(&id).bind(&req.domain).bind(&req.server).bind(req.description.as_deref()).bind(enabled).bind(&now)
        .execute(&state.pool).await.map_err(|_| bad_request())?;
    state.set_pending(|p| p.dns = true).await;
    refresh_implicit_whitelist(&state).await;
    Ok((
        StatusCode::CREATED,
        Json(ApiResponse {
            data: DomainOverride {
                id,
                domain: req.domain,
                server: req.server,
                description: req.description,
                enabled,
                created_at: now,
            },
        }),
    ))
}

pub async fn update_domain(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<CreateDomainOverride>,
) -> Result<Json<ApiResponse<DomainOverride>>, StatusCode> {
    let enabled = req.enabled.unwrap_or(true);
    let r = sqlx::query("UPDATE dns_domain_overrides SET domain=?2, server=?3, description=?4, enabled=?5 WHERE id=?1")
        .bind(&id).bind(&req.domain).bind(&req.server).bind(req.description.as_deref()).bind(enabled)
        .execute(&state.pool).await.map_err(|_| internal())?;
    if r.rows_affected() == 0 {
        return Err(StatusCode::NOT_FOUND);
    }
    state.set_pending(|p| p.dns = true).await;
    refresh_implicit_whitelist(&state).await;
    Ok(Json(ApiResponse {
        data: DomainOverride {
            id,
            domain: req.domain,
            server: req.server,
            description: req.description,
            enabled,
            created_at: Utc::now().to_rfc3339(),
        },
    }))
}

pub async fn delete_domain(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<MessageResponse>, StatusCode> {
    let r = sqlx::query("DELETE FROM dns_domain_overrides WHERE id=?1")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal())?;
    if r.rows_affected() == 0 {
        return Err(StatusCode::NOT_FOUND);
    }
    state.set_pending(|p| p.dns = true).await;
    refresh_implicit_whitelist(&state).await;
    Ok(Json(MessageResponse {
        message: "Domain override deleted".to_string(),
    }))
}

/// Re-emit `custom.rpz` so the implicit override-passthroughs reflect the
/// current overrides table, then poke rDNS to reload its RPZ. Errors are
/// logged rather than surfaced — the override write itself succeeded; the
/// passthrough refresh is a side effect that retries on the next override
/// edit (and on the regular blocklist refresh tick).
async fn refresh_implicit_whitelist(state: &AppState) {
    if let Err(e) = aifw_core::dns_blocklists::rebuild_custom_rpz(&state.pool).await {
        tracing::warn!("rebuild_custom_rpz after override change failed: {e}");
        return;
    }
    if let Err(e) = aifw_core::dns_blocklists::trigger_rdns_reload().await {
        tracing::debug!("rdns reload after override change failed: {e}");
    }
}

// Access lists CRUD
pub async fn list_acls(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<Vec<AccessListEntry>>>, StatusCode> {
    let rows = sqlx::query_as::<_, (String,String,String,Option<String>,String)>(
        "SELECT id, network, action, description, created_at FROM dns_access_lists ORDER BY rowid ASC"
    ).fetch_all(&state.pool).await.map_err(|_| internal())?;
    let acls: Vec<AccessListEntry> = rows
        .into_iter()
        .map(|(id, n, a, d, c)| AccessListEntry {
            id,
            network: n,
            action: a,
            description: d,
            created_at: c,
        })
        .collect();
    Ok(Json(ApiResponse { data: acls }))
}

pub async fn create_acl(
    State(state): State<AppState>,
    Json(req): Json<CreateAccessListEntry>,
) -> Result<(StatusCode, Json<ApiResponse<AccessListEntry>>), StatusCode> {
    if !validate_cidr_network(&req.network) {
        return Err(bad_request());
    }
    if !validate_acl_action(&req.action) {
        return Err(bad_request());
    }
    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    sqlx::query("INSERT INTO dns_access_lists (id, network, action, description, created_at) VALUES (?1,?2,?3,?4,?5)")
        .bind(&id).bind(&req.network).bind(&req.action).bind(req.description.as_deref()).bind(&now)
        .execute(&state.pool).await.map_err(|_| bad_request())?;
    Ok((
        StatusCode::CREATED,
        Json(ApiResponse {
            data: AccessListEntry {
                id,
                network: req.network,
                action: req.action,
                description: req.description,
                created_at: now,
            },
        }),
    ))
}

pub async fn delete_acl(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<MessageResponse>, StatusCode> {
    let r = sqlx::query("DELETE FROM dns_access_lists WHERE id=?1")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal())?;
    if r.rows_affected() == 0 {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(Json(MessageResponse {
        message: "ACL entry deleted".to_string(),
    }))
}

// Query log — backend-aware.
//
// Earlier versions did `sudo cat /var/log/messages` then filtered in Rust,
// which on a busy box meant pulling 2+ MB and re-parsing every poll —
// 10-15 s before the first line showed up in the UI. Now: `tail -n 5000`
// each candidate file (bounded read), then `grep` for the backend's tag
// inside the shell pipeline so the filter happens BEFORE we ever copy the
// bytes to user space, and finally cap at 200 lines for the response.
pub async fn resolver_logs(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<Json<ApiResponse<Vec<String>>>, StatusCode> {
    // Same `?lines=N` as the other service log tails (default 200, max 2000).
    let want = params
        .get("lines")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(200)
        .clamp(1, 2000);
    let config = load_config(&state.pool).await;
    let is_rdns = config.backend == "rdns";
    // rDNS' rc.d script runs under daemon(8) with -o /var/log/rdns/rdns.log,
    // so the log lives in a subdirectory, not at /var/log/rdns.log.
    let (primary_path, fallback_path, filter_term) = if is_rdns {
        ("/var/log/rdns/rdns.log", "/var/log/messages", "rdns")
    } else {
        ("/var/log/unbound.log", "/var/log/messages", "unbound")
    };

    let lines = crate::log_tail::tail_filtered(
        &[primary_path, fallback_path],
        Some(filter_term),
        5000,
        want,
    )
    .await;
    Ok(Json(ApiResponse { data: lines }))
}

// ============================================================
// Tests
// ============================================================

#[cfg(test)]
mod tests {
    /// #721: rdns.toml always carries an explicit recursion allow-list
    /// built from the DNS access list.
    #[tokio::test]
    async fn rdns_conf_limits_recursion_to_the_access_list() {
        let db = aifw_core::Database::new_in_memory().await.unwrap();
        let pool = db.pool().clone();
        for ddl in [
            "CREATE TABLE IF NOT EXISTS dns_access_lists (id TEXT PRIMARY KEY, network TEXT NOT NULL, \
             action TEXT NOT NULL, description TEXT, created_at TEXT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS interface_roles (interface_name TEXT PRIMARY KEY, role TEXT NOT NULL, \
             updated_at TEXT)",
            "DELETE FROM dns_access_lists",
        ] {
            sqlx::query(ddl).execute(&pool).await.unwrap();
        }
        for (net, action) in [("10.1.0.0/16", "allow"), ("10.1.2.3/32", "deny")] {
            sqlx::query(
                "INSERT INTO dns_access_lists (id, network, action, description, created_at) \
                 VALUES (?1, ?2, ?3, '', '2026-01-01T00:00:00Z')",
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(net)
            .bind(action)
            .execute(&pool)
            .await
            .unwrap();
        }
        let conf = super::generate_rdns_conf(&pool).await;
        assert!(
            conf.contains("allow_recursion = [\"127.0.0.0/8\", \"::1/128\", \"10.1.0.0/16\"]"),
            "{conf}"
        );
    }

    /// #781: every config shape AiFw generates must load in the rDNS it
    /// ships — 1.21.0 refuses unknown keys and unparseable ACL entries.
    /// Runs `rdns --check-config` when AIFW_RDNS_BIN points at an rdns
    /// binary; without one it only checks the generator's invariants.
    #[tokio::test]
    async fn generated_rdns_configs_pass_rdns_check_config() {
        let db = aifw_core::Database::new_in_memory().await.unwrap();
        let pool = db.pool().clone();
        super::migrate(&pool).await.unwrap();
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS interface_roles (interface_name TEXT PRIMARY KEY, \
             role TEXT NOT NULL, updated_at TEXT)",
        )
        .execute(&pool)
        .await
        .unwrap();

        let minimal = super::generate_rdns_conf(&pool).await;

        // Everything switched on.
        for (k, v) in [
            ("listen_interfaces", "0.0.0.0,::"),
            ("port", "53"),
            ("dnssec", "true"),
            ("dns64", "true"),
            ("dns64_prefix", "64:ff9b::/96"),
            ("register_dhcp", "true"),
            ("forwarding_enabled", "true"),
            ("forwarding_servers", "1.1.1.1,2606:4700:4700::1111"),
            ("blocklists_enabled", "true"),
            ("blocklist_urls", "https://example.com/list.txt"),
            ("log_queries", "true"),
            ("log_verbosity", "3"),
            ("query_timeout_ms", "2500"),
            ("cache_max_ttl", "3600"),
            ("cache_min_ttl", "30"),
        ] {
            super::save_key(&pool, k, v).await;
        }
        sqlx::query(
            "INSERT INTO dns_host_overrides (id, hostname, domain, record_type, value, enabled, created_at) \
             VALUES ('h1', 'nas', 'home.lan', 'A', '172.29.50.10', 1, '2026-01-01T00:00:00Z')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO dns_domain_overrides (id, domain, server, enabled, created_at) \
             VALUES ('d1', 'corp.example', '10.0.0.53', 1, '2026-01-01T00:00:00Z')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO dns_access_lists (id, network, action, description, created_at) \
             VALUES ('a1', '172.29.0.0/16', 'allow', '', '2026-01-01T00:00:00Z')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let full = super::generate_rdns_conf(&pool).await;

        for (name, conf) in [("minimal", &minimal), ("full", &full)] {
            assert!(conf.contains("allow_recursion = ["), "{name}: {conf}");
        }
        assert!(full.contains("\"172.29.0.0/16\""), "{full}");

        let Ok(bin) = std::env::var("AIFW_RDNS_BIN") else {
            eprintln!("AIFW_RDNS_BIN not set; skipping rdns --check-config");
            return;
        };
        let dir = std::env::temp_dir().join(format!("aifw-rdns-conf-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (name, conf) in [("minimal", &minimal), ("full", &full)] {
            let path = dir.join(format!("{name}.toml"));
            std::fs::write(&path, conf).unwrap();
            let out = std::process::Command::new(&bin)
                .args(["--check-config", "--config"])
                .arg(&path)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{name} config rejected by {bin}: {}\n{conf}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #783: host-override PTR targets end in exactly one dot. They used
    /// to render `host.domain...`, and rDNS 1.21.0 rejects the whole zone.
    #[tokio::test]
    async fn host_override_ptr_has_one_trailing_dot() {
        let db = aifw_core::Database::new_in_memory().await.unwrap();
        let pool = db.pool().clone();
        super::migrate(&pool).await.unwrap();
        for (id, host, domain, ip) in [
            ("h1", "aifw1", "zerosandones.us", "172.29.69.1"),
            ("h2", "nas", "home.lan.", "172.29.69.9"),
        ] {
            sqlx::query(
                "INSERT INTO dns_host_overrides (id, hostname, domain, record_type, value, enabled, created_at) \
                 VALUES (?1, ?2, ?3, 'A', ?4, 1, '2026-01-01T00:00:00Z')",
            )
            .bind(id)
            .bind(host)
            .bind(domain)
            .bind(ip)
            .execute(&pool)
            .await
            .unwrap();
        }
        let zones = super::generate_rdns_zones(&pool).await;
        let reverse = zones
            .iter()
            .find(|(f, _)| f == "69.29.172.in-addr.arpa.zone")
            .map(|(_, z)| z.clone())
            .expect("reverse zone");
        assert!(
            reverse.contains("IN PTR aifw1.zerosandones.us.\n"),
            "{reverse}"
        );
        assert!(reverse.contains("IN PTR nas.home.lan.\n"), "{reverse}");
        assert!(!reverse.contains(".."), "{reverse}");
    }

    use super::*;
    use tokio::net::{TcpListener, UdpSocket};

    #[test]
    fn query_is_17_bytes_soa_root() {
        let q = build_soa_root_query();
        assert_eq!(q.len(), 17);
        // Flags byte 2: RD=1 (bit 0)
        assert_eq!(q[2] & 0x01, 0x01);
        // QDCOUNT = 1
        assert_eq!(&q[4..6], &[0, 1]);
        // QNAME is the root label (single 0 byte) at offset 12
        assert_eq!(q[12], 0);
        // QTYPE = 6 (SOA), QCLASS = 1 (IN)
        assert_eq!(&q[13..15], &[0, 6]);
        assert_eq!(&q[15..17], &[0, 1]);
    }

    #[test]
    fn response_matches_checks_id_and_qr_bit() {
        let q = build_soa_root_query();
        // Minimal valid response: copy id, set QR bit, keep rest.
        let mut resp = vec![0u8; 12];
        resp[0] = q[0];
        resp[1] = q[1];
        resp[2] = 0x80; // QR=1
        assert!(response_matches(&q, &resp));

        // Wrong ID: reject.
        resp[0] = q[0].wrapping_add(1);
        assert!(!response_matches(&q, &resp));

        // Correct ID, QR bit cleared: reject.
        resp[0] = q[0];
        resp[2] = 0x00;
        assert!(!response_matches(&q, &resp));

        // Too short: reject.
        assert!(!response_matches(&q, &resp[..8]));
    }

    #[tokio::test]
    async fn probe_udp_succeeds_against_responding_server() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        // Background responder: echo query ID with QR bit set.
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    return;
                };
                if n < 2 {
                    continue;
                }
                let mut resp = vec![0u8; 12];
                resp[0] = buf[0];
                resp[1] = buf[1];
                resp[2] = 0x80; // QR
                let _ = sock.send_to(&resp, peer).await;
            }
        });
        assert!(probe_dns_udp_at(&addr.to_string(), std::time::Duration::from_secs(1)).await);
    }

    #[tokio::test]
    async fn probe_udp_times_out_when_nothing_listening() {
        // Bind then drop so the port is very likely unused.
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        drop(sock);
        // On most platforms a UDP packet to a closed port produces ICMP
        // unreachable, not a real reply — so recv times out.
        assert!(!probe_dns_udp_at(&addr.to_string(), std::time::Duration::from_millis(300)).await);
    }

    #[tokio::test]
    async fn probe_tcp_succeeds_against_responding_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut len_buf = [0u8; 2];
            if stream.read_exact(&mut len_buf).await.is_err() {
                return;
            }
            let n = u16::from_be_bytes(len_buf) as usize;
            let mut q = vec![0u8; n];
            if stream.read_exact(&mut q).await.is_err() {
                return;
            }
            let mut resp = vec![0u8; 12];
            resp[0] = q[0];
            resp[1] = q[1];
            resp[2] = 0x80;
            let rlen = (resp.len() as u16).to_be_bytes();
            let _ = stream.write_all(&rlen).await;
            let _ = stream.write_all(&resp).await;
        });
        assert!(probe_dns_tcp_at(&addr.to_string(), std::time::Duration::from_secs(1)).await);
    }

    #[tokio::test]
    async fn probe_tcp_fails_when_connection_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        assert!(!probe_dns_tcp_at(&addr.to_string(), std::time::Duration::from_millis(300)).await);
    }
}
