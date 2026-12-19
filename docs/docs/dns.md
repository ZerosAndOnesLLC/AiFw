---
layout: default
title: DNS — AiFw rDNS resolver and blocklists
description: Configure the rDNS recursive resolver, host and domain overrides, DNS blocklists with auto-refresh, DNSSEC, and access control on AiFw.
permalink: /docs/dns/
date: 2026-05-09
breadcrumb:
  - { title: "Docs", url: "/docs/" }
  - { title: "DNS", url: "/docs/dns/" }
---

<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "TechArticle",
  "headline": "DNS — AiFw rDNS resolver and blocklists",
  "description": "Configure the rDNS recursive resolver, host and domain overrides, DNS blocklists with auto-refresh, DNSSEC, and access control on AiFw.",
  "author": { "@type": "Organization", "name": "ZerosAndOnesLLC" },
  "datePublished": "2026-05-09",
  "dateModified": "2026-05-09",
  "articleSection": "Networking"
}
</script>

<div class="content-page">
<article markdown="1">

# DNS

The DNS data plane on AiFw is the **rDNS** companion service &mdash; a recursive resolver shipped alongside the firewall. AiFw owns the control plane: host and domain overrides, access lists, blocklists with auto-refresh, DNSSEC validation, and forwarding configuration. The Unbound backend remains available; switch via the `backend` field in resolver config.

## Quickstart

In the Web UI go to **Services &rarr; DNS &rarr; Resolver** to configure listening interfaces, DNSSEC, forwarding, and DoT. **Services &rarr; DNS &rarr; Host overrides** maps a hostname to an IP. **Services &rarr; DNS &rarr; Blocklists** wires up subscription URLs and refresh schedules.

Read the resolver config:

```bash
curl https://aifw.local/api/v1/dns/resolver/config \
  -H "Authorization: Bearer $TOKEN"
```

Add a host override:

```bash
curl -X POST https://aifw.local/api/v1/dns/resolver/hosts \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "hostname": "nas",
    "domain": "local",
    "record_type": "A",
    "value": "192.168.1.50"
  }'
```

Add a blocklist source and refresh it:

```bash
curl -X POST https://aifw.local/api/v1/dns/blocklists \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{ "name": "stevenblack", "url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts" }'

curl -X POST https://aifw.local/api/v1/dns/blocklists/{id}/refresh \
  -H "Authorization: Bearer $TOKEN"
```

Apply a config change to rDNS:

```bash
curl -X POST https://aifw.local/api/v1/dns/resolver/apply \
  -H "Authorization: Bearer $TOKEN"
```

## API endpoints

### Resolver

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/v1/dns` | Read root DNS config (legacy compatibility wrapper) |
| `PUT` | `/api/v1/dns` | Update root DNS config |
| `GET` | `/api/v1/dns/resolver/status` | Resolver up/down + version |
| `GET` `PUT` | `/api/v1/dns/resolver/config` | Read or update full resolver config |
| `POST` | `/api/v1/dns/resolver/apply` | Render config + reload rDNS |
| `POST` | `/api/v1/dns/resolver/start` `/stop` `/restart` | Service control |
| `GET` `POST` | `/api/v1/dns/resolver/hosts` | Host overrides (A, AAAA, MX, CNAME) |
| `PUT` `DELETE` | `/api/v1/dns/resolver/hosts/{id}` | Update / delete host override |
| `GET` `POST` | `/api/v1/dns/resolver/domains` | Domain overrides (forward whole zones) |
| `PUT` `DELETE` | `/api/v1/dns/resolver/domains/{id}` | Update / delete domain override |
| `GET` `POST` | `/api/v1/dns/resolver/acls` | Access list entries |
| `PUT` `DELETE` | `/api/v1/dns/resolver/acls/{id}` | Update / delete ACL entry |
| `GET` | `/api/v1/dns/resolver/logs` | Tail recent resolver logs |

### Blocklists

| Method | Endpoint | Description |
|---|---|---|
| `GET` `POST` | `/api/v1/dns/blocklists` | List or create blocklist sources |
| `GET` `PUT` `DELETE` | `/api/v1/dns/blocklists/{id}` | Manage one source |
| `POST` | `/api/v1/dns/blocklists/{id}/refresh` | Refresh one source now |
| `POST` | `/api/v1/dns/blocklists/refresh-all` | Refresh every source |
| `GET` `PUT` | `/api/v1/dns/blocklists/schedule` | Refresh cadence |
| `PUT` | `/api/v1/dns/blocklists/enabled` | Toggle blocklists on/off |
| `GET` | `/api/v1/dns/blocklists/lookup?domain=` | Why a domain is or isn't blocked |
| `GET` | `/api/v1/dns/blocklists/presets` | List the Basic / Balanced / Strict presets |
| `POST` | `/api/v1/dns/blocklists/preset` | Enable a preset's built-in lists |
| `GET` `POST` `DELETE` | `/api/v1/dns/whitelist` | Whitelist patterns that override the blocklist |
| `GET` `POST` `DELETE` | `/api/v1/dns/customblocks` | Custom block patterns |
| `GET` | `/api/v1/dns/stats` | Snapshot of query/block counters |
| `GET` | `/api/v1/dns/stream` | WebSocket stream of live blocklist metrics |

## DNS blocklists

A source has a name and a URL pointing at any standard hosts-file or domain-list format. Pull cadence is set via `PUT /api/v1/dns/blocklists/schedule`. The default block action is `nxdomain` (the resolver returns `NXDOMAIN`); switching to `redirect` requires a `blocklist_redirect_ip`. Whitelist patterns override blocklists, so adding `youtube.com` to the whitelist will pass even if a list contains it.

Downloads must use a public `https://` URL. AiFw sends the list's last `ETag`, so a list that hasn't changed isn't downloaded again. A download that fails leaves the list's current version in place. A failed download shows the HTTP status and the server's plain-text explanation on the source. A download is also refused when it is a web page instead of a list, or when it contains no domains. A scheduled refresh also holds back a list that shrank by more than half; refresh it by hand to accept it. A failed source is retried after an hour instead of at the next scheduled run.

### Presets

Instead of picking lists one by one, apply a preset: **Basic** (StevenBlack, URLhaus, Phishing Army), **Balanced** (OISD Big, URLhaus, Prigent Malware, Phishing Army, EasyPrivacy) or **Strict** (Balanced plus StevenBlack, AdGuard DNS, EasyList and Smart-TV). A preset turns its built-in lists on and every other built-in list off; lists you added are left alone. Adult and social lists are never part of a preset. From the CLI: `aifw dns blocklists preset balanced`.

### Why is this blocked?

`GET /api/v1/dns/blocklists/lookup?domain=ads.example.com` (or **Why is this blocked?** in the UI, or `aifw dns blocklists lookup ads.example.com`) names every enabled list containing the domain, and any custom-block or whitelist pattern that matches. Whitelisted names, and names covered by a DNS host or domain override, pass.

Built-in lists follow the feed catalog, so their URL, format and category can't be edited; to use a different mirror, add your own list. A list that shrank by more than half on a scheduled refresh is held back, not retried, until you refresh it by hand.

### List health

Each source reports how healthy it is:

- `stale` — enabled, and either its contents haven't changed in 30 days or the list's own header ("Last updated: …") is more than 30 days old. `last_changed` and `list_date` hold the two dates.
- `idle` — enabled for 30 days without blocking anything. AiFw reads rDNS's per-list hit counters every 10 minutes and records `last_hit_at`.
- `unique_count` — entries no other enabled list has, recomputed after each refresh. A list with few unique entries adds little on top of the others.

The DNS dashboard lists failing, out-of-date and idle lists at the top.

### Single-vendor lists

**NetAPI Compromised Domains** (malware and phishing domains from one company's own detection plus CERT Polska, about 288,000 entries, updated daily) is available but off by default, and no preset turns it on. A single vendor's list hasn't been checked independently for false positives. If you enable it, watch the dashboard for a while and use the lookup tool to whitelist anything it gets wrong.

### Feed catalog updates

The built-in lists come from a feed catalog. The AiFw daemon checks `https://aifw.zerosandones.us/catalog/v1/catalog.json` once a day. A newer catalog is applied only if its ML-DSA-65 (post-quantum) signature verifies against a key built into AiFw. Applying it fixes moved URLs, adds new lists (off by default) and removes retired ones, so a dead feed no longer has to wait for a release. Your enabled lists and actions are kept. `GET /api/v1/dns/blocklists/catalog` shows which catalog is in use.

### Lists that need an API key

Some providers want a key. Set `auth_key` when you create or update a source. It is stored encrypted, and the API only ever reports `has_auth_key`. Put `{auth_key}` in the URL where the key goes, or set `auth_header` to send it in a header:

```bash
curl -X POST https://aifw.local/api/v1/dns/blocklists \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{ "name": "my-provider", "category": "malware", "format": "hosts",
        "url": "https://feeds.example.com/v2/{auth_key}/hosts.txt",
        "auth_key": "YOUR-KEY" }'
```

Send `"auth_key": ""` to remove the key. abuse.ch exports (URLhaus, ThreatFox) have needed a free Auth-Key since October 2026, with the key in the URL path. The built-in URLhaus source uses a public mirror that needs no key.

## DNSSEC

Toggle validation with **DNSSEC Validation** under Services &rarr; DNS &rarr; Resolver, or `dnssec` on `PUT /api/v1/dns/resolver/config`. The setup wizard turns it **off** on new installs. An install whose config has no stored value uses the built-in default, `true`.

**Validation is real from AiFw 5.119.1 (rDNS 1.20.0).** Earlier rDNS releases accepted `dnssec = true` but never checked a signature ([GHSA-wgf7-v5qj-7wmc](https://github.com/ZerosAndOnesLLC/rDNS/security/advisories/GHSA-wgf7-v5qj-7wmc)). If the setting is on when you upgrade, rDNS starts validating. Answers that fail validation then get `SERVFAIL` instead of being served. Before you turn it on, or if it's already on, check:

- **Clock.** Signatures carry validity windows, so a badly wrong clock makes every signed answer fail. rDNS logs an error at startup when the clock can't be right. Keep rTIME pointed at servers by IP, or at least one, so time can sync before DNS works.
- **Private zones.** A local domain under a signed public parent, such as `lan.example.com` when `example.com` is signed, fails validation unless it is served locally or forwarded to a server that answers for it.
- **Forwarders.** Upstreams that strip DNSSEC records make answers fail validation. The defaults (`1.1.1.1`, `8.8.8.8`) pass them through.

Use `rdns-control dnssec-status` on the appliance to check validation state.

## Forwarding (default on)

The resolver ships with `forwarding_enabled: true` and forwards to `1.1.1.1` + `8.8.8.8` out of the box. This is intentional: rDNS 1.12.8's iterative recursion returns referrals that don't always resolve cleanly, so forwarding is the battle-tested default. Operators who want pure recursion can flip `forwarding_enabled` off in the UI or via `PUT /api/v1/dns/resolver/config`.

## Recent change

Issue #231 (commit `22c28b8`) routes `/api/v1/dns` and the OPNsense importer through rDNS forwarders rather than rewriting `/etc/resolv.conf`. If you upgraded from an older build and saw forwarders mysteriously revert, this is what fixed it.

## Configuration

| Field | Default | Notes |
|---|---|---|
| `backend` | `rdns` | Switch to `unbound` to use the legacy backend |
| `port` | `53` | The resolver listens on this port |
| `dnssec` | `true` (setup sets `false`) | Validate DNSSEC signatures. Real validation since rDNS 1.20.0; see [DNSSEC](#dnssec) |
| `dns64` | `false` | Synthesize AAAA records for IPv4-only names (RFC 6147) so v6-only clients work through NAT64 |
| `dns64_prefix` | `64:ff9b::/96` | /96 prefix for synthesized AAAAs — must match the NAT64 rule prefix |
| `register_dhcp` | `true` | Auto-publish DHCP leases as A records |
| `dhcp_domain` | `local` | Suffix appended to lease hostnames |
| `cache_max_ttl` / `cache_min_ttl` | `86400` / `0` | Resolver cache TTL bounds |
| `prefetch` | `true` | Refresh popular records before they expire |
| `rebind_protection` | `true` | Drop responses pointing to RFC1918 ranges |
| `probe_enabled` | `true` | After a backend switch, probe `:53` and auto-rollback on failure |

## See also

- [Features overview &rarr;]({{ '/features/' | relative_url }})
- [Comparison with pfSense / OPNsense &rarr;]({{ '/compare/' | relative_url }})
- [DHCP &rarr;]({{ '/docs/dhcp/' | relative_url }})
- [Firewall rules &rarr;]({{ '/docs/firewall/' | relative_url }})
- Source: [`aifw-api/src/dns_resolver.rs`](https://github.com/ZerosAndOnesLLC/AiFw/blob/main/aifw-api/src/dns_resolver.rs)
- Source: [`aifw-api/src/dns_blocklists.rs`](https://github.com/ZerosAndOnesLLC/AiFw/blob/main/aifw-api/src/dns_blocklists.rs)

</article>
</div>
