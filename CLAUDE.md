# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

AiFw is an open-source (MIT) AI-powered firewall for FreeBSD, built in Rust on top of `pf`. All features are free. AI/ML threat detection is optional — it works as a traditional firewall without it.

## Build & Test Commands

```bash
# Rust
cargo check                    # type check (must pass with zero warnings before commit)
cargo build --release          # release binaries
cargo test                     # run all tests (~273 tests)
cargo test test_login          # run a single test by name
cargo test --package aifw-core # run tests for one crate

# Web UI
cd aifw-ui
npm ci                         # install dependencies
npm run build                  # static export to aifw-ui/out/
npm run dev                    # dev server on :3000
npm run lint                   # ESLint
```

Release binaries: `target/release/{aifw,aifw-daemon,aifw-api,aifw-tui,aifw-setup}`

## Version Management

All components share one version. Versions are bumped **only when cutting a release** — ordinary commits do NOT change them (policy since 2026-07-21; per-commit bumps caused constant merge conflicts between concurrent PRs). At release time, bump BOTH together in one commit:

| File | Field |
|------|-------|
| `Cargo.toml` (root) | `[workspace.package] version` |
| `aifw-ui/package.json` | `"version"` |

Increment: major=breaking, minor=features, patch=fixes. When resolving a version-line merge conflict, take main's version — never invent a new one.

## Architecture

### Crate Dependency Flow

```
aifw-client (async REST client + TLS pinning; no sqlx)
    ↑
aifw-common (shared types: rules, NAT, VPN, TLS, geo-IP, HA, IDS, metrics)
    ↑
aifw-pf (PfBackend trait + mock/ioctl implementations)
    ↑
aifw-core (engines: rules, NAT, VPN, geo-IP, HA, shaping, audit, DB)
    ↑
aifw-conntrack / aifw-plugins / aifw-ai / aifw-ids / aifw-metrics
    ↑
aifw-api (Axum REST API) / aifw-daemon / aifw-cli / aifw-tui / aifw-setup
```

### PfBackend: Cross-Platform Development

The `PfBackend` trait (`aifw-pf/src/backend.rs`) abstracts pf operations. Backend selection is **compile-time** via `#[cfg(target_os)]`, not feature flags:

- **Linux/WSL** (`mock.rs`): `PfMock` — in-memory rule storage for development/testing
- **FreeBSD** (`ioctl.rs`): `PfIoctl` — real pfctl commands via sudo

`aifw_pf::create_backend()` returns the correct implementation automatically. All development and testing works on Linux/WSL with the mock backend.

### Engine Pattern

All core engines (`aifw-core/src/`) follow the same structure:

```rust
pub struct XEngine {
    pool: SqlitePool,           // database handle
    pf: Arc<dyn PfBackend>,     // shared pf backend
    anchor: String,             // pf anchor name (e.g., "aifw", "aifw-nat")
}
```

Engines: `RuleEngine` (engine.rs), `NatEngine` (nat.rs), `AliasEngine` (alias.rs), `GeoIpEngine` (geoip.rs), `VpnEngine` (vpn.rs), `ShapingEngine` (shaping.rs), `HaEngine` / `ClusterEngine` (ha.rs), plus the multiwan family (`InstanceEngine`, `GatewayEngine`, `GroupEngine`, `PolicyEngine`, `LeakEngine`, `PreflightEngine`, `SlaEngine`) under `multiwan/`.

Each engine has its own `migrate()` method that creates its SQLite tables. Migrations are **inline SQL** in Rust code (no separate migration files); columns added after a table shipped go through `aifw_core::schema::add_column_if_missing` (never a raw `ALTER TABLE` — a guard test refuses it), and brand-new schema goes in `aifw-core/migrations/`.

**Verb convention (#199).** An engine that manages one resource uses bare verbs: `add` / `get` / `list` / `update` / `delete` (`RuleEngine`, `NatEngine`, `GeoIpEngine`, `AliasEngine`, the multiwan engines). An engine that manages several resources uses `verb_<noun>`: `add_wg_tunnel`, `list_carp_vips`, `update_queue`. Applying to pf is `apply`/`apply_rules`; clearing is `flush`/`flush_rules`.

**Validation (#194).** Engines own validation: `add`/`update` re-validate every write (`validate_rule`, `validate_nat_rule`, `GeoIpEngine::validate`, `AliasEngine::validate_name`, `WgTunnel::validate_addresses`…), so API, CLI, restore and cluster snapshots share one set of invariants. Handlers only translate request → domain type and map engine errors with `routes::engine_error` (Validation → 400, NotFound → 404, Conflict → 409, else 500), or `routes::engine_error_body` when the reason must reach the caller (same mapping, `{"message"}` body); a guard test fails if a handler calls `aifw_core::validation::` itself.

**Anchor convention (#198).** All pf anchor names live in `aifw_common::anchors` (`FILTER = "aifw"`, `NAT = "aifw-nat"`, `VPN`, `GEOIP`, `TLS`, `HA`, `PBR`, `MWAN_LEAK`, `MWAN_REPLY`, `RATELIMIT`, `PLUGINS`; `FILTER_HOOKS` is the pf.conf hook list in evaluation order, plugins first). Engines default to their constant in `new()`; `with_anchor()` exists for tests, callers don't pass anchors. **Order matters (#735):** AiFw anchors decide with `quick` rules and `aifw` ends in a catch-all block, so an anchor hooked after `aifw` never sees traffic — block-only anchors (plugins, geo-IP) go before any anchor with `pass quick`; a guard test pins it and `patch_pf_conf` reorders existing installs. A new engine adds its `aifw-<domain>` constant there and to `FILTER_HOOKS` so setup writes the hook; existing installs get it from `aifw-api/src/pf_conf_patch.rs` (`patch_pf_conf`), which must learn any new hook.

### Secrets at Rest (#298)

Secret columns are sealed with AES-256-GCM via `aifw_core::secrets` (`seal` on write, `open`/`open_opt`/`open_lossy` on read; values without the `enc:v1:` prefix are legacy plaintext and pass through). Master key: `/var/db/aifw/secrets.key`, derived as `<db dir>/secrets.key` (`secrets::configure_from_db_path`) so scratch DBs get their own key. When you add a new secret column: seal at every write site, open at every read site, and add it to `secrets::SEALED_COLUMNS` / `SEALED_KV` so the startup `seal_legacy_rows` pass covers upgrades.

### Database Layer

Central type: `Database` struct in `aifw-core/src/db.rs` wrapping `SqlitePool`.

- `Database::new(path)` — file-based SQLite
- `Database::new_in_memory()` — for tests
- Production path: `/var/db/aifw/aifw.db`

### API Architecture

**Router** (`aifw-api/src/main.rs` → `build_router()`): Three-tier routing:

1. **Public routes** — `/auth/login`, `/auth/register`, OAuth callbacks (no auth)
2. **Admin routes** — user management, config import/export, updates (`require_admin` middleware)
3. **Protected routes** — everything else (`auth_middleware` only)

**Auth middleware** (`aifw-api/src/auth/mod.rs`) extracts identity from:
- `Authorization: Bearer <JWT>` header
- `Authorization: ApiKey <key>` header
- `?ticket=<id>` query param (WebSocket/SSE) — single-use, 30-second
  ticket issued by `POST /auth/ws-ticket` (see `auth::ws_ticket`).
- `aifw_at` HttpOnly session cookie (browser UI; SEC-M7 #304, see
  `auth::cookies`) — fallback when no header/ticket is present. Cookie-authed
  non-GET requests must also send the `X-AiFw-Csrf` header; the UI never
  stores the JWT in `localStorage`.

**AppState** holds all engines as `Arc<T>`, shared `Arc<dyn PfBackend>`, and `SqlitePool`. Passed to handlers via Axum's `State` extractor.

### Test Patterns

Tests use in-memory SQLite and mock pf:
```rust
let db = Database::new_in_memory().await.unwrap();
let pf: Arc<dyn PfBackend> = Arc::new(aifw_pf::PfMock::new());
let engine = RuleEngine::new(db, pf);
```

API integration tests use `axum_test::TestServer` with `create_app_state_in_memory()`.

### pf Anchors

AiFw rules live in isolated pf anchors (`aifw`, `aifw-nat`, `aifw-vpn`, `aifw-geoip`, etc.), never touching system pf config.

## CLI (`aifw`, crate aifw-cli)

`aifw` is a client of the REST API (CLI v2): lib + thin bin, built on
`aifw-client`. Each group is a clap enum + `run()` in
`aifw-cli/src/commands/<group>.rs`; shared plumbing (contexts/credentials,
connection resolution, output, prompts, exit codes, fan-out) is in
`aifw-cli/src/cli/`.

- **Only `commands/local/` may touch the DB or pf** (break-glass `aifw local …`);
  a guard test (`only_local_touches_the_database_or_pf`) enforces it.
- Output: render API JSON through column specs (`col("HEADER", "/json/pointer")`);
  `-o json|yaml` prints the API response unchanged. Edits must follow the
  endpoint: full-replace PUTs get the current object merged with flags.
- Exit codes are a contract (3 unauth, 4 forbidden, 5 not found, 6 validation,
  7 unreachable/TLS, 8 partial fan-out, 9 rolled back). Endpoints that answer
  200 on failure must still exit non-zero (`ctx.service_message`).
- Tests: CLI integration tests live in `aifw-api/src/tests/cli_*.rs` and run
  real commands (`aifw_cli::run`) against the real router over TCP
  (`cli_harness.rs`). `app.rs` `compat_tests` pins every external caller's
  invocation (maintenance cron, aifw-console, ha-verify.sh, build scripts).
- On the box, root authenticates with `/usr/local/etc/aifw/cli.key`
  (reserved key name `aifw-cli-local`, minted on first use, re-minted on 401).
  On-box automation must call `aifw --context local …` (`local` is reserved:
  always this appliance) — see the maintenance cron (`/etc/cron.d/aifw-updates`),
  aifw-console and `scripts/ha-verify.sh`.
- Fan-out is allowed only for the exact paths in `cli/fanout.rs`
  `READ_ONLY_PATHS`; add new read-only commands there (a test checks each exists).

## Web UI

Next.js 15 with `output: "export"` (static HTML, no Node.js on appliance). Tailwind CSS 4, TypeScript. Served by the API via `--ui-dir` flag on port 8080.

### UI Page Structure (#428)

Pages stay presentational; an ESLint `max-lines` guard caps `src/app/**/page.tsx` at 1000 lines. Layer resource code as:

- `src/lib/api/<resource>.ts` — TypeScript types + typed API functions wrapping the `api` client from `src/lib/api.ts` (no React here)
- `src/hooks/use<Resource>.ts` — per-resource hooks owning state, loading, CRUD actions, and feedback (`useFeedback` for the success/error banner)
- `src/app/<route>/components/` — route-local presentational components (props in, callbacks out; no fetching)

## External Components

`freebsd/manifest.json` is the single source of truth listing all components. AiFw depends on companion services built from separate repos:
- **TrafficCop** — reverse proxy
- **rDHCP** — DHCP server
- **rDNS** — DNS resolver
- **rTIME** — NTP/PTP time sync

Release builds (CI, `build-local.sh`, `build-update.sh`) install them from crates.io (`trafficcop`, `rdhcpd`, `rdns-server`, `rtimed`) at the exact versions pinned in the manifest (#651). `deploy.sh` (dev flow) still builds sibling checkouts.

## FreeBSD Deployment

### ISO Build (CI)
`gh release create vX.Y.Z --prerelease --generate-notes` → `.github/workflows/build-iso.yml` runs the FreeBSD functional gate, builds UI on Linux, compiles Rust in FreeBSD VM, produces ISO + USB IMG, boot-smokes it, and uploads everything into that release. Pushing a tag alone no longer builds anything.

### Local Build
```bash
sudo sh freebsd/build-local.sh [version]   # on FreeBSD — full build + ISO
```

### Deploy to Test VM
```bash
ssh root@172.29.69.159 "cd /root/AiFw && sh freebsd/deploy.sh"
```
Deploy script: pulls latest, builds Rust + UI, stops services, copies binaries to `/usr/local/sbin/`, UI to `/usr/local/share/aifw/ui/`, restarts services.

## Boot Flow

1. ISO boots → auto-login → `aifw-console` menu (OPNsense-style)
2. First boot: `aifw_firstboot` rc.d script runs `aifw-setup` wizard
3. Setup: root password, hostname, network, admin account, 2FA, firewall policy
4. Services start as `aifw` user (UID 470) — daemon + API on port 8080

## API Endpoints

Base: `http://<ip>:8080/api/v1/`

- **Rules**: `GET/POST /rules`, `GET/PUT/DELETE /rules/{id}`, `PUT /rules/reorder`
- **NAT**: `GET/POST /nat`, `PUT/DELETE /nat/{id}`
- **VPN**: `GET/POST /vpn/wg`, `PUT/DELETE /vpn/wg/{id}`, peers at `/vpn/wg/{id}/peers`; IPsec IKEv2 tunnels at `/vpn/ipsec/tunnels` (CRUD + `/{id}/start|stop|status`, fleet status at `/vpn/ipsec/status`; engine in `aifw-core/src/ipsec.rs`, strongSwan/swanctl-backed); legacy read-only SA records at `/vpn/ipsec`
- **Geo-IP**: `GET/POST /geoip`, `PUT/DELETE /geoip/{id}`, `GET /geoip/lookup/{ip}`, `GET /geoip/policy`, `GET /geoip/check/{ip}`, `POST /geoip/traffic/reset`; database at `GET/PUT /geoip/database`, `POST /geoip/database/refresh|upload` (GeoLite2 CSV release loaded from `<db dir>/geoip`, MaxMind download on a schedule — `aifw-api/src/geoip_db.rs`). Block-only (#735): rules compile (`aifw_common::geoip_policy`) into three merged root tables + ≤3 WAN-bound block rules; "allow" is an allow-list, never a `pass`. The anchor references root tables and must never define them (#704)
- **Auth**: `/auth/login`, `/auth/totp/*`, `/auth/refresh`, `/auth/logout`, `/auth/users`, `/auth/api-keys` (self-service create/list/revoke; keys are bound to their creator, optionally role-narrowed and expiring), `/auth/oauth/*`
- **Internal CA**: `GET/POST /ca`, `GET /ca/cert.pem`, `GET /ca/crl`, `GET/POST /ca/certs`, `GET/DELETE /ca/certs/{id}`, `GET /ca/certs/{id}/cert.pem|key.pem`, `POST /ca/certs/{id}/revoke`, `POST /ca/certs/{id}/use-for-ui` (installs the cert + CA chain as the API/web UI certificate via `aifw_core::api_tls` and restarts the API; the ACME local-tls-store export uses the same path)
- **Status**: `GET /status`, `/connections`, `/metrics`, `/logs`, `POST /reload`
- **IDS**: `GET/PUT /ids/config`, `POST /ids/reload`, `GET /ids/alerts`, `GET/PUT /ids/alerts/{id}`, `PUT /ids/alerts/{id}/acknowledge`, `GET/POST /ids/rulesets`, `PUT/DELETE /ids/rulesets/{id}`, `GET /ids/rules`, `GET/PUT /ids/rules/{id}`, `GET/POST /ids/suppressions` (paginated via `?limit=&offset=`), `DELETE /ids/suppressions/{id}`, `GET /ids/stats`
- **DNS**: `GET/PUT /dns`
- **Remote syslog**: `GET/PUT /settings/syslog`, `POST /settings/syslog/test`, `GET /settings/syslog/status` — forward pf logs / IDS alerts / app logs to a syslog server (shared client in `aifw-common/src/syslog/`, CLI `aifw syslog`, UI Settings → Remote Logging)
- **Log rotation**: `GET/PUT /settings/log-rotation`, `POST /settings/log-rotation/rotate` — size-based newsyslog policy for every AiFw service log (`aifw-core/src/log_rotation.rs` renders `/usr/local/etc/newsyslog.conf.d/aifw.conf`; rc.d runs daemon(8) with `-H`; CLI `aifw logrotate`, UI Settings → Logging → Log Rotation)
- **Multiwan**: `GET/POST /multiwan/instances`, gateways/groups/policies/leak/preflight/sla under `/multiwan/{gateways,groups,policies,leak,preflight,sla}` — load-balancing, SLA-driven failover, leak detection. Implementation in `aifw-core/src/multiwan/` + `aifw-api/src/multiwan.rs`.
- **Reverse proxy** (control plane for the external TrafficCop daemon): HTTP/TCP/UDP routers, services, middlewares, TLS certs, backend TLS profiles (`/reverse-proxy/servers-transports`) under `/reverse-proxy/*`. Implementation in `aifw-api/src/reverse_proxy.rs`; TrafficCop 2.0 specifics (backend TLS, write-time middleware rules, one-time 1.x compat migration, validate-before-apply) in `aifw-api/src/reverse_proxy_v2.rs`. Data plane is the `trafficcop` service shipped via `freebsd/manifest.json`; Apply refuses configs `trafficcop --validate` rejects.
- **Plugins**: `GET /plugins`, `GET /plugins/{name}`, `PUT /plugins/{name}/enabled`, `PATCH /plugins/{name}/settings`, `POST /plugins/{name}/reset`, `GET /plugins/{name}/status|logs`, `POST /plugins/{name}/actions/{action}`. Framework in `aifw-plugins` (registry, schema, sandboxed `PluginContext`, `aifw-plugins` pf anchor); built-ins under `aifw-plugins/src/builtin/` (`threat-feeds`, `notifier`); API + hook bridges in `aifw-api/src/plugins/`; CLI `aifw plugins`. Guide: `docs/plugins.md`.
- **ACME**: `GET/POST /acme/certs`, providers, exports under `/acme/*` — Let's Encrypt cert issuance + push to local TLS store / file / webhook.

## Code Rules

- `cargo check` must pass with zero warnings before commit
- `npm run build` must succeed (static export)
- No paid crates (ask first)
- Run `cargo test` before pushing

## Error Handling Policy (#188)

- **Library crates** (`aifw-common`, `aifw-core`, `aifw-pf`, `aifw-ids`, etc.) use `thiserror` with a crate-local `Error` enum and `Result<T> = std::result::Result<T, Error>`. `aifw_common::AifwError` is the cross-crate fallback when a per-crate enum doesn't yet exist.
- **Binary crates** (`aifw-api`, `aifw-cli`, `aifw-daemon`, `aifw-setup`) use `anyhow::Result` at the edges and convert to `StatusCode` / `String` errors in handler boundaries.
- **No `.unwrap()` in non-test production code.** Use `?` for propagation, `.expect("clear reason")` only when the call is **provably infallible** (with the invariant explained in the message), or refactor the function to return `Result`.
- **No silent `.ok()` or `let _ = ...` on fallible operations** unless the failure is truly unactionable. At minimum log via `tracing::warn!` so the failure is visible.
- A workspace-level test (`aifw-setup::sudoers_tests` pattern) gates regressions: when adding new sweep-style discipline, write a test that asserts the bad pattern doesn't reappear.
