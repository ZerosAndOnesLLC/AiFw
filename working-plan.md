# AiFw GeoIP Enforcement (#735) — Working Plan

Goal: country blocking actually blocks, stays fast under load (SYN floods,
large allow-lists), and upgrades existing appliances safely.

Root cause: the `aifw-geoip` anchor is hooked after `aifw`, whose rules all
use `quick` and end in `block drop in log quick all`. On the test appliance,
`aifw-geoip` was evaluated 118 times in 4 days against 2.3M for `aifw`, and
both block rules matched 0 packets.

Decisions:
- GeoIP only ever **blocks**. It runs ahead of every anchor that has
  `pass quick` rules. Anything GeoIP lets through still goes through the
  filter rules.
- "Allow" means an **allow-list**: when any allow rules exist, inbound WAN
  traffic from outside the allowed countries is dropped. It never passes
  traffic itself.
- Rules apply on **WAN interfaces only**: interface_roles `wan` plus
  multi-WAN gateway interfaces. If no WAN interface is known, fall back to
  all interfaces and log a warning.
- **Outbound** blocking is a per-rule option, off by default. It uses
  `block return`, so LAN clients fail fast instead of timing out.
- Rate-limit and HA order problems are separate issues (#736, #737), not
  this branch (rate-limit rules are `pass quick` too and need their own
  design).
- Speed and scale: merged, CIDR-aggregated tables, so each new connection
  costs one radix lookup per direction however many countries are blocked;
  table capacity is managed explicitly (pf's default `table-entries` limit
  is 200k, and the US alone has about 264k GeoLite2 rows).

Workflow: one sub-phase at a time, `cargo check` with zero warnings, tests
for every change, commit after each phase, mark `[x]`. No version bump.
Branch `fix/735-geoip-enforcement` off `main`. Mack merges the PR.
Acceptance testing on dev VMs only, never on the 172.29.69.1 appliance.

(Previous working plan, CLI v2, was completed and is in git history.)

## Phase 1 — Hook order and upgrade path
- [x] `FILTER_HOOKS` = PLUGINS, GEOIP, PBR, MWAN_LEAK, MWAN_REPLY, FILTER,
      NAT, RATELIMIT, VPN, TLS, HA. Doc comment states the rule: anchors that
      only block run before any anchor containing `pass quick`
      (mwan-reply is `pass quick ... reply-to` for secondary WANs).
- [x] Guard test in `anchors.rs`: GEOIP comes before PBR, MWAN_REPLY and
      FILTER; PLUGINS stays first.
- [x] `patch_pf_conf` learns to reorder: if the known AiFw hooks are out of
      `FILTER_HOOKS` order, rewrite them in canonical order where the first
      hook was, and leave user and unknown lines in place. Must be idempotent.
- [x] Tests: the appliance's real pf.conf.aifw (old order) gets reordered; a
      current file is left alone (`None`); user lines between hooks survive;
      a second pass is a no-op.
- [x] Rename `ensure_rdr_anchor` → `ensure_pf_hooks` (it does far more
      than rdr now). Keep the `pfctl -nf` validation before committing.
- [x] aifw-setup test: generated pf.conf uses the new order.
- [x] Mirror the new order in `freebsd/tests/run-all.sh`; docs/geoip.md
      evaluation-order paragraph.
- NOTE (resolved in Phase 2): with only Phase 1, an existing geo-IP
  *allow* rule (`pass in quick`) would have passed all traffic from that
  country ahead of the filter rules.

## Phase 2 — Policy model and compiler (aifw-common / aifw-core)
- [x] `GeoIpDirection { In, Out, Both }` (default `In`, serde default) and a
      `direction` column via `add_column_if_missing`. Update restore,
      cluster snapshot and backup row types.
- [x] Engine validation: a country can't be both allow and block; allow
      rules must be `In`; at most one rule per (country, action).
- [x] Index fix: when `geoname_id` is empty, fall back to
      `registered_country_geoname_id`. Otherwise allow-list mode would block
      every anycast or unlocated range. Count rows still left without a
      country and expose the number in status.
- [x] CIDR aggregation: per address family, sort, drop covered prefixes and
      merge sibling pairs. Pure function with property tests (the
      aggregated set covers exactly the input set).
- [x] Pure `compile_policy(rules, index, wan_ifaces) -> GeoIpPlan` builds 3
      merged root tables (never defined in the anchor, #704):
      - `aifw_geoip_block_in`, `aifw_geoip_block_out`
      - `aifw_geoip_allow_in` (allowed countries plus bypass ranges:
        RFC1918, 100.64/10, 169.254/16, 127/8, multicast, ::1, fe80::/10,
        fc00::/7, ff00::/8, and the WAN's own subnets, so allow-list mode
        never cuts off the ISP gateway, DHCP or a CARP peer)

      and at most 3 rules, emitted only when their table is non-empty:
      ```
      block drop in quick on { $wan } from <aifw_geoip_block_in> label "geoip-block-in"
      block drop in quick on { $wan } from ! <aifw_geoip_allow_in> label "geoip-allowlist"
      block return out quick on { $wan } to <aifw_geoip_block_out> label "geoip-block-out"
      ```
- [x] Unit tests for the compiler: blocklist only, allow-list only, both,
      outbound, no WAN known, all rules disabled.
- [x] `apply_rules` / `verify_applied` driven by the compiled plan: fill
      non-empty tables → load anchor → empty unused tables (an allow-list
      rule is never live over an empty table; failure tests cover both
      edges). `rules_fingerprint` covers WAN interfaces + subnets.
- [x] Backup/restore carries `direction`; restored allow entries are
      normalised to inbound.
- [x] Fixed the old aggregator: it mapped IPv4 and IPv6 into one u128
      space (32.0.0.0/8 "covered" 2000::/8) and never re-cut unaligned
      unions. Rewritten as range merge + minimal CIDR cut.
- Real GeoLite2 data (2026-11-28): 1,082,658 rows; aggregating all of
  them takes ~21 ms. GeoLite2 is already near-minimal per country:
  US 264,492 → 262,029; RU 25,673 → 25,436. US-only allow-list = 262k
  entries, already over pf's 200k default — Phase 3 capacity work is
  required. US+CA+GB allow = 285k merged; 20-country blocklist = 145k.
- Per-rule labels no longer reach pf (countries share rules); the field
  stays as an operator note. UI/CLI wording follows in Phases 4–5.

## Phase 3 — Apply path: capacity, atomicity, states
- [x] Apply order: fill tables first (`-T replace` is atomic), then load the
      anchor. If any table fill fails, keep the previous anchor and return
      the error. Never load the allow-list rule over an empty or partial
      allow table, which would block the whole WAN.
- [x] Skip unchanged tables: keep a content hash per table in memory and
      only re-push on change (rule edits that don't change membership, and
      DB refreshes with the same data, cost nothing).
- [x] Capacity: before filling, compare the plan's entry count plus
      threat-feed and other table usage with the `table-entries` limit. The
      pf-tuning render (Settings → System) sets
      `set limit table-entries = max(200k, need * 1.25)`, reloads tuning
      first and enforces a memory ceiling (Validation error naming the cost
      when exceeded). Check sudoers covers any new pfctl form
      (`pfctl_sudoers_covers_invocations`).
- [x] Legacy cleanup: flush the old per-country `geoip_xx` tables once.
- [x] Existing connections: when the block set grows, read `pfctl -ss`,
      check the remote addresses against the compiled ranges in memory
      (binary search), and kill matching states with `pfctl -k src -k dst`
      (already granted). Bounded and logged.
- [x] Lockout guard: if the requesting client's IP (X-Forwarded-For)
      would be blocked by the new policy, the API returns 409 unless
      `confirm_lockout: true`.
- [x] Update `verify_applied` and the background re-apply fingerprint
      (include `direction`).
- [x] Lockout guard: engine side (`check_candidate`) done here; the 409 /
      `confirm_lockout` wiring lands with the API in Phase 4.
- [x] Applies are serialised (mutex); identical anchor reloads are
      skipped too (a reload zeroes pf's counters); `verify_applied`
      mismatch clears the remembered state.
- [x] Blocked-traffic counters (Mack, mid-phase): pf label counters per
      rule (`pfctl -a aifw* -sl`, new sudoers grant — the restart driver
      refreshes sudoers on update). pf zeroes them on every anchor reload
      and reboot, so totals are banked: held in RAM (UI polls never hit
      the DB), checkpointed to geoip_config once a minute by the
      background loop and on reset. Inbound = block-in + allow-list.
- [x] `pfctl -k src -k dst` via new `PfBackend::kill_states_between`,
      capped at 1000 pairs per apply.

## Phase 4 — API and CLI
- [x] Rules CRUD carries `direction`; errors go through `engine_error`.
- [x] `GET /geoip/policy`: mode (off / blocklist / allow-list / both), WAN
      interfaces, per-table entry counts (raw → aggregated), table-entries
      usage against the limit, label hit counters, rows without a country.
- [x] `GET /geoip/check/{ip}`: country plus the verdict GeoIP would give
      (blocked in / blocked out / allowed / not covered).
- [x] CLI: `aifw geoip add|update --direction`, `aifw geoip policy`,
      `aifw geoip check <ip>`. Add the new GETs to `READ_ONLY_PATHS`, add CLI
      integration tests, and keep `compat_tests` green.
- [x] `POST /geoip/traffic/reset`; `GET /geoip/policy` carries blocked
      in/out packets + bytes and `since`.
- [x] Write handlers return message bodies (400 reason, 409 lockout with
      the client's address and country) instead of a bare status, so the
      UI and CLI can explain a refusal. Lockout guard also covers delete.
- [x] CLI: `aifw geoip policy|status`, `check <ip>`, `reset-traffic`,
      `--direction`, `--confirm-lockout`; DIRECTION column;
      `human_bytes` moved to `cli::output`.

## Phase 5 — UI (thorough UX pass)
- [x] `lib/api/geoip.ts` types, `useGeoIp` hook (#428 layering).
- [x] Add rule: Block / Allow-list choice with plain-language help;
      direction selector for Block (Inbound / Outbound / Both).
- [x] Policy summary card: mode, WAN interfaces, live blocked counters,
      table capacity gauge, banner while allow-list mode is on.
- [x] Lockout confirmation dialog driven by the 409.
- [x] Lookup card shows the enforcement verdict, not just the country.
- [x] Blocked-traffic card (Mack): inbound / outbound packets + bytes,
      live rate from 10 s polls, since + reset. Policy card: mode, WAN
      interfaces, per-table networks, capacity bar, warnings.
- [x] Verified in a browser (headless Chrome over CDP, real GeoLite2
      release, 1,078,612 networks): US allow-list + RU/KP/CN blocks apply
      in ~0.4 s (debug build); check verdicts; lockout dialog as an
      8.8.8.8 client (trusted-proxy XFF) and "Apply anyway".
- [x] Lockout guard refined: only warns when a change *newly* blocks the
      caller (an admin already outside the policy reaches the box another
      way, so every edit would otherwise prompt).

## Phase 6 — Verification, docs, PR
- [x] Rewrote `freebsd/tests/t12-geoip.sh` to cover a geo-IP block
      beating an operator `pass quick` (the #735 proof), plus a
      blocked source on an allowed port (dropped), allow-list (outside
      source dropped, ISP/RFC1918 not), outbound `block return`, a
      state killed on block, label counters and the hook order.
- [ ] **Run t12 on a real kernel** — BLOCKED 2026-11-28: the FreeBSD dev
      VM 172.29.50.220 timed out on SSH and 172.29.50.110 now answers as a
      Linux box. Command once a VM is back:
      `TESTS="t02-pass-block t11-plugins t12-geoip" sudo sh freebsd/tests/run-all.sh --stop-services`
- [ ] Upgrade test on FreeBSD: start from a pf.conf.aifw with the old hook
      order and confirm `ensure_pf_hooks` reorders it and reloads cleanly
      (unit-tested against the appliance's real file; needs the VM).
- [x] Scale (Linux, real GeoLite2): aggregation of all 1.08M rows ~21 ms;
      US allow-list + RU/KP/CN = 332,952 entries, ~85 MB estimated, apply
      ~0.4 s in a debug build. Kernel memory / SYN-flood eval rate still
      need the VM.
- [x] README, docs (geoip page), CLAUDE.md anchor-ordering note; `cargo
      test`, `npm run lint`, `npm run build`.
- [x] Open the PR referencing #735 — PR #738.

## Review fixes (PR #738 review, 2026-11-28)
- [x] Pre-#735 `allow` rules disabled at upgrade and on restore of an
      older backup (they were no-ops; now they'd be an allow-list), with
      an operator notice (`DELETE /geoip/notice` dismisses).
- [x] Allow-list suspended (fails open, blocks still apply) when an
      allowed country has no networks or no WAN interface is known.
- [x] Counters banked right after every anchor reload (busy reload lost
      a generation).
- [x] State sweep honours state direction + known WAN interface
      (`PfState.direction`); floating inbound states are left alone.
- [x] Continent-level GeoLite2 locations fall back to the registered
      country.
- [x] Unique index on `geoip_rules(country)` (race-safe) where the data
      allows; pre-existing duplicates stay editable; restore skips dups.
- [x] Lockout/candidate checks moved into the engine (`*_guarded`);
      handlers map with the shared `routes::engine_error_body`
      (`AifwError::Conflict` → 409).
- [x] New timestamps use `time`, not chrono.
