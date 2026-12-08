use aifw_common::{AifwError, Result, Rule, RuleStatus};
use aifw_pf::PfBackend;
use sqlx::SqlitePool;
use std::sync::Arc;
use uuid::Uuid;

use crate::audit::{AuditAction, AuditLog};
use crate::db::Database;
use crate::validation::validate_rule;

const DEFAULT_ANCHOR: &str = aifw_common::anchors::FILTER;

/// Resolve a rule's policy-routing gateway reference to the `(interface,
/// next_hop)` pair `route-to` needs (#540). Falls back to default routing
/// (None) with a warning when the gateway is missing or currently down —
/// blackholing traffic at a dead next-hop would be worse than the default
/// route — or when the stored record fails validation.
fn resolve_rule_route<'a>(
    rule: &aifw_common::Rule,
    gateways: &'a std::collections::HashMap<String, (String, String, String)>,
) -> Option<(&'a str, &'a str)> {
    let gw_id = rule.gateway.as_deref()?;
    let Some((iface, next_hop, state)) = gateways.get(gw_id) else {
        tracing::warn!(rule_id = %rule.id, gateway = %gw_id,
            "rule references a missing gateway; using default routing");
        return None;
    };
    if state == "down" {
        tracing::warn!(rule_id = %rule.id, gateway = %gw_id,
            "policy-routing gateway is down; using default routing");
        return None;
    }
    // Both values land in pf rule text — re-validate shape even though the
    // gateway API validated them at creation.
    let iface_ok = !iface.is_empty()
        && iface
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if !iface_ok || next_hop.parse::<std::net::IpAddr>().is_err() {
        tracing::warn!(rule_id = %rule.id, gateway = %gw_id,
            "gateway record failed validation; using default routing");
        return None;
    }
    Some((iface.as_str(), next_hop.as_str()))
}

/// Filter-rule engine: persists [`Rule`]s in the SQLite `rules` table and
/// renders active ones into pf syntax loaded into the `aifw` anchor
/// (override via [`Self::with_anchor`]). Every mutation commits its audit
/// row in the same transaction.
pub struct RuleEngine {
    db: Database,
    pf: Arc<dyn PfBackend>,
    audit: AuditLog,
    anchor: String,
    /// Extra rules injected by other engines (e.g. VPN pass rules) that must
    /// appear in the aifw anchor before the default block rule.
    extra_rules: tokio::sync::RwLock<Vec<String>>,
}

impl RuleEngine {
    /// Build a rule engine over the shared pool and pf backend, targeting
    /// the default `aifw` anchor
    pub fn new(pool: SqlitePool, pf: Arc<dyn PfBackend>) -> Self {
        let audit = AuditLog::new(pool.clone());
        let db = Database::from_pool(pool);
        Self {
            db,
            pf,
            audit,
            anchor: DEFAULT_ANCHOR.to_string(),
            extra_rules: tokio::sync::RwLock::new(Vec::new()),
        }
    }

    /// Replace the target pf anchor (builder style)
    pub fn with_anchor(mut self, anchor: String) -> Self {
        self.anchor = anchor;
        self
    }

    /// Validate and insert a rule; the rule row and its audit entry commit
    /// in one transaction. pf is untouched until [`Self::apply_rules`].
    /// Fails on validation or DB errors.
    pub async fn add(&self, mut rule: Rule) -> Result<Rule> {
        validate_rule(&rule)?;
        // PERF-H6 (#350): mutation + audit row commit together — one fsync
        // instead of two per rule change. The schedule check runs in the
        // same transaction so a concurrent schedule delete can't slip
        // between check and insert.
        let mut tx = self.db.pool().begin().await?;
        Self::check_schedule_ref(&mut tx, &mut rule, None).await?;
        let pf_syntax = rule.to_pf_rule(&self.anchor);
        Database::insert_rule_on(&mut *tx, &rule).await?;
        AuditLog::log_on(
            &mut *tx,
            AuditAction::RuleAdded,
            Some(rule.id),
            &format!("pf: {pf_syntax}"),
            "engine",
        )
        .await?;
        tx.commit().await?;
        tracing::info!(id = %rule.id, label = ?rule.label, "rule added");
        Ok(rule)
    }

    /// Fetch a rule by id. Fails with `NotFound` if it doesn't exist
    pub async fn get(&self, id: Uuid) -> Result<Rule> {
        self.db
            .get_rule(id)
            .await?
            .ok_or_else(|| AifwError::NotFound(format!("rule {id} not found")))
    }

    /// All rules ordered by priority, then creation time
    pub async fn list(&self) -> Result<Vec<Rule>> {
        self.db.list_rules().await
    }

    /// Validate and update a rule; the update and its audit entry commit in
    /// one transaction. Fails with `NotFound` for an unknown id. pf is
    /// untouched until [`Self::apply_rules`].
    pub async fn update(&self, mut rule: Rule) -> Result<()> {
        validate_rule(&rule)?;
        let mut tx = self.db.pool().begin().await?;
        let stored: Option<Option<String>> =
            sqlx::query_scalar("SELECT schedule_id FROM rules WHERE id = ?1")
                .bind(rule.id.to_string())
                .fetch_optional(&mut *tx)
                .await?;
        Self::check_schedule_ref(&mut tx, &mut rule, stored.flatten().as_deref()).await?;
        Database::update_rule_on(&mut *tx, &rule).await?;
        AuditLog::log_on(
            &mut *tx,
            AuditAction::RuleUpdated,
            Some(rule.id),
            &format!("pf: {}", rule.to_pf_rule(&self.anchor)),
            "engine",
        )
        .await?;
        tx.commit().await?;
        tracing::info!(id = %rule.id, "rule updated");
        Ok(())
    }

    /// Delete a rule; the delete and its audit entry commit in one
    /// transaction. Fails with `NotFound` for an unknown id
    pub async fn delete(&self, id: Uuid) -> Result<()> {
        let mut tx = self.db.pool().begin().await?;
        Database::delete_rule_on(&mut *tx, id).await?;
        AuditLog::log_on(
            &mut *tx,
            AuditAction::RuleRemoved,
            Some(id),
            "rule deleted",
            "engine",
        )
        .await?;
        tx.commit().await?;
        tracing::info!(%id, "rule deleted");
        Ok(())
    }

    /// Reorder rules (pf evaluation order). The listed rules take the
    /// priority slots they already occupy, in the order given, so a partial
    /// list — one filtered UI section, or `aifw rules reorder b a` — reorders
    /// just those rules and leaves the rest where they are. Priority values
    /// are kept (the listed rules swap them) when that yields an unambiguous
    /// order; only when ties would make the order depend on creation time
    /// (e.g. several rules at the default priority) is every rule renumbered
    /// `0..n`. One transaction, one audit row.
    pub async fn reorder(&self, ids: &[Uuid]) -> Result<()> {
        if ids.is_empty() {
            return Err(AifwError::Validation("no rule ids given".to_string()));
        }
        let mut seen = std::collections::HashSet::with_capacity(ids.len());
        if let Some(dup) = ids.iter().find(|id| !seen.insert(**id)) {
            return Err(AifwError::Validation(format!("rule {dup} listed twice")));
        }

        let mut tx = self.db.pool().begin().await?;
        let current: Vec<(String, i64)> =
            sqlx::query_as("SELECT id, priority FROM rules ORDER BY priority ASC, created_at ASC")
                .fetch_all(&mut *tx)
                .await?;
        let mut order: Vec<String> = current.iter().map(|(id, _)| id.clone()).collect();
        let wanted: Vec<String> = ids.iter().map(Uuid::to_string).collect();
        let mut slots = Vec::with_capacity(wanted.len());
        for id in &wanted {
            let pos = order
                .iter()
                .position(|r| r == id)
                .ok_or_else(|| AifwError::NotFound(format!("rule {id} not found")))?;
            slots.push(pos);
        }
        slots.sort_unstable();
        for (slot, id) in slots.into_iter().zip(wanted) {
            order[slot] = id;
        }

        // Slot i keeps its current priority value; the rule now in slot i
        // takes it. Valid only if priorities strictly increase along the new
        // order — otherwise ties would let created_at decide.
        let kept: Vec<i64> = current.iter().map(|(_, p)| *p).collect();
        let unambiguous = kept.windows(2).all(|w| w[0] < w[1]);
        let target: Vec<i64> = if unambiguous {
            kept
        } else {
            (0..order.len() as i64).collect()
        };
        let now = chrono::Utc::now().to_rfc3339();
        for (id, priority) in order.iter().zip(target) {
            sqlx::query(
                "UPDATE rules SET priority = ?1, updated_at = ?2 WHERE id = ?3 AND priority <> ?1",
            )
            .bind(priority)
            .bind(&now)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        }
        AuditLog::log_on(
            &mut *tx,
            AuditAction::RuleUpdated,
            None,
            &format!("reordered {} rules", ids.len()),
            "engine",
        )
        .await?;
        tx.commit().await?;
        tracing::info!(count = ids.len(), "rules reordered");
        Ok(())
    }

    /// Every active rule that references a schedule, paired with whether
    /// it is inside its window at `now` (appliance local time). The daemon's
    /// schedule watcher diffs successive snapshots to find window flips.
    pub async fn scheduled_rule_windows(
        &self,
        now: chrono::NaiveDateTime,
    ) -> Result<Vec<(Rule, bool)>> {
        let (rules, schedules) =
            tokio::try_join!(self.db.list_active_rules(), self.db.list_schedule_specs())?;
        Ok(rules
            .into_iter()
            .filter(|r| r.schedule_id.is_some())
            .map(|r| {
                let active = aifw_common::schedule::rule_schedule_active(
                    r.schedule_id.as_deref(),
                    &schedules,
                    now,
                );
                (r, active)
            })
            .collect())
    }

    /// Cut connections that outlive a schedule flip. pf matches packets
    /// against existing states before rules, so without this a block window
    /// opening leaves every already-open connection running (and a pass
    /// window closing leaves its connections up). When a block rule becomes
    /// active or a pass rule inactive, the states the rule *itself* matches
    /// (protocol, addresses, ports, family, direction, interface) are killed
    /// one by one by pf state id — never every state between two hosts.
    /// Rules that can't be matched precisely are skipped (see
    /// [`schedule_flip_scope`]). Best-effort: failures are logged, the
    /// ruleset itself is already correct. Returns states killed.
    pub async fn cut_connections_for_schedule_flip(&self, rule: &Rule, now_active: bool) -> u64 {
        if !schedule_flip_cuts(rule, now_active) {
            return 0;
        }
        if let Err(why) = schedule_flip_scope(rule) {
            tracing::warn!(rule_id = %rule.id, reason = why,
                "schedule flip: existing connections not cut");
            return 0;
        }
        let states = match self.pf.get_states().await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(rule_id = %rule.id, error = %e,
                    "schedule flip: listing pf states failed; existing connections not cut");
                return 0;
            }
        };
        let mut killed = 0;
        for st in states.iter().filter(|st| state_matches_rule(rule, st)) {
            if st.id == 0 {
                continue; // no id parsed; can't kill precisely
            }
            match self.pf.kill_state_by_id(st.id).await {
                Ok(n) => killed += n,
                Err(e) => tracing::warn!(rule_id = %rule.id, state_id = st.id, error = %e,
                    "schedule flip: killing state failed"),
            }
        }
        tracing::info!(rule_id = %rule.id, now_active, killed,
            "schedule flip: cut existing connections");
        killed
    }

    /// Persisted window states from the last time the schedule watcher
    /// acted (rule id -> in window). Lets a restarted daemon treat windows
    /// that flipped while it was down as flips.
    pub async fn load_schedule_window_state(
        &self,
    ) -> Result<std::collections::HashMap<Uuid, bool>> {
        let rows: Vec<(String, bool)> =
            sqlx::query_as("SELECT rule_id, active FROM schedule_window_state")
                .fetch_all(self.db.pool())
                .await?;
        Ok(rows
            .into_iter()
            .filter_map(|(id, active)| Uuid::parse_str(&id).ok().map(|u| (u, active)))
            .collect())
    }

    /// Replace the persisted window states with `snapshot`.
    pub async fn save_schedule_window_state(&self, snapshot: &[(Uuid, bool)]) -> Result<()> {
        let mut tx = self.db.pool().begin().await?;
        sqlx::query("DELETE FROM schedule_window_state")
            .execute(&mut *tx)
            .await?;
        for (id, active) in snapshot {
            sqlx::query("INSERT INTO schedule_window_state (rule_id, active) VALUES (?1, ?2)")
                .bind(id.to_string())
                .bind(*active)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Normalize and verify a rule's schedule reference: blank means "no
    /// schedule", and a non-blank id must name an existing schedule. A
    /// dangling reference would fail open (rule always on), so refuse it at
    /// write time instead of letting the time window silently vanish.
    ///
    /// `unchanged` is the reference already stored for this rule: keeping it
    /// is always allowed, so a rule left dangling by an older build (or a
    /// pre-schedules backup) can still be edited and reordered — the engine
    /// then treats it as unscheduled, exactly as before.
    async fn check_schedule_ref(
        conn: &mut sqlx::SqliteConnection,
        rule: &mut Rule,
        unchanged: Option<&str>,
    ) -> Result<()> {
        rule.schedule_id = rule
            .schedule_id
            .take()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let Some(id) = rule.schedule_id.as_deref() else {
            return Ok(());
        };
        if unchanged == Some(id) {
            return Ok(());
        }
        let exists: Option<i64> = sqlx::query_scalar("SELECT 1 FROM schedules WHERE id = ?1")
            .bind(id)
            .fetch_optional(&mut *conn)
            .await?;
        if exists.is_none() {
            return Err(AifwError::Validation(format!(
                "schedule {id} does not exist"
            )));
        }
        Ok(())
    }

    /// Set extra rules (e.g. VPN WAN pass rules) to be injected into the anchor
    /// before the default block rule on the next `apply_rules` call.
    pub async fn set_extra_rules(&self, rules: Vec<String>) {
        *self.extra_rules.write().await = rules;
    }

    /// Render the pf ruleset that [`Self::apply_rules`] would load: active
    /// rules inside their schedule window, plus injected extra rules.
    async fn render_pf_rules(&self) -> Result<Vec<String>> {
        let rules = self.db.list_active_rules().await?;
        let schedules = self.db.list_schedule_specs().await?;
        let gateways = self.db.list_gateway_routes().await;
        let rate_limits =
            crate::shaping::ShapingEngine::active_rate_limits_on(self.db.pool()).await?;
        let now = chrono::Local::now().naive_local();
        let mut limit_used = vec![false; rate_limits.len()];
        let mut pf_rules: Vec<String> = Vec::new();
        for r in rules
            .iter()
            .filter(|r| r.status == RuleStatus::Active)
            .filter(|r| {
                if let Some(id) = r.schedule_id.as_deref()
                    && !schedules.contains_key(id)
                {
                    tracing::warn!(rule_id = %r.id, schedule_id = %id,
                        "rule references a missing schedule; treating as unscheduled");
                }
                aifw_common::schedule::rule_schedule_active(
                    r.schedule_id.as_deref(),
                    &schedules,
                    now,
                )
            })
        {
            let route = resolve_rule_route(r, &gateways);
            // Rate limits (#736): the covered part of this pass rule, with
            // the limit's state options, goes right before it.
            for (i, rl) in rate_limits.iter().enumerate() {
                if let Ok(limited) = rl.limit_pass_rule(r) {
                    limit_used[i] = true;
                    pf_rules.push(limited.to_pf_rule_limited(
                        &self.anchor,
                        route,
                        Some(&rl.state_limits()),
                    ));
                }
            }
            pf_rules.push(r.to_pf_rule_routed(&self.anchor, route));
        }
        for (rl, used) in rate_limits.iter().zip(&limit_used) {
            if !used {
                tracing::warn!(rate_limit = %rl.name,
                    "rate limit covers no active quick stateful pass rule; it limits nothing");
            }
        }

        // Inject extra rules (VPN pass rules, etc.) before the first block rule
        let extras = self.extra_rules.read().await;
        if !extras.is_empty() {
            if let Some(pos) = pf_rules.iter().position(|r| r.starts_with("block ")) {
                for (i, extra) in extras.iter().enumerate() {
                    pf_rules.insert(pos + i, extra.clone());
                }
            } else {
                pf_rules.extend(extras.iter().cloned());
            }
        }

        // Overload tables and their blocks lead the anchor (#736), so a
        // source a limit has tripped is dropped before any pass rule —
        // including VPN extras. Tables are anchor-local in pf, which is why
        // they live here with the rules that fill them.
        let mut head: Vec<String> = Vec::new();
        for rl in &rate_limits {
            let table = rl.to_pf_table();
            if !head.contains(&table) {
                head.push(table);
            }
        }
        for rl in &rate_limits {
            head.push(rl.to_pf_block_rule());
        }
        head.extend(pf_rules);
        Ok(head)
    }

    /// Generate pf rules from active rules and load them into the pf anchor.
    /// Rules referencing a schedule are only compiled while inside their
    /// active window, evaluated against appliance local time (#537).
    /// Extra rules (from VPN, etc.) are inserted just before any block rule
    /// so they aren't shadowed by a `block quick` default.
    pub async fn apply_rules(&self) -> Result<()> {
        let pf_rules = self.render_pf_rules().await?;

        tracing::info!(
            anchor = %self.anchor,
            count = pf_rules.len(),
            "applying rules to pf"
        );

        self.pf
            .load_rules(&self.anchor, &pf_rules)
            .await
            .map_err(|e| AifwError::Pf(e.to_string()))?;

        self.audit
            .log(
                AuditAction::RulesApplied,
                None,
                &format!("{} rules applied to anchor {}", pf_rules.len(), self.anchor),
                "engine",
            )
            .await?;

        Ok(())
    }

    /// Verify the pf anchor holds the ruleset [`Self::apply_rules`] would
    /// render right now (#535 post-apply verification). Exact string
    /// comparison only works on backends that echo the loaded rules (the
    /// mock); real pfctl lists rules in canonical re-rendered form, so
    /// there the check degrades to the emptiness invariant (loaded a
    /// non-empty ruleset ⇒ anchor is non-empty, and vice versa). Full
    /// pfctl-side verification is tracked under the FreeBSD CI epic (#533).
    pub async fn verify_applied(&self) -> Result<()> {
        let expected = self.render_pf_rules().await?;
        let actual = self
            .pf
            .get_rules(&self.anchor)
            .await
            .map_err(|e| AifwError::Pf(e.to_string()))?;
        let mismatch = if self.pf.echoes_exact_rules() {
            actual != expected
        } else {
            actual.is_empty() != expected.is_empty()
        };
        if mismatch {
            return Err(AifwError::Pf(format!(
                "anchor {} holds {} rules but {} were expected — pf does not match the database",
                self.anchor,
                actual.len(),
                expected.len()
            )));
        }
        Ok(())
    }

    /// Flush all rules from the pf anchor
    pub async fn flush_rules(&self) -> Result<()> {
        self.pf
            .flush_rules(&self.anchor)
            .await
            .map_err(|e| AifwError::Pf(e.to_string()))?;
        self.audit
            .log(
                AuditAction::RulesFlushed,
                None,
                &format!("flushed anchor {}", self.anchor),
                "engine",
            )
            .await?;
        tracing::info!(anchor = %self.anchor, "flushed pf rules");
        Ok(())
    }

    /// The engine's audit log handle
    pub fn audit(&self) -> &AuditLog {
        &self.audit
    }

    /// The underlying pf backend
    pub fn pf(&self) -> &dyn PfBackend {
        self.pf.as_ref()
    }

    /// The underlying database handle
    pub fn db(&self) -> &Database {
        &self.db
    }

    /// The pf anchor this engine loads rules into
    pub fn anchor(&self) -> &str {
        &self.anchor
    }
}

/// Whether a schedule flip should end existing connections: a block rule
/// entering its window, or a pass rule leaving it.
pub fn schedule_flip_cuts(rule: &Rule, now_active: bool) -> bool {
    use aifw_common::Action;
    match rule.action {
        Action::Pass => !now_active,
        Action::Block | Action::BlockDrop | Action::BlockReturn => now_active,
    }
}

/// Whether a rule's match can be applied to pf states precisely enough to
/// cut connections safely. Refused (with the reason):
/// - an inverted (`!`) source or destination — the complement is huge and
///   getting it wrong would cut exactly the traffic the rule spares;
/// - table/alias addresses — their members aren't known here;
/// - source and destination both "any" (including `0.0.0.0/0` / `::/0`) —
///   that is the whole state table, management sessions included.
pub fn schedule_flip_scope(rule: &Rule) -> std::result::Result<(), &'static str> {
    use aifw_common::Address;
    if rule.src_invert || rule.dst_invert {
        return Err("rule uses an inverted (!) address");
    }
    let (src, dst) = (&rule.rule_match.src_addr, &rule.rule_match.dst_addr);
    if matches!(src, Address::Table(_)) || matches!(dst, Address::Table(_)) {
        return Err("rule uses a table/alias address");
    }
    if is_any(src) && is_any(dst) {
        return Err("rule matches any source to any destination");
    }
    Ok(())
}

/// `any`, or a network with prefix 0 (`0.0.0.0/0`, `::/0`).
fn is_any(a: &aifw_common::Address) -> bool {
    matches!(
        a,
        aifw_common::Address::Any | aifw_common::Address::Network(_, 0)
    )
}

fn addr_covers(a: &aifw_common::Address, ip: std::net::IpAddr) -> bool {
    use aifw_common::Address;
    use std::net::IpAddr;
    match a {
        Address::Any => true,
        Address::Table(_) => false,
        Address::Single(x) => *x == ip,
        Address::Network(base, prefix) => match (base, ip) {
            (IpAddr::V4(b), IpAddr::V4(i)) => {
                let bits = u32::from(*prefix).min(32);
                let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
                u32::from(*b) & mask == u32::from(i) & mask
            }
            (IpAddr::V6(b), IpAddr::V6(i)) => {
                let bits = u32::from(*prefix).min(128);
                let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
                u128::from(*b) & mask == u128::from(i) & mask
            }
            _ => false,
        },
    }
}

fn port_covers(range: Option<&aifw_common::PortRange>, port: u16) -> bool {
    range.is_none_or(|r| (r.start..=r.end).contains(&port))
}

/// Whether a pf state is traffic `rule` matches. Interface and direction
/// are only compared when pf recorded them (floating states have neither).
pub fn state_matches_rule(rule: &Rule, st: &aifw_pf::PfState) -> bool {
    use aifw_common::{Direction, IpVersion, Protocol};
    let proto = st.protocol.to_ascii_lowercase();
    let proto_ok = match rule.protocol {
        Protocol::Any => true,
        Protocol::Tcp => proto == "tcp",
        Protocol::Udp => proto == "udp",
        Protocol::TcpUdp => proto == "tcp" || proto == "udp",
        Protocol::Icmp => proto == "icmp",
        Protocol::Icmp6 => proto == "icmp6" || proto == "ipv6-icmp",
        Protocol::Esp => proto == "esp",
        Protocol::Ah => proto == "ah",
        Protocol::Gre => proto == "gre",
    };
    let family_ok = match rule.ip_version {
        IpVersion::Both => true,
        IpVersion::Inet => st.src_addr.is_ipv4(),
        IpVersion::Inet6 => st.src_addr.is_ipv6(),
    };
    let dir_ok = match (rule.direction, st.direction) {
        (Direction::Any, _) | (_, None) => true,
        (Direction::In, Some(d)) => d == aifw_pf::StateDirection::In,
        (Direction::Out, Some(d)) => d == aifw_pf::StateDirection::Out,
    };
    let iface_ok = match (&rule.interface, &st.iface) {
        (Some(want), Some(got)) => want.0 == *got,
        _ => true,
    };
    let m = &rule.rule_match;
    proto_ok
        && family_ok
        && dir_ok
        && iface_ok
        && addr_covers(&m.src_addr, st.src_addr)
        && addr_covers(&m.dst_addr, st.dst_addr)
        && port_covers(m.src_port.as_ref(), st.src_port)
        && port_covers(m.dst_port.as_ref(), st.dst_port)
}
