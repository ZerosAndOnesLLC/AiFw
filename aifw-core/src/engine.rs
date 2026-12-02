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
        self.check_schedule_ref(&mut rule, None).await?;
        let pf_syntax = rule.to_pf_rule(&self.anchor);
        // PERF-H6 (#350): mutation + audit row commit together — one fsync
        // instead of two per rule change.
        let mut tx = self.db.pool().begin().await?;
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
        let stored: Option<Option<String>> =
            sqlx::query_scalar("SELECT schedule_id FROM rules WHERE id = ?1")
                .bind(rule.id.to_string())
                .fetch_optional(self.db.pool())
                .await?;
        self.check_schedule_ref(&mut rule, stored.flatten().as_deref())
            .await?;
        let mut tx = self.db.pool().begin().await?;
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
    /// priority slots they already occupy, in the order given; every rule is
    /// then renumbered `0..n` so ties (several rules at the default priority)
    /// can't swallow the move. A partial list — one filtered UI section, or
    /// `aifw rules reorder b a` — therefore reorders just those rules and
    /// leaves the rest where they are. One transaction, one audit row.
    pub async fn reorder(&self, ids: &[Uuid]) -> Result<()> {
        if ids.is_empty() {
            return Err(AifwError::Validation("no rule ids given".to_string()));
        }
        let mut seen = std::collections::HashSet::with_capacity(ids.len());
        if let Some(dup) = ids.iter().find(|id| !seen.insert(**id)) {
            return Err(AifwError::Validation(format!("rule {dup} listed twice")));
        }

        let mut tx = self.db.pool().begin().await?;
        let mut order: Vec<String> =
            sqlx::query_scalar("SELECT id FROM rules ORDER BY priority ASC, created_at ASC")
                .fetch_all(&mut *tx)
                .await?;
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

        let now = chrono::Utc::now().to_rfc3339();
        for (priority, id) in order.iter().enumerate() {
            sqlx::query(
                "UPDATE rules SET priority = ?1, updated_at = ?2 WHERE id = ?3 AND priority <> ?1",
            )
            .bind(priority as i64)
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
    /// window closing leaves its connections up). Kills the states between
    /// the rule's source and destination when a block rule becomes active or
    /// a pass rule becomes inactive. Best-effort: failures are logged, the
    /// ruleset itself is already correct. Returns states killed.
    pub async fn cut_connections_for_schedule_flip(&self, rule: &Rule, now_active: bool) -> u64 {
        let Some(pairs) = schedule_flip_kill_pairs(rule, now_active) else {
            return 0;
        };
        let mut killed = 0;
        for (src, dst) in pairs {
            match self.pf.kill_states_matching(&src, &dst).await {
                Ok(n) => killed += n,
                Err(e) => tracing::warn!(rule_id = %rule.id, %src, %dst, error = %e,
                    "schedule flip: killing states failed"),
            }
        }
        tracing::info!(rule_id = %rule.id, now_active, killed,
            "schedule flip: cut existing connections");
        killed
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
    async fn check_schedule_ref(&self, rule: &mut Rule, unchanged: Option<&str>) -> Result<()> {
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
            .fetch_optional(self.db.pool())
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
        let now = chrono::Local::now().naive_local();
        let mut pf_rules: Vec<String> = rules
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
            .map(|r| {
                let route = resolve_rule_route(r, &gateways);
                r.to_pf_rule_routed(&self.anchor, route)
            })
            .collect();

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
        Ok(pf_rules)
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

/// The `pfctl -k src -k dst` pairs that end the connections a schedule flip
/// should stop: a block rule entering its window, or a pass rule leaving it.
/// `None` when there is nothing to cut, or when cutting would be unsafe or
/// imprecise:
/// - source and destination both `any` (would flush the whole state table,
///   management sessions included);
/// - a table/alias address (pfctl -k takes hosts or CIDRs, not tables).
pub fn schedule_flip_kill_pairs(rule: &Rule, now_active: bool) -> Option<Vec<(String, String)>> {
    use aifw_common::{Action, Address};
    let cuts = match rule.action {
        Action::Pass => !now_active,
        Action::Block | Action::BlockDrop | Action::BlockReturn => now_active,
    };
    if !cuts {
        return None;
    }
    let specs = |a: &Address| -> Option<Vec<String>> {
        match a {
            Address::Any => Some(vec!["0.0.0.0/0".to_string(), "::/0".to_string()]),
            Address::Single(ip) => Some(vec![ip.to_string()]),
            Address::Network(ip, p) => Some(vec![format!("{ip}/{p}")]),
            Address::Table(_) => None,
        }
    };
    let (src, dst) = (&rule.rule_match.src_addr, &rule.rule_match.dst_addr);
    if matches!(src, Address::Any) && matches!(dst, Address::Any) {
        tracing::warn!(rule_id = %rule.id,
            "schedule flip: rule matches any→any; not killing states (would drop every connection)");
        return None;
    }
    let (Some(srcs), Some(dsts)) = (specs(src), specs(dst)) else {
        tracing::warn!(rule_id = %rule.id,
            "schedule flip: rule uses a table address; existing connections are not cut");
        return None;
    };
    let v6 = |s: &str| s.contains(':');
    let pairs: Vec<(String, String)> = srcs
        .iter()
        .flat_map(|s| dsts.iter().map(move |d| (s.clone(), d.clone())))
        .filter(|(s, d)| v6(s) == v6(d))
        .collect();
    (!pairs.is_empty()).then_some(pairs)
}
