use crate::backend::PfBackend;
use crate::error::PfError;
use crate::types::{PfLabelCounter, PfState, PfStats, PfTableEntry};
use async_trait::async_trait;
use std::collections::HashMap;
use std::net::IpAddr;
use tokio::sync::RwLock;

/// In-memory [`PfBackend`] used on Linux/WSL and in tests — the compile-time
/// counterpart of the FreeBSD [`crate::PfIoctl`]. Stores rules, NAT rules,
/// queues, tables, and states in `RwLock`ed maps; never touches real pf.
pub struct PfMock {
    rules: RwLock<HashMap<String, Vec<String>>>,
    nat_rules: RwLock<HashMap<String, Vec<String>>>,
    queues: RwLock<HashMap<String, Vec<String>>>,
    tables: RwLock<HashMap<String, Vec<IpAddr>>>,
    states: RwLock<Vec<PfState>>,
    label_counters: RwLock<HashMap<String, Vec<PfLabelCounter>>>,
    running: RwLock<bool>,
    iface_fibs: RwLock<HashMap<String, u32>>,
    fib_count: RwLock<u32>,
    armed_failures: RwLock<std::collections::HashSet<String>>,
}

impl PfMock {
    /// Create an empty mock backend with pf reported as running and one FIB
    pub fn new() -> Self {
        Self {
            rules: RwLock::new(HashMap::new()),
            nat_rules: RwLock::new(HashMap::new()),
            queues: RwLock::new(HashMap::new()),
            tables: RwLock::new(HashMap::new()),
            states: RwLock::new(Vec::new()),
            label_counters: RwLock::new(HashMap::new()),
            running: RwLock::new(true),
            iface_fibs: RwLock::new(HashMap::new()),
            fib_count: RwLock::new(1),
            armed_failures: RwLock::new(std::collections::HashSet::new()),
        }
    }

    /// Arm a persistent injected failure for the named backend operation
    /// (e.g. `"load_rules"`); every call to that op fails until
    /// [`Self::clear_fail`]. Test helper for #535 failure-injection suites.
    pub async fn fail_op(&self, op: &str) {
        self.armed_failures.write().await.insert(op.to_string());
    }

    /// Disarm an injected failure set by [`Self::fail_op`].
    pub async fn clear_fail(&self, op: &str) {
        self.armed_failures.write().await.remove(op);
    }

    async fn check_fail(&self, op: &str) -> Result<(), PfError> {
        if self.armed_failures.read().await.contains(op) {
            return Err(PfError::Other(format!("injected failure: {op}")));
        }
        Ok(())
    }

    /// Override the number of available FIBs for testing multi-WAN scenarios.
    pub async fn set_fib_count(&self, n: u32) {
        *self.fib_count.write().await = n.max(1);
    }

    /// Set the label counters [`PfBackend::get_label_counters`] reports
    /// for `anchor`.
    pub async fn set_label_counters(&self, anchor: &str, counters: Vec<PfLabelCounter>) {
        self.label_counters
            .write()
            .await
            .insert(anchor.to_string(), counters);
    }

    /// Inject mock states for testing
    pub async fn inject_states(&self, states: Vec<PfState>) {
        *self.states.write().await = states;
    }

    /// Set the running state for testing
    pub async fn set_running(&self, running: bool) {
        *self.running.write().await = running;
    }
}

impl Default for PfMock {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl PfBackend for PfMock {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn echoes_exact_rules(&self) -> bool {
        true
    }

    async fn add_rule(&self, anchor: &str, rule: &str) -> Result<(), PfError> {
        self.check_fail("add_rule").await?;
        tracing::debug!(anchor, rule, "mock: add_rule");
        let mut rules = self.rules.write().await;
        rules
            .entry(anchor.to_string())
            .or_default()
            .push(rule.to_string());
        Ok(())
    }

    async fn flush_rules(&self, anchor: &str) -> Result<(), PfError> {
        self.check_fail("flush_rules").await?;
        tracing::debug!(anchor, "mock: flush_rules");
        let mut rules = self.rules.write().await;
        rules.remove(anchor);
        Ok(())
    }

    async fn load_rules(&self, anchor: &str, new_rules: &[String]) -> Result<(), PfError> {
        self.check_fail("load_rules").await?;
        tracing::debug!(anchor, count = new_rules.len(), "mock: load_rules");
        let mut rules = self.rules.write().await;
        rules.insert(anchor.to_string(), new_rules.to_vec());
        Ok(())
    }

    async fn get_rules(&self, anchor: &str) -> Result<Vec<String>, PfError> {
        self.check_fail("get_rules").await?;
        let rules = self.rules.read().await;
        Ok(rules.get(anchor).cloned().unwrap_or_default())
    }

    async fn get_states(&self) -> Result<Vec<PfState>, PfError> {
        Ok(self.states.read().await.clone())
    }

    async fn get_stats(&self) -> Result<PfStats, PfError> {
        let rules = self.rules.read().await;
        let total_rules: usize = rules.values().map(|v| v.len()).sum();
        let states = self.states.read().await;
        Ok(PfStats {
            states_count: states.len() as u64,
            rules_count: total_rules as u64,
            running: *self.running.read().await,
            ..Default::default()
        })
    }

    async fn add_table_entry(&self, table: &str, addr: IpAddr) -> Result<(), PfError> {
        self.check_fail("add_table_entry").await?;
        tracing::debug!(%addr, table, "mock: add_table_entry");
        let mut tables = self.tables.write().await;
        let entries = tables.entry(table.to_string()).or_default();
        if !entries.contains(&addr) {
            entries.push(addr);
        }
        Ok(())
    }

    async fn replace_table_entries(
        &self,
        table: &str,
        entries: &[(IpAddr, u8)],
    ) -> Result<(), PfError> {
        self.check_fail("replace_table_entries").await?;
        tracing::debug!(table, count = entries.len(), "mock: replace_table_entries");
        let mut tables = self.tables.write().await;
        // Mock only tracks bare addresses, not prefixes — match the existing
        // add_table_entry contract.
        tables.insert(
            table.to_string(),
            entries.iter().map(|(ip, _)| *ip).collect(),
        );
        Ok(())
    }

    async fn remove_table_entry(&self, table: &str, addr: IpAddr) -> Result<(), PfError> {
        self.check_fail("remove_table_entry").await?;
        tracing::debug!(%addr, table, "mock: remove_table_entry");
        let mut tables = self.tables.write().await;
        if let Some(entries) = tables.get_mut(table) {
            entries.retain(|a| *a != addr);
        }
        Ok(())
    }

    async fn flush_table(&self, table: &str) -> Result<(), PfError> {
        self.check_fail("flush_table").await?;
        tracing::debug!(table, "mock: flush_table");
        let mut tables = self.tables.write().await;
        tables.remove(table);
        Ok(())
    }

    async fn get_table_entries(&self, table: &str) -> Result<Vec<PfTableEntry>, PfError> {
        let tables = self.tables.read().await;
        let entries = tables.get(table).cloned().unwrap_or_default();
        Ok(entries
            .into_iter()
            .map(|addr| PfTableEntry {
                addr,
                prefix: if addr.is_ipv4() { 32 } else { 128 },
                packets: 0,
                bytes: 0,
            })
            .collect())
    }

    async fn is_running(&self) -> Result<bool, PfError> {
        Ok(*self.running.read().await)
    }

    async fn load_nat_rules(&self, anchor: &str, rules: &[String]) -> Result<(), PfError> {
        self.check_fail("load_nat_rules").await?;
        tracing::debug!(anchor, count = rules.len(), "mock: load_nat_rules");
        // Mirror real pf semantics (#531): a plain `-f` load replaces every
        // rule class in the anchor. nat-class lines land in the nat ruleset
        // (`-sn`), filter-class lines (af-to pass rules) in the filter
        // ruleset (`-sr`).
        let (nat_class, filter_class): (Vec<String>, Vec<String>) =
            rules.iter().cloned().partition(|r| {
                ["nat ", "rdr ", "binat ", "nat-anchor", "rdr-anchor"]
                    .iter()
                    .any(|p| r.starts_with(p))
            });
        self.nat_rules
            .write()
            .await
            .insert(anchor.to_string(), nat_class);
        self.rules
            .write()
            .await
            .insert(anchor.to_string(), filter_class);
        Ok(())
    }

    async fn get_nat_rules(&self, anchor: &str) -> Result<Vec<String>, PfError> {
        self.check_fail("get_nat_rules").await?;
        let nat_rules = self.nat_rules.read().await;
        Ok(nat_rules.get(anchor).cloned().unwrap_or_default())
    }

    async fn flush_nat_rules(&self, anchor: &str) -> Result<(), PfError> {
        self.check_fail("flush_nat_rules").await?;
        tracing::debug!(anchor, "mock: flush_nat_rules");
        // Both classes, matching PfIoctl (-Fn + -Fr) — see load_nat_rules.
        self.nat_rules.write().await.remove(anchor);
        self.rules.write().await.remove(anchor);
        Ok(())
    }

    async fn load_queues(&self, anchor: &str, queue_defs: &[String]) -> Result<(), PfError> {
        self.check_fail("load_queues").await?;
        tracing::debug!(anchor, count = queue_defs.len(), "mock: load_queues");
        let mut queues = self.queues.write().await;
        queues.insert(anchor.to_string(), queue_defs.to_vec());
        Ok(())
    }

    async fn get_queues(&self, anchor: &str) -> Result<Vec<String>, PfError> {
        let queues = self.queues.read().await;
        Ok(queues.get(anchor).cloned().unwrap_or_default())
    }

    async fn flush_queues(&self, anchor: &str) -> Result<(), PfError> {
        self.check_fail("flush_queues").await?;
        tracing::debug!(anchor, "mock: flush_queues");
        let mut queues = self.queues.write().await;
        queues.remove(anchor);
        Ok(())
    }

    async fn set_interface_fib(&self, iface: &str, fib: u32) -> Result<(), PfError> {
        tracing::debug!(iface, fib, "mock: set_interface_fib");
        let fib_count = *self.fib_count.read().await;
        if fib >= fib_count {
            return Err(PfError::Other(format!(
                "fib {fib} out of range (net.fibs={fib_count})"
            )));
        }
        self.iface_fibs.write().await.insert(iface.to_string(), fib);
        Ok(())
    }

    async fn get_interface_fib(&self, iface: &str) -> Result<u32, PfError> {
        Ok(self
            .iface_fibs
            .read()
            .await
            .get(iface)
            .copied()
            .unwrap_or(0))
    }

    async fn list_fibs(&self) -> Result<u32, PfError> {
        Ok(*self.fib_count.read().await)
    }

    async fn kill_states_on_iface(&self, iface: &str) -> Result<u64, PfError> {
        tracing::debug!(iface, "mock: kill_states_on_iface");
        let mut states = self.states.write().await;
        let before = states.len();
        states.retain(|s| s.iface.as_deref() != Some(iface));
        Ok((before - states.len()) as u64)
    }

    async fn kill_states_for_label(&self, label: &str) -> Result<u64, PfError> {
        tracing::debug!(label, "mock: kill_states_for_label");
        Ok(0)
    }

    async fn kill_states_between(&self, src: IpAddr, dst: IpAddr) -> Result<u64, PfError> {
        self.check_fail("kill_states_between").await?;
        let mut states = self.states.write().await;
        let before = states.len();
        states.retain(|s| !(s.src_addr == src && s.dst_addr == dst));
        Ok((before - states.len()) as u64)
    }

    async fn kill_states_matching(&self, src: &str, dst: &str) -> Result<u64, PfError> {
        self.check_fail("kill_states_matching").await?;
        let mut states = self.states.write().await;
        let before = states.len();
        states.retain(|s| !(spec_contains(src, s.src_addr) && spec_contains(dst, s.dst_addr)));
        Ok((before - states.len()) as u64)
    }

    async fn get_label_counters(&self, anchor: &str) -> Result<Vec<PfLabelCounter>, PfError> {
        self.check_fail("get_label_counters").await?;
        Ok(self
            .label_counters
            .read()
            .await
            .get(anchor)
            .cloned()
            .unwrap_or_default())
    }
}

/// Whether a `pfctl -k` host/CIDR spec covers `ip` (mock only). Families
/// never match across v4/v6, mirroring pf.
fn spec_contains(spec: &str, ip: IpAddr) -> bool {
    let (base, prefix) = match spec.split_once('/') {
        Some((b, p)) => (b, p.parse::<u32>().ok()),
        None => (spec, None),
    };
    let Ok(base) = base.parse::<IpAddr>() else {
        return false;
    };
    match (base, ip) {
        (IpAddr::V4(b), IpAddr::V4(i)) => {
            let bits = prefix.unwrap_or(32).min(32);
            let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
            u32::from(b) & mask == u32::from(i) & mask
        }
        (IpAddr::V6(b), IpAddr::V6(i)) => {
            let bits = prefix.unwrap_or(128).min(128);
            let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
            u128::from(b) & mask == u128::from(i) & mask
        }
        _ => false,
    }
}
