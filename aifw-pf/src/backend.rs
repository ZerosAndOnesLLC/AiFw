use crate::types::{PfLabelCounter, PfState, PfStats, PfTableEntry};
use async_trait::async_trait;
use std::net::IpAddr;

/// Cross-platform abstraction over FreeBSD `pf`: anchored rule/NAT/queue
/// loading, table manipulation, state inspection, and FIB assignment.
///
/// Implemented by [`crate::PfMock`] (in-memory, Linux/WSL development and
/// tests) and [`crate::PfIoctl`] (real pfctl on FreeBSD); the right one is
/// chosen at compile time via `#[cfg(target_os)]` in [`crate::create_backend`].
#[async_trait]
pub trait PfBackend: Send + Sync {
    /// Downcast support so tests can reach implementation-specific helpers
    /// (e.g. [`crate::PfMock`] failure injection) through `Arc<dyn PfBackend>`.
    fn as_any(&self) -> &dyn std::any::Any;

    /// Whether `get_rules`/`get_nat_rules` return the exact strings that were
    /// loaded. True for the in-memory mock; false for the pfctl backend,
    /// which lists rules in pfctl's canonical re-rendered form (normalized
    /// keywords, possible expansion), so string equality against the loaded
    /// source is not meaningful there. Verification code uses this to pick
    /// between exact comparison and weaker invariants.
    fn echoes_exact_rules(&self) -> bool {
        false
    }

    /// Add a pf rule to the specified anchor
    async fn add_rule(&self, anchor: &str, rule: &str) -> Result<(), crate::PfError>;

    /// Dry-run parse a prospective ruleset against the real pf parser
    /// (`pfctl -n`) without applying it. Backends without a real parser
    /// (mock) accept everything — engines call this as a best-effort gate
    /// before persisting rules whose syntax only real pfctl can judge
    /// (e.g. af-to cross-family translation, #531).
    async fn validate_rules(&self, _anchor: &str, _rules: &[String]) -> Result<(), crate::PfError> {
        Ok(())
    }

    /// Remove all rules from the specified anchor
    async fn flush_rules(&self, anchor: &str) -> Result<(), crate::PfError>;

    /// Load a set of rules into the specified anchor (replaces existing)
    async fn load_rules(&self, anchor: &str, rules: &[String]) -> Result<(), crate::PfError>;

    /// Get all rules in the specified anchor
    async fn get_rules(&self, anchor: &str) -> Result<Vec<String>, crate::PfError>;

    /// Get the current state table
    async fn get_states(&self) -> Result<Vec<PfState>, crate::PfError>;

    /// Get pf statistics
    async fn get_stats(&self) -> Result<PfStats, crate::PfError>;

    /// Add an address to a pf table
    async fn add_table_entry(&self, table: &str, addr: IpAddr) -> Result<(), crate::PfError>;

    /// Replace all entries in a pf table with the given (address, prefix) list.
    /// One syscall / one pfctl invocation regardless of list length — required
    /// for tables like country geo-IP where a single rule expands to tens of
    /// thousands of CIDRs.
    async fn replace_table_entries(
        &self,
        table: &str,
        entries: &[(IpAddr, u8)],
    ) -> Result<(), crate::PfError>;

    /// Remove an address from a pf table
    async fn remove_table_entry(&self, table: &str, addr: IpAddr) -> Result<(), crate::PfError>;

    /// Flush all entries from a pf table
    async fn flush_table(&self, table: &str) -> Result<(), crate::PfError>;

    /// Get all entries in a pf table
    async fn get_table_entries(&self, table: &str) -> Result<Vec<PfTableEntry>, crate::PfError>;

    /// Check if pf is enabled and running
    async fn is_running(&self) -> Result<bool, crate::PfError>;

    /// Load NAT rules into the specified anchor (replaces existing)
    async fn load_nat_rules(&self, anchor: &str, rules: &[String]) -> Result<(), crate::PfError>;

    /// Get all NAT rules in the specified anchor
    async fn get_nat_rules(&self, anchor: &str) -> Result<Vec<String>, crate::PfError>;

    /// Flush all NAT rules from the specified anchor
    async fn flush_nat_rules(&self, anchor: &str) -> Result<(), crate::PfError>;

    /// Load queue definitions
    async fn load_queues(&self, anchor: &str, queues: &[String]) -> Result<(), crate::PfError>;

    /// Get current queue definitions
    async fn get_queues(&self, anchor: &str) -> Result<Vec<String>, crate::PfError>;

    /// Flush all queue definitions
    async fn flush_queues(&self, anchor: &str) -> Result<(), crate::PfError>;

    /// Pin an interface to a specific FIB (FreeBSD `ifconfig <if> fib <N>`).
    async fn set_interface_fib(&self, iface: &str, fib: u32) -> Result<(), crate::PfError>;

    /// Return the FIB currently assigned to an interface.
    async fn get_interface_fib(&self, iface: &str) -> Result<u32, crate::PfError>;

    /// Number of FIBs available to userland (FreeBSD `sysctl net.fibs`).
    /// Returns 1 on mock / non-FreeBSD backends.
    async fn list_fibs(&self) -> Result<u32, crate::PfError>;

    /// Kill all pf states on an interface (used on WAN failover).
    /// Returns number of states killed.
    async fn kill_states_on_iface(&self, iface: &str) -> Result<u64, crate::PfError>;

    /// Kill all pf states tagged with a label (used for force-migrate / policy flush).
    async fn kill_states_for_label(&self, label: &str) -> Result<u64, crate::PfError>;

    /// Kill the states from `src` to `dst` (`pfctl -k src -k dst`). Used to
    /// cut connections a newly applied block covers — pf only evaluates
    /// rules for packets that don't match a state. Returns states killed.
    async fn kill_states_between(&self, src: IpAddr, dst: IpAddr) -> Result<u64, crate::PfError>;

    /// Kill states from `src` to `dst`, each a host or CIDR network
    /// (`0.0.0.0/0` / `::/0` for any). Same `pfctl -k src -k dst` form as
    /// [`Self::kill_states_between`], so it rides the existing sudoers grant.
    /// Used when a schedule window flips so connections opened under the
    /// old ruleset don't outlive it. Returns states killed.
    async fn kill_states_matching(&self, src: &str, dst: &str) -> Result<u64, crate::PfError>;

    /// Per-label rule counters for an anchor (`pfctl -a <anchor> -sl`).
    async fn get_label_counters(&self, anchor: &str)
    -> Result<Vec<PfLabelCounter>, crate::PfError>;
}
