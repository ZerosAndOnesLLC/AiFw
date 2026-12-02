//! Checking, writing and (re)starting a generated TrafficCop config.
//!
//! `trafficcop --validate` only parses the file; the rules TrafficCop
//! enforces at server start are covered by [`super::preflight`]. After a
//! restart the proxy is verified to have actually stayed up — the rc.d
//! `status` reports the supervisor, which stays alive while TrafficCop
//! itself crash-loops.

use std::time::Duration;

use serde_json::Value;
use sqlx::sqlite::SqlitePool;
use tokio::io::{AsyncReadExt, AsyncSeekExt};

use super::common::{PROBLEM_KEY, TRAFFICCOP_BINARY, TRAFFICCOP_LOG};
use super::compat::REWRITE_PENDING_KEY;
use super::preflight::preflight;

/// The one place config.yaml is written (`aifw-sudo-write`, #204).
pub const CONFIG_PATH: &str = "/usr/local/etc/trafficcop/config.yaml";

/// Child pidfile the rc.d script has daemon(8) maintain.
const CHILD_PIDFILE: &str = "/var/run/trafficcop/trafficcop.pid";

/// Outcome of `trafficcop --validate` on a generated config.
#[derive(Debug, PartialEq, Eq)]
pub enum Validation {
    Valid,
    Invalid(String),
    /// The binary isn't installed (dev hosts); nothing was checked.
    Unavailable,
}

/// Run `trafficcop -c <tmp> --validate`. The temp file is created 0600 /
/// create-new (#67) because it can carry TLS material.
pub async fn validate_yaml(yaml: &str) -> anyhow::Result<Validation> {
    if !std::path::Path::new(TRAFFICCOP_BINARY).exists() {
        return Ok(Validation::Unavailable);
    }
    let tmp = format!("/tmp/trafficcop-validate-{}.yaml", uuid::Uuid::new_v4());
    aifw_common::secure_fs::write_private_new(&tmp, yaml.as_bytes()).await?;
    let out = tokio::process::Command::new(TRAFFICCOP_BINARY)
        .args(["-c", &tmp, "--validate"])
        .output()
        .await;
    if let Err(e) = tokio::fs::remove_file(&tmp).await {
        tracing::warn!(error = %e, path = %tmp, "reverse proxy: removing validation temp file failed");
    }
    let out = out?;
    if out.status.success() {
        return Ok(Validation::Valid);
    }
    let text = format!(
        "{} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(Validation::Invalid(clean_output(&text)))
}

/// Strip ANSI colour codes, log prefixes and noise so a reason reads
/// cleanly in the UI.
pub fn clean_output(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            for n in chars.by_ref() {
                if n.is_ascii_alphabetic() {
                    break;
                }
            }
            continue;
        }
        out.push(c);
    }
    out.lines()
        .map(str::trim)
        .filter(|l| {
            !l.is_empty()
                && !l.contains("Loading configuration from")
                && !l.contains("singleton lock unavailable")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Every reason the generated config would keep TrafficCop from starting:
/// startup-only rules (preflight) plus `--validate`. `Ok` when none found.
pub async fn check_generated(yaml: &str) -> Result<(), String> {
    let cfg: Value = serde_yaml_ng::from_str(yaml)
        .map_err(|e| format!("generated config isn't valid YAML: {e}"))?;
    let problems = preflight(&cfg).await;
    if !problems.is_empty() {
        return Err(problems.join("; "));
    }
    match validate_yaml(yaml).await {
        Ok(Validation::Invalid(reason)) => Err(reason),
        Ok(Validation::Valid | Validation::Unavailable) => Ok(()),
        Err(e) => Err(format!("validation failed to run: {e}")),
    }
}

/// Write config.yaml through the narrow `aifw-sudo-write` helper rather
/// than the broad `sudo tee` grant (#204). The only writer of this path.
pub async fn write_config_file(yaml: &str) -> anyhow::Result<()> {
    aifw_core::sudo::write_file(std::path::Path::new(CONFIG_PATH), yaml.as_bytes()).await?;
    Ok(())
}

/// Log bytes appended since `offset` (all of it if the log was rotated).
async fn log_since(offset: u64) -> String {
    let Ok(mut f) = tokio::fs::File::open(TRAFFICCOP_LOG).await else {
        return String::new();
    };
    let len = f.metadata().await.map(|m| m.len()).unwrap_or(0);
    let start = if len >= offset { offset } else { 0 };
    if f.seek(std::io::SeekFrom::Start(start)).await.is_err() {
        return String::new();
    }
    let mut s = String::new();
    if let Err(e) = f.read_to_string(&mut s).await {
        tracing::warn!(error = %e, "reverse proxy: reading trafficcop log failed");
    }
    s
}

/// Lines from TrafficCop output that explain a failed start (its fatal
/// errors print as `Error: …`; the rc.d precheck as `ERROR: …`).
pub fn error_lines(log: &str) -> Vec<String> {
    let mut out: Vec<String> = log
        .lines()
        .map(clean_output)
        .filter(|l| l.starts_with("Error:") || l.starts_with("ERROR: trafficcop"))
        .collect();
    out.dedup();
    out
}

async fn child_alive() -> bool {
    let Ok(pid) = tokio::fs::read_to_string(CHILD_PIDFILE).await else {
        return false;
    };
    let pid = pid.trim();
    if pid.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    tokio::process::Command::new("/bin/ps")
        .args(["-p", pid])
        .output()
        .await
        .is_ok_and(|o| o.status.success())
}

/// Restart TrafficCop and confirm it stayed up. Returns the reason when it
/// didn't (from the rc.d output or TrafficCop's log).
pub async fn restart_and_verify() -> Result<(), String> {
    let before = tokio::fs::metadata(TRAFFICCOP_LOG)
        .await
        .map(|m| m.len())
        .unwrap_or(0);
    let out = aifw_core::sudo::service("trafficcop", "restart")
        .await
        .map_err(|e| format!("couldn't run the restart: {e}"))?;
    if !out.status.success() {
        let text = format!(
            "{} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return Err(format!("TrafficCop didn't start: {}", clean_output(&text)));
    }
    // A config error kills TrafficCop within its first second; daemon(8)
    // then waits 5 s before retrying, so 3 s catches it without a loop.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let errors = error_lines(&log_since(before).await);
    if !errors.is_empty() {
        return Err(format!("TrafficCop exited on start: {}", errors.join("; ")));
    }
    if !child_alive().await {
        return Err(
            "TrafficCop exited right after starting (see Reverse Proxy → Logs)".to_string(),
        );
    }
    Ok(())
}

/// Record (or clear, with `None`) the problem shown on the status page.
pub async fn set_problem(pool: &SqlitePool, problem: Option<&str>) {
    let res = match problem {
        Some(p) => {
            sqlx::query("INSERT OR REPLACE INTO tc_config (key, value) VALUES (?1, ?2)")
                .bind(PROBLEM_KEY)
                .bind(p)
                .execute(pool)
                .await
        }
        None => {
            sqlx::query("DELETE FROM tc_config WHERE key = ?1")
                .bind(PROBLEM_KEY)
                .execute(pool)
                .await
        }
    };
    if let Err(e) = res {
        tracing::warn!(error = %e, "reverse proxy: recording config problem failed");
    }
}

pub async fn get_problem(pool: &SqlitePool) -> Option<String> {
    sqlx::query_scalar("SELECT value FROM tc_config WHERE key = ?1")
        .bind(PROBLEM_KEY)
        .fetch_optional(pool)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, "reverse proxy: reading config problem failed");
            None
        })
}

async fn clear_pending(pool: &SqlitePool) {
    if let Err(e) = sqlx::query("DELETE FROM tc_config WHERE key = ?1")
        .bind(REWRITE_PENDING_KEY)
        .execute(pool)
        .await
    {
        tracing::warn!(error = %e, "reverse proxy: clearing rewrite-pending flag failed");
    }
}

/// Regenerate config.yaml after the upgrade migration changed stored
/// config. Idempotent and retried on every start until it succeeds (the
/// sudo write helper may not be installed yet early in the first start
/// after an update). A config that would stop the proxy is not written;
/// the reason is shown on the status page instead.
pub async fn rewrite_pending(pool: &SqlitePool, enabled: bool) {
    let pending: Option<String> =
        match sqlx::query_scalar("SELECT value FROM tc_config WHERE key = ?1")
            .bind(REWRITE_PENDING_KEY)
            .fetch_optional(pool)
            .await
        {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "reverse proxy: reading rewrite-pending flag failed");
                return;
            }
        };
    if pending.is_none() {
        return;
    }
    let yaml = match crate::reverse_proxy::generate_trafficcop_config(pool).await {
        Ok(y) => y,
        Err(e) => {
            tracing::warn!(error = %e, "reverse proxy: regenerating config failed; will retry");
            return;
        }
    };
    if let Err(problem) = check_generated(&yaml).await {
        tracing::error!(%problem, "reverse proxy: migrated config isn't loadable by TrafficCop; not written");
        set_problem(
            pool,
            Some(&format!(
                "After the TrafficCop 2.0 upgrade the configuration needs attention: {problem}"
            )),
        )
        .await;
        return;
    }
    if let Err(e) = write_config_file(&yaml).await {
        tracing::warn!(error = %e, "reverse proxy: writing migrated config failed; will retry");
        return;
    }
    clear_pending(pool).await;
    if enabled {
        match restart_and_verify().await {
            Ok(()) => set_problem(pool, None).await,
            Err(problem) => {
                tracing::error!(%problem, "reverse proxy: TrafficCop didn't start with the migrated config");
                set_problem(pool, Some(&problem)).await;
            }
        }
    } else {
        set_problem(pool, None).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_is_cleaned() {
        let raw = "\u{1b}[2m2026\u{1b}[0m INFO Loading configuration from \"x\"\ntrafficcop: warning: singleton lock unavailable: x\nERROR service 'a': bad\n";
        assert_eq!(clean_output(raw), "ERROR service 'a': bad");
    }

    #[test]
    fn start_errors_are_extracted() {
        let log = "2026 INFO trafficcop: Loading configuration\nError: service 'mattermost' references unknown serversTransport ''\n";
        assert_eq!(
            error_lines(log),
            vec!["Error: service 'mattermost' references unknown serversTransport ''".to_string()]
        );
        assert!(error_lines("2026 INFO started\n").is_empty());
    }
}
