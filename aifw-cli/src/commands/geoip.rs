//! `aifw geoip …` — country rules and the GeoLite2 database (via the API;
//! rule writes are applied to pf immediately by the API).

use std::path::PathBuf;
use std::time::Duration;

use aifw_client::{Upload, UploadFile};
use clap::Subcommand;
use serde_json::{Map, Value, json};

use crate::cli::body::Fields;
use crate::cli::exit::CliError;
use crate::cli::{Ctx, Format, col, prompt, wide};

#[derive(Debug, Subcommand)]
pub enum GeoipCmd {
    /// Add a country rule
    #[command(after_help = "\
Geo-IP only ever blocks. `block` drops traffic from (and with --direction
out|both, to) the country. `allow` puts the country on the inbound
allow-list: once any allow rule exists, new inbound WAN connections from
every other country are dropped. Traffic that geo-IP lets through still
goes through the firewall rules.

EXAMPLES:
    aifw geoip add --country RU --action block
    aifw geoip add --country CN --action block --direction both
    aifw geoip add --country US --action allow        # allow-list: US only")]
    Add {
        /// ISO country code, e.g. CN
        #[arg(long)]
        country: String,
        /// block, or allow (inbound allow-list)
        #[arg(long)]
        action: String,
        /// Traffic a block applies to: in (default), out or both
        #[arg(long)]
        direction: Option<String>,
        /// Operator note (not rendered into pf)
        #[arg(long)]
        label: Option<String>,
        /// Create it disabled
        #[arg(long)]
        disabled: bool,
        /// Apply even if it blocks the address you are connecting from
        #[arg(long)]
        confirm_lockout: bool,
    },
    /// Change a country rule
    Edit {
        id: String,
        #[arg(long)]
        country: Option<String>,
        #[arg(long)]
        action: Option<String>,
        /// in, out or both
        #[arg(long)]
        direction: Option<String>,
        #[arg(long)]
        label: Option<String>,
        /// Apply even if it blocks the address you are connecting from
        #[arg(long)]
        confirm_lockout: bool,
    },
    /// Delete a country rule
    #[command(visible_alias = "rm")]
    Remove {
        id: String,
        #[arg(short, long)]
        yes: bool,
        /// Apply even if it blocks the address you are connecting from
        #[arg(long)]
        confirm_lockout: bool,
    },
    /// Enforcement mode, tables, capacity and blocked traffic
    #[command(visible_alias = "status")]
    Policy,
    /// Would the policy block this IP? (country + verdict)
    Check { ip: String },
    /// Zero the blocked-traffic counters
    ResetTraffic {
        #[arg(short, long)]
        yes: bool,
    },
    /// Enable a country rule
    Enable { id: String },
    /// Disable a country rule
    Disable { id: String },
    /// List country rules (and the database status)
    #[command(visible_alias = "ls")]
    List {
        #[arg(long, hide = true)]
        json: bool,
    },
    /// Which country an IP belongs to
    Lookup { ip: String },
    /// Show or configure the GeoLite2 database source and refresh schedule
    #[command(after_help = "\
EXAMPLES:
    aifw geoip database                                  # status, schedule, last refresh
    aifw geoip database --account-id 123456              # MaxMind account ID (pairs with the key)
    printf '%s' \"$KEY\" | aifw geoip database --license-key-stdin
    aifw geoip database --update-interval-hours 168      # weekly (0 turns auto-refresh off)
    aifw geoip database --clear-license-key")]
    Database {
        /// Read the MaxMind license key from stdin
        #[arg(long)]
        license_key_stdin: bool,
        /// Remove the stored license key
        #[arg(long, conflicts_with = "license_key_stdin")]
        clear_license_key: bool,
        /// MaxMind account ID ("" clears it)
        #[arg(long, value_name = "ID")]
        account_id: Option<String>,
        /// Hours between automatic refreshes (0 = off)
        #[arg(long)]
        update_interval_hours: Option<u32>,
        #[arg(long, hide = true)]
        json: bool,
    },
    /// Download the database now
    Refresh,
    /// Upload a GeoLite2 Country CSV release (the zip, or its .csv files)
    Import {
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
}

const COLS: &[crate::cli::output::Col] = &[
    col("ID", "/id"),
    col("COUNTRY", "/country"),
    col("ACTION", "/action"),
    col("DIRECTION", "/direction"),
    col("STATUS", "/status"),
    col("CIDRS", "/cidr_count"),
    col("LABEL", "/label"),
    wide("TABLE", "/table"),
    wide("UPDATED", "/updated_at"),
];

fn database_line(st: &Value) -> String {
    if st["loaded"].as_bool() != Some(true) {
        return "Database: not loaded — add a MaxMind license key (aifw geoip database --license-key-stdin) or import the GeoLite2 Country CSV release (aifw geoip import FILE.zip)".into();
    }
    format!(
        "Database: {} countries, {} CIDRs ({}, updated {})",
        st["countries"],
        st["cidrs"],
        st["source"].as_str().unwrap_or("?"),
        st["updated_at"].as_str().unwrap_or("?")
    )
}

fn print_database(ctx: &mut Ctx, st: &Value) -> anyhow::Result<()> {
    if ctx.format().is_structured() {
        return ctx.raw(st);
    }
    ctx.io.println(&database_line(st));
    let hours = st["update_interval_hours"].as_u64().unwrap_or(0);
    let mut v = st.clone();
    v["_key"] = json!(if st["has_license_key"] == true {
        "set"
    } else {
        "not set"
    });
    v["_refresh"] = json!(if hours == 0 {
        "off".to_string()
    } else {
        format!("every {hours} h")
    });
    let d = crate::cli::output::detail(
        &v,
        &[
            ("  Directory", "/db_path"),
            ("  Account ID", "/account_id"),
            ("  License key", "/_key"),
            ("  Auto-refresh", "/_refresh"),
            ("  Next refresh", "/next_refresh"),
            ("  Last attempt", "/last_refresh_attempt"),
            ("  Last error", "/last_error"),
        ],
    );
    ctx.io.println(&d);
    Ok(())
}

fn traffic(t: &Value) -> String {
    format!(
        "{} packets, {}",
        t["packets"].as_u64().unwrap_or(0),
        crate::cli::output::human_bytes(t["bytes"].as_u64().unwrap_or(0))
    )
}

fn print_policy(ctx: &mut Ctx, p: &Value) {
    let mode = match p["mode"].as_str().unwrap_or("off") {
        "off" => "off (no active rules)",
        "blocklist" => "blocklist",
        "allowlist" => "allow-list (inbound from other countries is dropped)",
        "both" => "allow-list + blocks",
        other => other,
    }
    .to_string();
    let wan = p["wan_interfaces"]
        .as_array()
        .filter(|a| !a.is_empty())
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_else(|| "all interfaces (no WAN role set)".into());
    ctx.io.println(&format!("Mode:            {mode}"));
    ctx.io.println(&format!("WAN interfaces:  {wan}"));
    let since = p["traffic"]["since"].as_str().unwrap_or("?");
    ctx.io.println(&format!(
        "Blocked inbound:  {}",
        traffic(&p["traffic"]["inbound"])
    ));
    ctx.io.println(&format!(
        "Blocked outbound: {}",
        traffic(&p["traffic"]["outbound"])
    ));
    ctx.io.println(&format!("  (since {since})"));
    let limit = p["table_entries_limit"]
        .as_u64()
        .map(|l| l.to_string())
        .unwrap_or_else(|| "n/a".into());
    ctx.io.println(&format!(
        "Table entries:   {} (pf limit {limit}, needs {}; ~{})",
        p["entries"],
        p["required_table_entries"],
        crate::cli::output::human_bytes(p["memory_bytes"].as_u64().unwrap_or(0))
    ));
    if let Some(tables) = p["tables"].as_array() {
        for t in tables {
            ctx.io.println(&format!(
                "  {:<22} {}",
                t["name"].as_str().unwrap_or("?"),
                t["entries"]
            ));
        }
    }
    if let Some(why) = p["allowlist_suspended"].as_str() {
        ctx.io.println(&format!("Warning: {why}"));
    }
    if let Some(n) = p["notice"].as_str() {
        ctx.io.println(&format!("Notice: {n}"));
    }
    if let Some(e) = p["empty_countries"].as_array().filter(|a| !a.is_empty()) {
        let list: Vec<&str> = e.iter().filter_map(Value::as_str).collect();
        ctx.io.println(&format!(
            "Warning: no networks in the database for {}",
            list.join(", ")
        ));
    }
}

fn verdict_line(ip: &str, r: &Value) -> String {
    let country = r["country"].as_str().unwrap_or("unknown country");
    let v = &r["verdict"];
    let inbound = if v["in_blocklist"] == true {
        "inbound BLOCKED (country block)"
    } else if v["outside_allowlist"] == true {
        "inbound BLOCKED (not on the allow-list)"
    } else {
        "inbound allowed by geo-IP"
    };
    let outbound = if v["blocked_out"] == true {
        "outbound BLOCKED"
    } else {
        "outbound allowed by geo-IP"
    };
    format!("{ip}: {country} — {inbound}; {outbound}")
}

async fn find(client: &aifw_client::Client, id: &str) -> anyhow::Result<Value> {
    let all = client.get("/geoip").await?;
    crate::cli::output::rows(&all)
        .into_iter()
        .find(|r| r["id"] == json!(id))
        .cloned()
        .ok_or_else(|| aifw_client::ClientError::NotFound(format!("geoip rule {id}")).into())
}

fn to_request(r: &Value) -> Value {
    json!({
        "country_code": r["country"],
        "action": r["action"],
        "direction": r["direction"],
        "status": r["status"],
        "label": r["label"],
    })
}

pub async fn run(ctx: &mut Ctx, cmd: GeoipCmd) -> anyhow::Result<()> {
    let client = ctx.client()?;
    match cmd {
        GeoipCmd::List { json } => {
            let v = client.get("/geoip").await?;
            if json {
                return ctx.legacy_json(&v, None);
            }
            ctx.list(&v, COLS)?;
            if !ctx.format().is_structured()
                && let Ok(st) = client.get("/geoip/database").await
            {
                ctx.io.println(&database_line(&st));
            }
            Ok(())
        }
        GeoipCmd::Add {
            country,
            action,
            direction,
            label,
            disabled,
            confirm_lockout,
        } => {
            let body = Fields::new()
                .set("country_code", country.to_ascii_uppercase())
                .set("action", action)
                .opt("direction", direction)
                .opt("label", label)
                .flag("status", disabled, "disabled")
                .flag("confirm_lockout", confirm_lockout, true)
                .into_value();
            let v = client.post("/geoip", &body).await?;
            if ctx.format().is_structured() {
                return ctx.raw(&v);
            }
            let r = crate::cli::output::item(&v);
            ctx.io.println(&format!(
                "Added geoip rule {} ({} {}, {})",
                r["id"].as_str().unwrap_or("?"),
                r["action"].as_str().unwrap_or("?"),
                r["country"].as_str().unwrap_or("?"),
                r["direction"].as_str().unwrap_or("in")
            ));
            Ok(())
        }
        GeoipCmd::Edit {
            id,
            country,
            action,
            direction,
            label,
            confirm_lockout,
        } => {
            let mut current = to_request(&find(&client, &id).await?);
            // Turning a block into an allow-list entry resets the
            // direction (allow-list is inbound only).
            if action.as_deref() == Some("allow") && direction.is_none() {
                current["direction"] = json!("in");
            }
            let flags = Fields::new()
                .opt("country_code", country.map(|c| c.to_ascii_uppercase()))
                .opt("action", action)
                .opt("direction", direction)
                .opt("label", label);
            let mut body = crate::cli::body::for_update(&mut ctx.io, current, None, flags)?;
            if confirm_lockout {
                body["confirm_lockout"] = json!(true);
            }
            let v = client.put(&format!("/geoip/{id}"), &body).await?;
            ctx.message(&v, &format!("Updated geoip rule {id}"))
        }
        GeoipCmd::Enable { id } => set_status(ctx, &client, &id, "active").await,
        GeoipCmd::Disable { id } => set_status(ctx, &client, &id, "disabled").await,
        GeoipCmd::Remove {
            id,
            yes,
            confirm_lockout,
        } => {
            ctx.confirm(&format!("Delete geoip rule {id}?"), yes)?;
            let path = if confirm_lockout {
                format!("/geoip/{id}?confirm_lockout=true")
            } else {
                format!("/geoip/{id}")
            };
            let v = client.delete(&path).await?;
            ctx.message(&v, &format!("Removed geoip rule {id}"))
        }
        GeoipCmd::Policy => {
            let v = client.get("/geoip/policy").await?;
            if ctx.format().is_structured() {
                return ctx.raw(&v);
            }
            print_policy(ctx, crate::cli::output::item(&v));
            Ok(())
        }
        GeoipCmd::Check { ip } => {
            let v = client.get(&format!("/geoip/check/{ip}")).await?;
            if ctx.format().is_structured() {
                return ctx.raw(&v);
            }
            let r = crate::cli::output::item(&v);
            ctx.io.println(&verdict_line(&ip, r));
            Ok(())
        }
        GeoipCmd::ResetTraffic { yes } => {
            ctx.confirm("Zero the geo-IP blocked-traffic counters?", yes)?;
            let v = client.post("/geoip/traffic/reset", &json!({})).await?;
            ctx.message(&v, "Geo-IP blocked-traffic counters reset")
        }
        GeoipCmd::Lookup { ip } => {
            let v = client.get(&format!("/geoip/lookup/{ip}")).await?;
            if ctx.format().is_structured() {
                return ctx.raw(&v);
            }
            let line = match v["country"].as_str() {
                Some(c) => format!("{ip}: {c} ({})", v["network"].as_str().unwrap_or("?")),
                None => format!("{ip}: no country match"),
            };
            ctx.io.println(&line);
            Ok(())
        }
        GeoipCmd::Database {
            license_key_stdin,
            clear_license_key,
            account_id,
            update_interval_hours,
            json,
        } => {
            if json {
                ctx.force_format(Format::Json);
            }
            let mut body = Map::new();
            if let Some(a) = account_id {
                body.insert(
                    "account_id".into(),
                    if a.is_empty() { Value::Null } else { json!(a) },
                );
            }
            if license_key_stdin {
                let key = prompt::read_line_raw(&mut ctx.io)?.trim().to_string();
                if key.is_empty() {
                    return Err(CliError::Usage(
                        "--license-key-stdin: nothing was read from stdin".into(),
                    )
                    .into());
                }
                body.insert("license_key".into(), json!(key));
            } else if clear_license_key {
                body.insert("license_key".into(), Value::Null);
            }
            if let Some(h) = update_interval_hours {
                body.insert("update_interval_hours".into(), json!(h));
            }
            let st = if body.is_empty() {
                client.get("/geoip/database").await?
            } else {
                client.put("/geoip/database", &Value::Object(body)).await?
            };
            print_database(ctx, &st)
        }
        GeoipCmd::Refresh => {
            let timeout = ctx.slow_timeout(Duration::from_secs(600));
            let v = client
                .request_with_timeout(
                    reqwest::Method::POST,
                    "/geoip/database/refresh",
                    None,
                    timeout,
                )
                .await?;
            if ctx.format().is_structured() {
                return ctx.raw(&v);
            }
            ctx.io
                .println(&format!("Refreshed: {} networks.", v["cidrs"]));
            ctx.io.println(&database_line(&v["status"]));
            Ok(())
        }
        GeoipCmd::Import { files } => {
            let mut parts = Vec::new();
            for f in &files {
                let name = f
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| {
                        CliError::Usage(format!("{}: not a valid file name", f.display()))
                    })?
                    .to_string();
                let bytes = std::fs::read(f)
                    .map_err(|e| CliError::Usage(format!("{}: {e}", f.display())))?;
                parts.push(UploadFile {
                    field: name.clone(),
                    file_name: name,
                    bytes,
                });
            }
            let timeout = ctx.slow_timeout(Duration::from_secs(600));
            let v = client
                .upload(
                    "/geoip/database/upload",
                    Upload {
                        files: parts,
                        fields: vec![],
                    },
                    timeout,
                )
                .await?;
            if ctx.format().is_structured() {
                return ctx.raw(&v);
            }
            ctx.io
                .println(&format!("Imported and applied: {} networks.", v["cidrs"]));
            ctx.io.println(&database_line(&v["status"]));
            Ok(())
        }
    }
}

async fn set_status(
    ctx: &mut Ctx,
    client: &aifw_client::Client,
    id: &str,
    status: &str,
) -> anyhow::Result<()> {
    let mut body = to_request(&find(client, id).await?);
    body["status"] = json!(status);
    let v = client.put(&format!("/geoip/{id}"), &body).await?;
    ctx.message(
        &v,
        &format!(
            "geoip rule {id} {}",
            if status == "active" {
                "enabled"
            } else {
                "disabled"
            }
        ),
    )
}
