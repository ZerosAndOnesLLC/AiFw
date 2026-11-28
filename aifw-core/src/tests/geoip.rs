use super::*;

// --- Geo-IP engine tests ---

async fn create_geoip_engine() -> crate::geoip::GeoIpEngine {
    let db = Database::new_in_memory().await.unwrap();
    let pf: Arc<dyn PfBackend> = Arc::new(aifw_pf::PfMock::new());
    let engine = crate::geoip::GeoIpEngine::new(db.pool().clone(), pf);
    engine.migrate().await.unwrap();
    engine
}

#[tokio::test]
async fn test_geoip_rule_crud() {
    let engine = create_geoip_engine().await;

    let rule = GeoIpRule::new(CountryCode::new("CN").unwrap(), GeoIpAction::Block);
    let id = rule.id;
    engine.add(rule).await.unwrap();

    let rules = engine.list().await.unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].country.0, "CN");
    assert_eq!(rules[0].action, GeoIpAction::Block);

    engine.delete(id).await.unwrap();
    assert!(engine.list().await.unwrap().is_empty());
}

#[tokio::test]
async fn test_geoip_db_load_and_lookup() {
    let engine = create_geoip_engine().await;

    let blocks = "network,geoname_id,registered_country_geoname_id\n\
                   1.0.0.0/24,2077456,2077456\n\
                   1.0.1.0/24,1814991,1814991\n\
                   5.0.0.0/8,1814991,1814991\n";
    let locations = "geoname_id,locale_code,continent_code,continent_name,country_iso_code\n\
                     2077456,en,OC,Oceania,AU\n\
                     1814991,en,AS,Asia,CN\n";

    let count = engine.load_database(blocks, locations).await.unwrap();
    assert!(count > 0);

    let (countries, _) = engine.db_stats().await;
    assert_eq!(countries, 2); // AU and CN

    // Lookup AU IP
    let result = engine.lookup("1.0.0.1".parse().unwrap()).await;
    assert_eq!(result.country.unwrap().0, "AU");

    // Lookup CN IP
    let result = engine.lookup("1.0.1.100".parse().unwrap()).await;
    assert_eq!(result.country.unwrap().0, "CN");

    // Lookup unknown
    let result = engine.lookup("192.168.1.1".parse().unwrap()).await;
    assert!(result.country.is_none());
}

#[tokio::test]
async fn test_geoip_country_cidrs() {
    let engine = create_geoip_engine().await;

    let blocks = "network,geoname_id,x\n1.0.0.0/24,100,100\n1.0.1.0/24,100,100\n";
    let locations = "geoname_id,x,x,x,country_iso_code\n100,en,AS,Asia,JP\n";

    engine.load_database(blocks, locations).await.unwrap();

    let cidrs = engine.get_country_cidrs("JP").await;
    assert!(!cidrs.is_empty());

    let cidrs_unknown = engine.get_country_cidrs("ZZ").await;
    assert!(cidrs_unknown.is_empty());
}

/// Engine over a mock pf with a tiny RU / KP / US / CN database and,
/// optionally, `em0` holding the WAN role.
async fn policy_engine(wan: bool) -> (crate::geoip::GeoIpEngine, Arc<aifw_pf::PfMock>) {
    let db = Database::new_in_memory().await.unwrap();
    let mock = Arc::new(aifw_pf::PfMock::new());
    let pf: Arc<dyn PfBackend> = mock.clone();
    let engine = crate::geoip::GeoIpEngine::new(db.pool().clone(), pf);
    engine.migrate().await.unwrap();
    if wan {
        sqlx::query(aifw_common::schemas::INTERFACE_ROLES_CREATE)
            .execute(db.pool())
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO interface_roles (interface_name, role, updated_at) VALUES ('em0', 'WAN', 'now'), ('em1', 'LAN', 'now')",
        )
        .execute(db.pool())
        .await
        .unwrap();
    }
    let blocks = "network,geoname_id,registered_country_geoname_id\n\
                  5.0.0.0/24,1,1\n5.0.1.0/24,2,2\n8.8.8.0/24,3,3\n1.0.0.0/24,4,4\n";
    let locations = "geoname_id,locale_code,continent_code,continent_name,country_iso_code\n\
                     1,en,EU,Europe,RU\n2,en,AS,Asia,KP\n3,en,NA,North America,US\n4,en,AS,Asia,CN\n";
    engine.load_database(blocks, locations).await.unwrap();
    (engine, mock)
}

fn rule(cc: &str, action: GeoIpAction, direction: GeoIpDirection) -> GeoIpRule {
    let mut r = GeoIpRule::new(CountryCode::new(cc).unwrap(), action);
    r.direction = direction;
    r
}

#[tokio::test]
async fn test_geoip_apply_merges_blocks_into_one_wan_rule() {
    let (engine, mock) = policy_engine(true).await;
    engine
        .add(rule("RU", GeoIpAction::Block, GeoIpDirection::In))
        .await
        .unwrap();
    engine
        .add(rule("KP", GeoIpAction::Block, GeoIpDirection::In))
        .await
        .unwrap();
    engine.apply_rules().await.unwrap();

    let pf_rules = mock.get_rules("aifw-geoip").await.unwrap();
    assert_eq!(
        pf_rules,
        vec!["block drop in quick on em0 from <aifw_geoip_block_in> label \"geoip-block-in\""],
        "one rule for every blocked country, WAN only, no table lines (#704)"
    );
    // RU 5.0.0.0/24 + KP 5.0.1.0/24 aggregate into one /23.
    assert_eq!(
        mock.get_table_entries("aifw_geoip_block_in")
            .await
            .unwrap()
            .len(),
        1
    );
    engine.verify_applied().await.unwrap();
}

#[tokio::test]
async fn test_geoip_allow_is_an_allowlist_never_a_pass() {
    let (engine, mock) = policy_engine(true).await;
    engine
        .add(rule("RU", GeoIpAction::Block, GeoIpDirection::Both))
        .await
        .unwrap();
    engine
        .add(rule("US", GeoIpAction::Allow, GeoIpDirection::In))
        .await
        .unwrap();
    engine.apply_rules().await.unwrap();

    let pf_rules = mock.get_rules("aifw-geoip").await.unwrap();
    assert_eq!(pf_rules.len(), 3);
    assert!(
        pf_rules.iter().all(|r| r.starts_with("block ")),
        "{pf_rules:?}"
    );
    assert!(
        pf_rules
            .iter()
            .any(|r| r.contains("from ! <aifw_geoip_allow_in>"))
    );
    assert!(
        pf_rules
            .iter()
            .any(|r| r.starts_with("block return out quick on em0 to <aifw_geoip_block_out>"))
    );
    // The mock tracks addresses only; prefixes are covered by the
    // compiler tests in aifw-common.
    let allow = mock.get_table_entries("aifw_geoip_allow_in").await.unwrap();
    assert!(
        allow.iter().any(|e| e.addr.to_string() == "8.8.8.0"),
        "{allow:?}"
    );
    assert!(
        allow.iter().any(|e| e.addr.to_string() == "10.0.0.0"),
        "bypass ranges: {allow:?}"
    );
}

#[tokio::test]
async fn test_geoip_validation_rules() {
    let (engine, _) = policy_engine(false).await;
    // Allow-list entries are inbound only.
    let err = engine
        .add(rule("US", GeoIpAction::Allow, GeoIpDirection::Out))
        .await
        .unwrap_err();
    assert!(matches!(err, AifwError::Validation(_)), "{err}");
    // One rule per country.
    engine
        .add(rule("RU", GeoIpAction::Block, GeoIpDirection::In))
        .await
        .unwrap();
    let err = engine
        .add(rule("RU", GeoIpAction::Allow, GeoIpDirection::In))
        .await
        .unwrap_err();
    assert!(matches!(err, AifwError::Validation(_)), "{err}");
    // Updating a rule doesn't conflict with itself, and direction persists.
    let mut ru = engine.list().await.unwrap().remove(0);
    ru.direction = GeoIpDirection::Both;
    engine.update(&ru).await.unwrap();
    assert_eq!(
        engine.get(ru.id).await.unwrap().direction,
        GeoIpDirection::Both
    );
}

#[tokio::test]
async fn test_geoip_without_wan_role_applies_everywhere() {
    let (engine, mock) = policy_engine(false).await;
    engine
        .add(rule("RU", GeoIpAction::Block, GeoIpDirection::In))
        .await
        .unwrap();
    engine.apply_rules().await.unwrap();
    let pf_rules = mock.get_rules("aifw-geoip").await.unwrap();
    assert_eq!(pf_rules.len(), 1);
    assert!(pf_rules[0].starts_with("block drop in quick from <aifw_geoip_block_in>"));
}

/// The allow-list rule must never be live over an allow table that doesn't
/// hold its content: that would drop every inbound WAN packet.
#[tokio::test]
async fn test_geoip_failed_table_fill_keeps_previous_anchor() {
    let (engine, mock) = policy_engine(true).await;
    engine
        .add(rule("RU", GeoIpAction::Block, GeoIpDirection::In))
        .await
        .unwrap();
    engine.apply_rules().await.unwrap();
    let before = mock.get_rules("aifw-geoip").await.unwrap();

    engine
        .add(rule("US", GeoIpAction::Allow, GeoIpDirection::In))
        .await
        .unwrap();
    mock.fail_op("replace_table_entries").await;
    assert!(engine.apply_rules().await.is_err());
    assert_eq!(mock.get_rules("aifw-geoip").await.unwrap(), before);
    assert!(
        mock.get_table_entries("aifw_geoip_allow_in")
            .await
            .unwrap()
            .is_empty()
    );
}

/// Turning allow-list mode off empties the allow table only after the
/// anchor without the allow-list rule is in place.
#[tokio::test]
async fn test_geoip_allow_table_emptied_only_after_anchor_reload() {
    let (engine, mock) = policy_engine(true).await;
    let us = rule("US", GeoIpAction::Allow, GeoIpDirection::In);
    let us_id = us.id;
    engine.add(us).await.unwrap();
    engine
        .add(rule("RU", GeoIpAction::Block, GeoIpDirection::In))
        .await
        .unwrap();
    engine.apply_rules().await.unwrap();

    engine.delete(us_id).await.unwrap();
    mock.fail_op("load_rules").await;
    assert!(engine.apply_rules().await.is_err());
    // Old allow-list rule still loaded → its table must still be full.
    assert!(
        !mock
            .get_table_entries("aifw_geoip_allow_in")
            .await
            .unwrap()
            .is_empty()
    );

    mock.clear_fail("load_rules").await;
    engine.apply_rules().await.unwrap();
    assert!(
        mock.get_table_entries("aifw_geoip_allow_in")
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(mock.get_rules("aifw-geoip").await.unwrap().len(), 1);
}

#[tokio::test]
async fn test_geoip_direction_column_added_to_existing_table() {
    let db = Database::new_in_memory().await.unwrap();
    // A pre-#735 table with a row in it.
    sqlx::query(
        "CREATE TABLE geoip_rules (id TEXT PRIMARY KEY, country TEXT NOT NULL, action TEXT NOT NULL, \
         label TEXT, status TEXT NOT NULL DEFAULT 'active', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)",
    )
    .execute(db.pool())
    .await
    .unwrap();
    // RU blocked, US allowed (a no-op before #735) — twice, which was
    // allowed then.
    sqlx::query(
        "INSERT INTO geoip_rules VALUES \
         ('00000000-0000-0000-0000-000000000001', 'RU', 'block', NULL, 'active', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00'), \
         ('00000000-0000-0000-0000-000000000002', 'US', 'allow', NULL, 'active', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00'), \
         ('00000000-0000-0000-0000-000000000003', 'US', 'block', NULL, 'disabled', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00')",
    )
    .execute(db.pool())
    .await
    .unwrap();
    let pf: Arc<dyn PfBackend> = Arc::new(aifw_pf::PfMock::new());
    let engine = crate::geoip::GeoIpEngine::new(db.pool().clone(), pf);
    engine.migrate().await.unwrap();
    engine.migrate().await.unwrap();
    let rules = engine.list().await.unwrap();
    assert!(rules.iter().all(|r| r.direction == GeoIpDirection::In));

    // The old allow rule did nothing; it must not silently become an
    // allow-list at upgrade (review #1).
    let us_allow = rules
        .iter()
        .find(|r| r.action == GeoIpAction::Allow)
        .unwrap();
    assert_eq!(us_allow.status, GeoIpRuleStatus::Disabled);
    let ru = rules.iter().find(|r| r.country.0 == "RU").unwrap();
    assert_eq!(ru.status, GeoIpRuleStatus::Active, "blocks are untouched");
    let notice = engine.notice().await.unwrap().expect("operator notice");
    assert!(notice.contains("US"), "{notice}");

    // Pre-existing duplicates stay editable (review #7): re-enabling the
    // allow rule is an edit of a rule that already shares its country.
    let mut us = us_allow.clone();
    us.status = GeoIpRuleStatus::Active;
    engine.update(&us).await.unwrap();
    // …but moving another rule onto an existing country is still refused.
    let mut moved = ru.clone();
    moved.country = CountryCode::new("US").unwrap();
    assert!(matches!(
        engine.update(&moved).await.unwrap_err(),
        AifwError::Validation(_)
    ));
}

#[tokio::test]
async fn one_rule_per_country_is_enforced_by_the_database() {
    let (engine, _) = policy_engine(false).await;
    engine
        .add(rule("RU", GeoIpAction::Block, GeoIpDirection::In))
        .await
        .unwrap();
    // A write that skipped the read-then-insert check (a concurrent
    // request) is still refused, with a readable reason.
    let dup = rule("RU", GeoIpAction::Allow, GeoIpDirection::In);
    let err = crate::geoip::GeoIpEngine::insert_rule_on(engine.pool(), &dup)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, AifwError::Validation(m) if m.contains("RU")),
        "{err}"
    );
}

const BLOCKS_V4: &str = "network,geoname_id,registered_country_geoname_id\n\
                         1.0.0.0/24,2077456,2077456\n\
                         1.0.2.0/24,1814991,1814991\n\
                         1.0.3.0/24,1814991,1814991\n";
const BLOCKS_V6: &str = "network,geoname_id,registered_country_geoname_id\n\
                         2001:db8::/32,1814991,1814991\n";
const LOCATIONS: &str = "geoname_id,locale_code,continent_code,continent_name,country_iso_code\n\
                         2077456,en,OC,Oceania,AU\n\
                         1814991,en,AS,Asia,CN\n";

struct Scratch(std::path::PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn engine_with_scratch_dir() -> (crate::geoip::GeoIpEngine, Arc<aifw_pf::PfMock>, Scratch) {
    let db = Database::new_in_memory().await.unwrap();
    let mock = Arc::new(aifw_pf::PfMock::new());
    let pf: Arc<dyn PfBackend> = mock.clone();
    let engine = crate::geoip::GeoIpEngine::new(db.pool().clone(), pf);
    engine.migrate().await.unwrap();
    let dir = std::env::temp_dir().join(format!("aifw-geoip-{}", uuid::Uuid::new_v4()));
    engine.set_db_dir(&dir).await.unwrap();
    (engine, mock, Scratch(dir))
}

fn zip_of(files: &[(&str, &str)]) -> Vec<u8> {
    use std::io::Write;
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts: zip::write::SimpleFileOptions = Default::default();
    for (name, body) in files {
        w.start_file(format!("GeoLite2-Country-CSV_20261001/{name}"), opts)
            .unwrap();
        w.write_all(body.as_bytes()).unwrap();
    }
    w.finish().unwrap().into_inner()
}

#[tokio::test]
async fn import_archive_installs_files_and_fills_root_tables() {
    let (engine, mock, scratch) = engine_with_scratch_dir().await;
    assert!(
        engine.load_from_dir().await.unwrap().is_none(),
        "fresh install"
    );
    let st = engine.status().await.unwrap();
    assert!(!st.loaded && !st.has_license_key && st.next_refresh.is_none());

    let zip = zip_of(&[
        ("GeoLite2-Country-Blocks-IPv4.csv", BLOCKS_V4),
        ("GeoLite2-Country-Blocks-IPv6.csv", BLOCKS_V6),
        ("GeoLite2-Country-Locations-en.csv", LOCATIONS),
        ("COPYRIGHT.txt", "ignored"),
    ]);
    let n = engine.import_archive(zip, "upload").await.unwrap();
    assert_eq!(n, 3, "AU /24, CN aligned pair of /24 → one /23, CN v6 /32");
    assert!(scratch.0.join("GeoLite2-Country-Blocks-IPv6.csv").exists());
    assert!(!scratch.0.join("COPYRIGHT.txt").exists());

    // A fresh engine over the same directory restores the index from disk.
    let db = Database::new_in_memory().await.unwrap();
    let again = crate::geoip::GeoIpEngine::new(db.pool().clone(), mock.clone());
    again.migrate().await.unwrap();
    again.set_db_dir(&scratch.0).await.unwrap();
    assert_eq!(again.load_from_dir().await.unwrap(), Some(3));

    engine
        .add(GeoIpRule::new(
            CountryCode::new("CN").unwrap(),
            GeoIpAction::Block,
        ))
        .await
        .unwrap();
    engine.apply_rules().await.unwrap();
    let views = engine.list_views().await.unwrap();
    assert_eq!(views[0].cidr_count, 2);
    assert_eq!(views[0].table, "aifw_geoip_block_in");
    assert_eq!(
        mock.get_table_entries("aifw_geoip_block_in")
            .await
            .unwrap()
            .len(),
        2
    );
    assert_eq!(mock.get_rules("aifw-geoip").await.unwrap().len(), 1);
    let st = engine.status().await.unwrap();
    assert!(st.loaded);
    assert_eq!(st.source.as_deref(), Some("upload"));
    assert_eq!((st.countries, st.cidrs), (2, 3));

    // Deleting the only rule for a country empties its table and the anchor.
    let id = views[0].rule.id;
    engine.delete(id).await.unwrap();
    engine.apply_rules().await.unwrap();
    assert!(
        mock.get_table_entries("aifw_geoip_block_in")
            .await
            .unwrap()
            .is_empty()
    );
    assert!(mock.get_rules("aifw-geoip").await.unwrap().is_empty());
}

#[tokio::test]
async fn import_rejects_bad_releases_and_keeps_the_old_one() {
    let (engine, _mock, _scratch) = engine_with_scratch_dir().await;
    let mut files = std::collections::HashMap::new();
    files.insert(
        "GeoLite2-Country-Blocks-IPv4.csv".to_string(),
        BLOCKS_V4.to_string(),
    );
    files.insert(
        "GeoLite2-Country-Locations-en.csv".to_string(),
        LOCATIONS.to_string(),
    );
    assert_eq!(
        engine
            .import_csv_files(files.clone(), "upload")
            .await
            .unwrap(),
        2
    );

    // Missing locations file.
    let mut no_loc = files.clone();
    no_loc.remove("GeoLite2-Country-Locations-en.csv");
    assert!(engine.import_csv_files(no_loc, "upload").await.is_err());
    // Unexpected file name.
    let mut extra = files.clone();
    extra.insert("evil.sh".into(), "x".into());
    assert!(engine.import_csv_files(extra, "upload").await.is_err());
    // Parses to nothing (City release, wrong columns).
    let mut empty = files.clone();
    empty.insert(
        "GeoLite2-Country-Blocks-IPv4.csv".into(),
        "network,geoname_id\n".into(),
    );
    assert!(engine.import_csv_files(empty, "upload").await.is_err());
    assert!(
        engine
            .import_archive(b"not a zip".to_vec(), "upload")
            .await
            .is_err()
    );

    // The working index is untouched.
    assert_eq!(engine.db_stats().await, (2, 2));
}

#[tokio::test]
async fn license_key_is_sealed_and_drives_the_schedule() {
    let (engine, _mock, _scratch) = engine_with_scratch_dir().await;
    assert!(engine.set_license_key(Some("bad key!")).await.is_err());
    engine
        .set_license_key(Some("AbCdEf0123456789_x"))
        .await
        .unwrap();
    assert_eq!(
        engine.license_key().await.unwrap().as_deref(),
        Some("AbCdEf0123456789_x")
    );
    let raw: String =
        sqlx::query_scalar("SELECT value FROM geoip_config WHERE key = 'license_key'")
            .fetch_one(engine_pool(&engine))
            .await
            .unwrap();
    assert!(crate::secrets::is_sealed(&raw));

    // Never downloaded: due now. Disabled interval: never.
    assert!(engine.refresh_due().await.unwrap());
    engine.set_update_interval_hours(0).await.unwrap();
    assert!(!engine.refresh_due().await.unwrap());
    assert!(engine.set_update_interval_hours(100_000).await.is_err());
    engine.set_update_interval_hours(168).await.unwrap();

    // A failed attempt backs off instead of retrying every tick.
    engine.record_refresh(Err("HTTP 401".into())).await.unwrap();
    assert!(!engine.refresh_due().await.unwrap());
    let st = engine.status().await.unwrap();
    assert_eq!(st.last_error.as_deref(), Some("HTTP 401"));
    assert!(st.has_license_key);
    assert!(st.next_refresh.is_some());

    engine.set_license_key(None).await.unwrap();
    assert!(engine.license_key().await.unwrap().is_none());
    assert!(engine.status().await.unwrap().next_refresh.is_none());

    // Account ID: numeric only, shown in status, clearable.
    assert!(engine.set_account_id(Some("abc")).await.is_err());
    engine.set_account_id(Some(" 123456 ")).await.unwrap();
    assert_eq!(
        engine.account_id().await.unwrap().as_deref(),
        Some("123456")
    );
    assert_eq!(
        engine.status().await.unwrap().account_id.as_deref(),
        Some("123456")
    );
    engine.set_account_id(None).await.unwrap();
    assert!(engine.account_id().await.unwrap().is_none());
}

fn engine_pool(engine: &crate::geoip::GeoIpEngine) -> &sqlx::SqlitePool {
    engine.pool()
}

/// #719: re-importing the release that is already loaded keeps the index
/// (no rebuild); a changed release replaces it.
#[tokio::test]
async fn unchanged_release_keeps_the_loaded_index() {
    let (engine, _mock, _scratch) = engine_with_scratch_dir().await;
    let release = |blocks: &str| {
        std::collections::HashMap::from([
            (
                "GeoLite2-Country-Blocks-IPv4.csv".to_string(),
                blocks.to_string(),
            ),
            (
                "GeoLite2-Country-Locations-en.csv".to_string(),
                LOCATIONS.to_string(),
            ),
        ])
    };
    assert_eq!(
        engine
            .import_csv_files(release(BLOCKS_V4), "maxmind")
            .await
            .unwrap(),
        2
    );
    let first = engine.index_id();

    assert_eq!(
        engine
            .import_csv_files(release(BLOCKS_V4), "maxmind")
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        engine.index_id(),
        first,
        "same release must not rebuild the index"
    );
    let st = engine.status().await.unwrap();
    assert!(st.last_error.is_none());

    let changed = format!("{BLOCKS_V4}2.0.0.0/24,2077456,2077456\n");
    assert_eq!(
        engine
            .import_csv_files(release(&changed), "maxmind")
            .await
            .unwrap(),
        3
    );
    assert_ne!(engine.index_id(), first, "a new release replaces the index");
}

/// #720: a refresh due a few seconds after the scheduler's tick runs on
/// that tick instead of slipping to the next one.
#[tokio::test]
async fn refresh_due_allows_one_tick_of_slack() {
    let (engine, _mock, _scratch) = engine_with_scratch_dir().await;
    engine
        .set_license_key(Some("AbCdEf0123456789_x"))
        .await
        .unwrap();
    engine.set_update_interval_hours(24).await.unwrap();
    let set_updated = |secs_ago: i64| {
        let at = (chrono::Utc::now() - chrono::Duration::seconds(secs_ago)).to_rfc3339();
        sqlx::query("INSERT OR REPLACE INTO geoip_config (key, value) VALUES ('db_updated_at', ?1)")
            .bind(at)
            .execute(engine_pool(&engine))
    };
    // Last refresh finished 20 s after its tick, 24 h ago: due now.
    set_updated(24 * 3600 - 20).await.unwrap();
    assert!(engine.refresh_due().await.unwrap());
    // Due in 5 minutes: not yet.
    set_updated(24 * 3600 - 300).await.unwrap();
    assert!(!engine.refresh_due().await.unwrap());
}

// --- Phase 3: apply path, states, counters (#735) ---

fn state(
    src: &str,
    dst: &str,
    iface: Option<&str>,
    direction: aifw_pf::StateDirection,
) -> aifw_pf::PfState {
    aifw_pf::PfState {
        id: 0,
        protocol: "tcp".into(),
        src_addr: src.parse().unwrap(),
        src_port: 40000,
        dst_addr: dst.parse().unwrap(),
        dst_port: 443,
        state: "ESTABLISHED:ESTABLISHED".into(),
        packets_in: 0,
        packets_out: 0,
        bytes_in: 0,
        bytes_out: 0,
        age_secs: 0,
        iface: iface.map(str::to_string),
        rtable: None,
        direction: Some(direction),
    }
}

#[tokio::test]
async fn unchanged_tables_and_rules_are_not_pushed_again() {
    let (engine, mock) = policy_engine(true).await;
    engine
        .add(rule("RU", GeoIpAction::Block, GeoIpDirection::In))
        .await
        .unwrap();
    engine.apply_rules().await.unwrap();
    // A second apply with nothing changed must not touch tables or rules.
    mock.fail_op("replace_table_entries").await;
    mock.fail_op("load_rules").await;
    engine.apply_rules().await.unwrap();
    // A real change still goes through (and fails here, as injected).
    engine
        .add(rule("KP", GeoIpAction::Block, GeoIpDirection::In))
        .await
        .unwrap();
    assert!(engine.apply_rules().await.is_err());
}

#[tokio::test]
async fn blocking_a_country_cuts_its_existing_connections() {
    use aifw_pf::StateDirection::{In, Out};
    let (engine, mock) = policy_engine(true).await;
    mock.inject_states(vec![
        // RU → us, created inbound on the WAN: cut.
        state("5.0.0.9", "203.0.113.2", Some("em0"), In),
        // US → us: kept.
        state("8.8.8.8", "203.0.113.2", Some("em0"), In),
        // A LAN host whose address geolocates to RU, connecting out (its
        // state is "in" on the LAN side): kept — rules are WAN-bound.
        state("5.0.0.9", "192.168.1.5", Some("em1"), In),
        // Floating state (no interface): inbound direction can't be
        // attributed to the WAN, so it is left alone (review #4).
        state("5.0.0.9", "203.0.113.9", None, In),
        // LAN → CN: the LAN-side and WAN-side halves.
        state("192.168.1.5", "1.0.0.7", Some("em1"), In),
        state("192.168.1.5", "1.0.0.7", Some("em0"), Out),
    ])
    .await;
    engine
        .add(rule("RU", GeoIpAction::Block, GeoIpDirection::In))
        .await
        .unwrap();
    engine.apply_rules().await.unwrap();
    let left = mock.get_states().await.unwrap();
    assert_eq!(left.len(), 5, "only the WAN-inbound RU state is cut");
    assert!(
        !left
            .iter()
            .any(|s| s.src_addr.to_string() == "5.0.0.9" && s.iface.as_deref() == Some("em0"))
    );

    // Blocking CN outbound cuts the LAN → CN connection (both halves:
    // pfctl -k src -k dst kills the pair).
    engine
        .add(rule("CN", GeoIpAction::Block, GeoIpDirection::Out))
        .await
        .unwrap();
    engine.apply_rules().await.unwrap();
    let left = mock.get_states().await.unwrap();
    assert_eq!(left.len(), 3, "{left:?}");
    assert!(!left.iter().any(|s| s.dst_addr.to_string() == "1.0.0.7"));
}

#[tokio::test]
async fn allowlist_sweep_spares_outbound_connections_of_public_lan_hosts() {
    use aifw_pf::StateDirection::{In, Out};
    let (engine, mock) = policy_engine(true).await;
    mock.inject_states(vec![
        // A LAN host with a public (non-US) address connecting out.
        state("2001:db8:1::5", "2a00::1", Some("em1"), In),
        state("2001:db8:1::5", "2a00::1", Some("em0"), Out),
        // A non-US source connecting in on the WAN: cut.
        state("5.0.0.9", "203.0.113.2", Some("em0"), In),
    ])
    .await;
    engine
        .add(rule("US", GeoIpAction::Allow, GeoIpDirection::In))
        .await
        .unwrap();
    engine.apply_rules().await.unwrap();
    let left = mock.get_states().await.unwrap();
    assert_eq!(left.len(), 2, "{left:?}");
    assert!(
        left.iter()
            .all(|s| s.src_addr.to_string() == "2001:db8:1::5")
    );
}

#[tokio::test]
async fn traffic_counters_survive_anchor_reloads_and_restarts() {
    use aifw_pf::PfLabelCounter;
    let (engine, mock) = policy_engine(true).await;
    let set = |p: u64| {
        let mock = mock.clone();
        async move {
            mock.set_label_counters(
                "aifw-geoip",
                vec![
                    PfLabelCounter {
                        label: "geoip-block-in".into(),
                        evaluations: p,
                        packets: p,
                        bytes: p * 60,
                    },
                    PfLabelCounter {
                        label: "geoip-block-out".into(),
                        evaluations: 1,
                        packets: 1,
                        bytes: 40,
                    },
                ],
            )
            .await
        }
    };
    set(10).await;
    let t = engine.traffic().await;
    assert_eq!((t.inbound.packets, t.inbound.bytes), (10, 600));
    assert_eq!(t.outbound.packets, 1);
    assert!(t.since.is_some());

    // pf zeroed the counters (anchor reload) and counted 3 more since.
    set(3).await;
    assert_eq!(engine.traffic().await.inbound.packets, 13);

    // Checkpoint, then a fresh engine (API restart) over the same DB.
    engine.persist_traffic().await.unwrap();
    let again = crate::geoip::GeoIpEngine::new(engine.pool().clone(), mock.clone());
    assert_eq!(again.traffic().await.inbound.packets, 13);

    // Reset zeroes the totals; new traffic counts from there.
    let t = again.reset_traffic().await.unwrap();
    assert_eq!(t.inbound.packets, 0);
    set(5).await;
    assert_eq!(again.traffic().await.inbound.packets, 2);
}

/// Review #3: a reload zeroes pf's counters; if more packets arrive than
/// the old value before the next poll, the old generation must still be
/// banked.
#[tokio::test]
async fn busy_anchor_reload_does_not_lose_a_counter_generation() {
    use aifw_pf::PfLabelCounter;
    let (engine, mock) = policy_engine(true).await;
    let set = |p: u64| {
        let mock = mock.clone();
        async move {
            mock.set_label_counters(
                "aifw-geoip",
                vec![PfLabelCounter {
                    label: "geoip-block-in".into(),
                    evaluations: p,
                    packets: p,
                    bytes: p * 60,
                }],
            )
            .await
        }
    };
    engine
        .add(rule("RU", GeoIpAction::Block, GeoIpDirection::In))
        .await
        .unwrap();
    engine.apply_rules().await.unwrap();
    set(1000).await;
    assert_eq!(engine.traffic().await.inbound.packets, 1000);

    // A rule change that alters the anchor (adds the outbound rule) reloads
    // it — pf zeroes the counters — then a flood counts 5000 before anyone
    // polls.
    engine
        .add(rule("KP", GeoIpAction::Block, GeoIpDirection::Out))
        .await
        .unwrap();
    engine.apply_rules().await.unwrap();
    set(5000).await;
    assert_eq!(engine.traffic().await.inbound.packets, 6000);
}

#[tokio::test]
async fn check_and_candidate_verdicts() {
    let (engine, _) = policy_engine(true).await;
    engine
        .add(rule("US", GeoIpAction::Allow, GeoIpDirection::In))
        .await
        .unwrap();
    let c = engine.check("8.8.8.8".parse().unwrap()).await.unwrap();
    assert_eq!(c.lookup.country.unwrap().0, "US");
    assert!(!c.verdict.blocked_in);
    let c = engine.check("5.0.0.1".parse().unwrap()).await.unwrap();
    assert!(c.verdict.blocked_in && c.verdict.outside_allowlist);

    // Adding RU as a block wouldn't lock out a US admin, but blocking the
    // admin's own country would.
    let mut rules = engine.list().await.unwrap();
    rules.push(rule("RU", GeoIpAction::Block, GeoIpDirection::In));
    let us_admin = Some("8.8.8.8".parse().unwrap());
    assert!(
        !engine
            .check_candidate(rules, us_admin)
            .await
            .unwrap()
            .locks_out
    );
    let rules = vec![rule("US", GeoIpAction::Block, GeoIpDirection::In)];
    assert!(
        engine
            .check_candidate(rules.clone(), us_admin)
            .await
            .unwrap()
            .locks_out
    );
    // A LAN admin is never locked out.
    let lan_admin = Some("192.168.1.5".parse().unwrap());
    assert!(
        !engine
            .check_candidate(rules.clone(), lan_admin)
            .await
            .unwrap()
            .locks_out
    );
    // An admin the current policy already blocks (outside the US
    // allow-list, so reaching us some other way) isn't warned again.
    let ru_admin = Some("5.0.0.1".parse().unwrap());
    assert!(
        !engine
            .check_candidate(rules, ru_admin)
            .await
            .unwrap()
            .locks_out
    );

    let st = engine.policy_status().await.unwrap();
    assert_eq!(st.mode, aifw_common::GeoIpMode::Allowlist);
    assert_eq!(st.wan_interfaces, vec!["em0".to_string()]);
    assert!(st.entries > 0 && st.required_table_entries >= 200_000);
}
