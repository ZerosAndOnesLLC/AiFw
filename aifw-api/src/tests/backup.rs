use super::*;

#[tokio::test]
async fn test_restore_roundtrip_succeeds() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::ERROR)
        .try_init();
    let state = crate::create_app_state_in_memory(plain_auth_settings())
        .await
        .unwrap();
    let config = crate::backup::build_current_config(&state).await.unwrap();
    crate::backup::apply_firewall_config(&state, &config, &Default::default())
        .await
        .expect("restoring the current config must succeed");
}

#[tokio::test]
async fn test_restore_round_trips_dns_resolver_config() {
    // #589: resolver settings live in dns_resolver_config, not
    // /etc/resolv.conf — a backup/restore must carry them.
    let state = crate::create_app_state_in_memory(plain_auth_settings())
        .await
        .unwrap();

    let resolver = crate::dns_resolver::ResolverConfig {
        forwarding_servers: vec!["9.9.9.9".to_string()],
        blocklists_enabled: true,
        ..Default::default()
    };
    let mut conn = state.pool.acquire().await.unwrap();
    crate::dns_resolver::save_config_on(&mut conn, &resolver)
        .await
        .unwrap();
    drop(conn);

    let config = crate::backup::build_current_config(&state).await.unwrap();
    let exported = config
        .dns_resolver
        .as_ref()
        .expect("export must include resolver");
    assert_eq!(exported.forwarding_servers, vec!["9.9.9.9".to_string()]);
    assert!(exported.blocklists_enabled);

    // Simulate drift after the backup was taken.
    sqlx::query(
        "INSERT OR REPLACE INTO dns_resolver_config (key, value) VALUES ('forwarding_servers', '8.8.4.4')",
    )
    .execute(&state.pool)
    .await
    .unwrap();

    crate::backup::apply_firewall_config(&state, &config, &Default::default())
        .await
        .expect("restore must succeed");

    let (servers,): (String,) =
        sqlx::query_as("SELECT value FROM dns_resolver_config WHERE key = 'forwarding_servers'")
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert_eq!(
        servers, "9.9.9.9",
        "restore must reinstate the backed-up forwarders"
    );
}

#[tokio::test]
async fn test_restore_round_trips_syslog_config() {
    let state = crate::create_app_state_in_memory(plain_auth_settings())
        .await
        .unwrap();

    let syslog_cfg = aifw_common::syslog::SyslogConfig {
        enabled: true,
        host: "192.0.2.50".into(),
        port: 5514,
        transport: aifw_common::syslog::Transport::Tcp,
        pf_enabled: true,
        ..Default::default()
    };
    aifw_common::syslog::save(&state.pool, &syslog_cfg)
        .await
        .unwrap();

    let config = crate::backup::build_current_config(&state).await.unwrap();
    let exported = config.syslog.as_ref().expect("export must include syslog");
    assert_eq!(exported.host, "192.0.2.50");
    assert!(exported.pf_enabled);

    // Simulate drift after the backup was taken.
    aifw_common::syslog::save(&state.pool, &Default::default())
        .await
        .unwrap();

    crate::backup::apply_firewall_config(&state, &config, &Default::default())
        .await
        .expect("restore must succeed");

    let restored = aifw_common::syslog::load(&state.pool).await;
    assert_eq!(restored, syslog_cfg, "restore must reinstate syslog config");
    // The API process applied it immediately.
    assert_eq!(*state.syslog.current(), syslog_cfg);
}

async fn insert_schedule(state: &crate::AppState, id: &str, name: &str, days: &str) {
    sqlx::query(
        "INSERT INTO schedules (id, name, time_ranges, days_of_week, enabled, created_at) \
         VALUES (?1, ?2, '08:00-17:00', ?3, 1, '2026-01-01T00:00:00Z')",
    )
    .bind(id)
    .bind(name)
    .bind(days)
    .execute(&state.pool)
    .await
    .unwrap();
}

async fn schedule_rows(state: &crate::AppState) -> Vec<(String, String, String)> {
    sqlx::query_as("SELECT id, name, days_of_week FROM schedules ORDER BY name")
        .fetch_all(&state.pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn test_restore_round_trips_schedules_with_rules() {
    // Rules carry schedule_id; the schedules they point at must travel with
    // them or a restored/HA-synced rule silently runs 24/7.
    let state = crate::create_app_state_in_memory(plain_auth_settings())
        .await
        .unwrap();
    insert_schedule(&state, "s-work", "work", "mon,tue,wed,thu,fri").await;
    let mut rule = aifw_common::Rule::new(
        aifw_common::Action::Pass,
        aifw_common::Direction::In,
        aifw_common::Protocol::Tcp,
        aifw_common::RuleMatch {
            src_addr: aifw_common::Address::Any,
            src_port: None,
            dst_addr: aifw_common::Address::Any,
            dst_port: None,
        },
    );
    rule.schedule_id = Some("s-work".to_string());
    state.rule_engine.add(rule.clone()).await.unwrap();

    let config = crate::backup::build_current_config(&state).await.unwrap();
    let exported = config
        .schedules
        .as_ref()
        .expect("export must include schedules");
    assert_eq!(exported.len(), 1);
    assert_eq!(exported[0].id, "s-work");
    assert_eq!(
        exported[0].created_at.as_deref(),
        Some("2026-01-01T00:00:00Z")
    );

    // Drift after the backup: schedule deleted (rule unlinked), another added.
    sqlx::query("DELETE FROM schedules")
        .execute(&state.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE rules SET schedule_id = NULL")
        .execute(&state.pool)
        .await
        .unwrap();
    insert_schedule(&state, "s-late", "late", "sat").await;

    crate::backup::apply_firewall_config(&state, &config, &Default::default())
        .await
        .expect("restore must succeed");

    assert_eq!(
        schedule_rows(&state).await,
        vec![("s-work".into(), "work".into(), "mon,tue,wed,thu,fri".into())],
        "restore replaces schedules with the backed-up set"
    );
    let restored = state.rule_engine.get(rule.id).await.unwrap();
    assert_eq!(restored.schedule_id.as_deref(), Some("s-work"));
}

#[tokio::test]
async fn test_restore_without_schedules_section_leaves_schedules_untouched() {
    // Backups taken before the section existed must not wipe schedules.
    let state = crate::create_app_state_in_memory(plain_auth_settings())
        .await
        .unwrap();
    insert_schedule(&state, "s-keep", "keep", "mon").await;
    let mut config = crate::backup::build_current_config(&state).await.unwrap();
    config.schedules = None;
    crate::backup::apply_firewall_config(&state, &config, &Default::default())
        .await
        .expect("restore must succeed");
    assert_eq!(schedule_rows(&state).await.len(), 1);
}

#[tokio::test]
async fn test_restore_normalizes_legacy_schedule_days() {
    // Rows saved by the old UI held "Mon"; restoring them stores canonical
    // lowercase so every consumer agrees.
    let state = crate::create_app_state_in_memory(plain_auth_settings())
        .await
        .unwrap();
    let mut config = crate::backup::build_current_config(&state).await.unwrap();
    config.schedules = Some(vec![aifw_core::config::ScheduleConfig {
        id: "s-legacy".into(),
        name: "legacy".into(),
        description: None,
        time_ranges: "8:00-17:00".into(),
        days_of_week: "Fri,Mon".into(),
        enabled: true,
        created_at: None,
    }]);
    crate::backup::apply_firewall_config(&state, &config, &Default::default())
        .await
        .expect("restore must succeed");
    let (ranges, days, created): (String, String, String) = sqlx::query_as(
        "SELECT time_ranges, days_of_week, created_at FROM schedules WHERE id = 's-legacy'",
    )
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_eq!(ranges, "08:00-17:00");
    assert_eq!(days, "mon,fri");
    assert!(!created.is_empty());
}

#[tokio::test]
async fn test_restore_clears_dangling_schedule_refs() {
    let state = crate::create_app_state_in_memory(plain_auth_settings())
        .await
        .unwrap();
    insert_schedule(&state, "s-keep", "keep", "mon").await;
    let mut config = crate::backup::build_current_config(&state).await.unwrap();
    config.schedules = Some(vec![]);
    config.rules.push(aifw_core::config::RuleConfig {
        id: "11111111-1111-1111-1111-111111111111".into(),
        priority: 1,
        action: aifw_common::Action::Pass,
        direction: aifw_common::Direction::In,
        protocol: aifw_common::Protocol::Tcp,
        interface: None,
        src_addr: Some("any".into()),
        src_port_start: None,
        src_port_end: None,
        dst_addr: Some("any".into()),
        dst_port_start: None,
        dst_port_end: None,
        log: false,
        quick: true,
        label: None,
        state_tracking: aifw_common::StateTracking::KeepState,
        status: aifw_common::RuleStatus::Active,
        ip_version: aifw_common::IpVersion::Both,
        src_invert: false,
        dst_invert: false,
        schedule_id: Some("s-missing".into()),
        gateway: None,
    });
    // A dangling reference is not an error (5.118.1 exports could carry
    // one): the rule restores unscheduled, exactly how it ran before.
    config
        .validate()
        .expect("dangling schedule ref is tolerated");
    crate::backup::apply_firewall_config(&state, &config, &Default::default())
        .await
        .expect("restore succeeds");
    let rule = state
        .rule_engine
        .get(uuid::Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap())
        .await
        .unwrap();
    assert_eq!(rule.schedule_id, None);
    assert!(schedule_rows(&state).await.is_empty(), "section was empty");

    // Duplicate ids are compared trimmed, the way restore stores them.
    config.rules.clear();
    let sc = |id: &str, name: &str| aifw_core::config::ScheduleConfig {
        id: id.into(),
        name: name.into(),
        description: None,
        time_ranges: "08:00-17:00".into(),
        days_of_week: "mon".into(),
        enabled: true,
        created_at: None,
    };
    config.schedules = Some(vec![sc("a", "one"), sc(" a", "two")]);
    assert!(
        config.validate().is_err(),
        "'a' and ' a' collide on restore"
    );

    // Malformed schedule entries are refused too.
    config.rules.clear();
    config.schedules = Some(vec![aifw_core::config::ScheduleConfig {
        id: "s-bad".into(),
        name: "bad".into(),
        description: None,
        time_ranges: "8am-5pm".into(),
        days_of_week: "mon".into(),
        enabled: true,
        created_at: None,
    }]);
    assert!(config.validate().unwrap_err().contains("8am-5pm"));
}

#[tokio::test]
async fn test_commit_confirm_snapshot_includes_schedules() {
    let state = crate::create_app_state_in_memory(plain_auth_settings())
        .await
        .unwrap();
    insert_schedule(&state, "s-snap", "snap", "sun").await;
    // A rule left pointing at a deleted schedule must not make the snapshot
    // (or an export / HA push) self-inconsistent.
    let r = state
        .rule_engine
        .add(aifw_common::Rule::new(
            aifw_common::Action::Pass,
            aifw_common::Direction::In,
            aifw_common::Protocol::Tcp,
            aifw_common::RuleMatch {
                src_addr: aifw_common::Address::Any,
                src_port: None,
                dst_addr: aifw_common::Address::Any,
                dst_port: None,
            },
        ))
        .await
        .unwrap();
    sqlx::query("UPDATE rules SET schedule_id = 'deleted' WHERE id = ?1")
        .bind(r.id.to_string())
        .execute(&state.pool)
        .await
        .unwrap();
    let export = crate::backup::build_current_config(&state).await.unwrap();
    export.validate().expect("export validates");
    assert!(export.rules.iter().all(|rc| rc.schedule_id.is_none()));
    let json = crate::backup::capture_runtime_snapshot(&state)
        .await
        .unwrap();
    let snap: aifw_core::config::FirewallConfig = serde_json::from_str(&json).unwrap();
    snap.validate().expect("rollback snapshot validates");
    let section = snap
        .schedules
        .clone()
        .expect("rollback snapshot carries schedules");
    assert_eq!(section.len(), 1);
    assert_eq!(section[0].id, "s-snap");
    assert!(snap.rules.iter().all(|rc| rc.schedule_id.is_none()));
}

#[tokio::test]
async fn test_restore_without_resolver_section_leaves_config_untouched() {
    // A pre-#589 backup has no dns_resolver section — restoring it must
    // not reset the box's resolver config to defaults.
    let state = crate::create_app_state_in_memory(plain_auth_settings())
        .await
        .unwrap();
    sqlx::query(
        "INSERT OR REPLACE INTO dns_resolver_config (key, value) VALUES ('forwarding_servers', '9.9.9.9')",
    )
    .execute(&state.pool)
    .await
    .unwrap();

    let mut config = crate::backup::build_current_config(&state).await.unwrap();
    config.dns_resolver = None;
    crate::backup::apply_firewall_config(&state, &config, &Default::default())
        .await
        .expect("restore must succeed");

    let (servers,): (String,) =
        sqlx::query_as("SELECT value FROM dns_resolver_config WHERE key = 'forwarding_servers'")
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert_eq!(
        servers, "9.9.9.9",
        "legacy restore must not clobber resolver config"
    );
}

#[tokio::test]
async fn test_restore_fails_instead_of_partial_apply() {
    // A required step failing (here: clearing a table that no longer
    // exists) must abort the restore with an error, never return Ok after
    // a partial apply (#535).
    let state = crate::create_app_state_in_memory(plain_auth_settings())
        .await
        .unwrap();
    let config = crate::backup::build_current_config(&state).await.unwrap();
    sqlx::query("DROP TABLE nat_rules")
        .execute(&state.pool)
        .await
        .unwrap();
    let res = crate::backup::apply_firewall_config(&state, &config, &Default::default()).await;
    assert!(res.is_err(), "partial apply must not report success");
}

#[tokio::test]
async fn test_mid_apply_failure_rolls_back_db_transaction() {
    // Force a failure LATE in the apply (the DHCP clear runs after every
    // rules/NAT/alias insert) and verify the single restore transaction
    // (#158) rewinds everything — the pre-restore rows must survive
    // untouched even without the snapshot-reapply wrapper.
    let state = crate::create_app_state_in_memory(plain_auth_settings())
        .await
        .unwrap();
    let rule = aifw_common::Rule::new(
        aifw_common::Action::Pass,
        aifw_common::Direction::In,
        aifw_common::Protocol::Tcp,
        aifw_common::RuleMatch {
            src_addr: aifw_common::Address::Any,
            src_port: None,
            dst_addr: aifw_common::Address::Any,
            dst_port: None,
        },
    );
    let rule_id = state.rule_engine.add(rule).await.unwrap().id;

    let config = crate::backup::build_current_config(&state).await.unwrap();
    sqlx::query("DROP TABLE dhcp_subnets")
        .execute(&state.pool)
        .await
        .unwrap();
    let res = crate::backup::apply_firewall_config(&state, &config, &Default::default()).await;
    assert!(res.is_err(), "late failure must abort the restore");

    let rules = state.rule_engine.list().await.unwrap();
    assert_eq!(rules.len(), 1, "transaction rollback must keep prior rows");
    assert_eq!(rules[0].id, rule_id);
}

#[tokio::test]
async fn test_restore_1k_rules_round_trips() {
    // #158 acceptance: a large config restores through the single
    // transaction and every row survives the round trip.
    let state = crate::create_app_state_in_memory(plain_auth_settings())
        .await
        .unwrap();
    let mut config = crate::backup::build_current_config(&state).await.unwrap();
    for i in 0..1000 {
        config.rules.push(aifw_core::config::RuleConfig {
            id: uuid::Uuid::new_v4().to_string(),
            priority: i,
            action: aifw_common::Action::Pass,
            direction: aifw_common::Direction::In,
            protocol: aifw_common::Protocol::Tcp,
            interface: None,
            src_addr: Some("any".to_string()),
            src_port_start: None,
            src_port_end: None,
            dst_addr: Some("any".to_string()),
            dst_port_start: Some(1000 + i as u16),
            dst_port_end: Some(1000 + i as u16),
            log: false,
            quick: true,
            label: Some(format!("bulk-{i}")),
            state_tracking: aifw_common::StateTracking::KeepState,
            status: aifw_common::RuleStatus::Active,
            ip_version: aifw_common::IpVersion::Both,
            src_invert: false,
            dst_invert: false,
            schedule_id: None,
            gateway: None,
        });
    }
    let started = std::time::Instant::now();
    crate::backup::apply_firewall_config(&state, &config, &Default::default())
        .await
        .expect("bulk restore must succeed");
    let elapsed = started.elapsed();
    let rules = state.rule_engine.list().await.unwrap();
    assert_eq!(rules.len(), 1000, "every rule must survive the round trip");
    // Generous bound — the point is one transaction, not per-row fsyncs.
    assert!(elapsed.as_secs() < 30, "bulk restore took {elapsed:?}");
}

#[tokio::test]
async fn test_restore_failure_injection_every_db_stage() {
    // #535: for every table the restore touches, a failure at that stage
    // must abort the restore with the transaction rolled back — the
    // pre-restore rules must survive untouched at every injection point.
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::ERROR)
        .try_init();
    for table in [
        "nat_rules",
        "aliases",
        "static_routes",
        "geoip_rules",
        "wg_tunnels",
        "wg_peers",
        "ipsec_sas",
        "ipsec_tunnels",
        "queue_configs",
        "rate_limit_rules",
        "sni_rules",
        "ja3_blocklist",
        "carp_vips",
        "pfsync_config",
        "cluster_nodes",
        "auth_config",
        "dhcp_subnets",
        "dhcp_reservations",
        "dhcp_config",
        "dhcp_ddns_config",
        "dhcp_ha_config",
    ] {
        let state = crate::create_app_state_in_memory(plain_auth_settings())
            .await
            .unwrap();
        state.rule_engine.add(any_tcp_rule()).await.unwrap();
        let config = crate::backup::build_current_config(&state).await.unwrap();
        // Replace the table with a read-only VIEW of the same name: the
        // engine migrates' CREATE TABLE IF NOT EXISTS no-op on it (so
        // pre-tx migrates can't undo the injection, unlike a plain DROP)
        // and the restore's DELETE/INSERT then fails at exactly this
        // stage.
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP TABLE {table}")))
            .execute(&state.pool)
            .await
            .unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE VIEW {table} AS SELECT 1 AS x"
        )))
        .execute(&state.pool)
        .await
        .unwrap();
        let res = crate::backup::apply_firewall_config(&state, &config, &Default::default()).await;
        assert!(res.is_err(), "failure at {table} must abort the restore");
        let rules = state.rule_engine.list().await.unwrap();
        assert_eq!(
            rules.len(),
            1,
            "failure at {table} must leave prior rules untouched"
        );
    }
}

#[tokio::test]
async fn test_restore_mid_tx_failure_rolls_back_and_audits() {
    // Outcome 2 of the #535 contract: apply fails (duplicate alias name
    // violates the UNIQUE constraint mid-transaction), prior state is
    // restored, and the rollback is audited.
    let state = crate::create_app_state_in_memory(plain_auth_settings())
        .await
        .unwrap();
    state.rule_engine.add(any_tcp_rule()).await.unwrap();
    state
        .alias_engine
        .add(aifw_common::Alias {
            id: uuid::Uuid::new_v4(),
            name: "keepme".to_string(),
            alias_type: aifw_common::AliasType::Host,
            entries: vec!["192.0.2.1".to_string()],
            description: None,
            enabled: true,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        })
        .await
        .unwrap();

    let mut config = crate::backup::build_current_config(&state).await.unwrap();
    for _ in 0..2 {
        config.aliases.push(aifw_core::config::AliasConfig {
            id: uuid::Uuid::new_v4().to_string(),
            name: "dup_name".to_string(),
            alias_type: "host".to_string(),
            entries: vec!["198.51.100.1".to_string()],
            description: None,
            enabled: false,
        });
    }

    let res =
        crate::backup::apply_firewall_config_or_rollback(&state, &config, &Default::default())
            .await;
    assert!(res.is_err(), "duplicate alias must abort the restore");

    let aliases = state.alias_engine.list().await.unwrap();
    assert_eq!(aliases.len(), 1, "prior alias set must be restored");
    assert_eq!(aliases[0].name, "keepme");
    assert_eq!(state.rule_engine.list().await.unwrap().len(), 1);

    let (audits,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM audit_log WHERE details LIKE '%rolled back to pre-restore state%'",
    )
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert!(audits >= 1, "rollback must be audited");
}

#[tokio::test]
async fn test_restore_pf_failure_after_commit_rolls_back_cleanly() {
    // Outcome 2 via the data plane: the target config needs a pf op the
    // snapshot doesn't (geo-IP table populate), so injecting that
    // failure aborts the target apply and the snapshot re-applies clean.
    let state = crate::create_app_state_in_memory(plain_auth_settings())
        .await
        .unwrap();
    state.rule_engine.add(any_tcp_rule()).await.unwrap();
    // CN needs networks in the loaded database, or the compiled policy
    // has nothing to put in a table (#735).
    state
        .geoip_engine
        .load_database(
            "network,geoname_id,registered_country_geoname_id\n1.0.1.0/24,1814991,1814991\n",
            "geoname_id,locale_code,continent_code,continent_name,country_iso_code\n\
             1814991,en,AS,Asia,CN\n",
        )
        .await
        .unwrap();
    let mock = state
        .pf
        .as_any()
        .downcast_ref::<aifw_pf::PfMock>()
        .expect("tests run on the mock backend");
    mock.fail_op("replace_table_entries").await;

    let mut config = crate::backup::build_current_config(&state).await.unwrap();
    config.geoip.push(aifw_core::config::GeoIpEntry {
        id: uuid::Uuid::new_v4().to_string(),
        country: "CN".to_string(),
        action: aifw_common::GeoIpAction::Block,
        direction: Some(aifw_common::GeoIpDirection::In),
        label: None,
        status: aifw_common::GeoIpRuleStatus::Active,
    });

    let res =
        crate::backup::apply_firewall_config_or_rollback(&state, &config, &Default::default())
            .await;
    assert!(res.is_err(), "pf failure must abort the restore");
    assert_eq!(
        state.geoip_engine.list().await.unwrap().len(),
        0,
        "geo-ip rows from the failed target must be rolled back"
    );
    assert_eq!(state.rule_engine.list().await.unwrap().len(), 1);
}

#[tokio::test]
async fn test_restore_rollback_failure_is_audited_high_severity() {
    // Outcome 3 of the #535 contract: the apply fails AND the rollback
    // fails (persistent pf failure hits both); the operator gets an
    // explicit rollback-failed audit row, never silent partial success.
    let state = crate::create_app_state_in_memory(plain_auth_settings())
        .await
        .unwrap();
    state.rule_engine.add(any_tcp_rule()).await.unwrap();
    let mock = state
        .pf
        .as_any()
        .downcast_ref::<aifw_pf::PfMock>()
        .expect("tests run on the mock backend");
    mock.fail_op("load_rules").await;

    let config = crate::backup::build_current_config(&state).await.unwrap();
    let res =
        crate::backup::apply_firewall_config_or_rollback(&state, &config, &Default::default())
            .await;
    assert!(res.is_err());

    let (audits,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM audit_log WHERE details LIKE '%rollback failed%'")
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert!(audits >= 1, "failed rollback must be audited");
    mock.clear_fail("load_rules").await;
}

#[tokio::test]
async fn test_commit_confirm_refuses_invalid_rollback_snapshot() {
    // Arming with a snapshot that can't roll back would leave the timer
    // to fail silently at expiry (#535) — it must be refused up front.
    let state = crate::create_app_state_in_memory(plain_auth_settings())
        .await
        .unwrap();
    let res = crate::backup::commit_confirm_arm_with_snapshot(
        state,
        "{not valid json".to_string(),
        "test".to_string(),
        5,
    )
    .await;
    assert_eq!(res, Err(axum::http::StatusCode::INTERNAL_SERVER_ERROR));
}

#[tokio::test]
async fn test_post_apply_verification_detects_pf_drift() {
    // verify_applied must fail when the pf anchor no longer matches the
    // database (#535 post-apply verification).
    let state = crate::create_app_state_in_memory(plain_auth_settings())
        .await
        .unwrap();
    let rule = aifw_common::Rule::new(
        aifw_common::Action::Pass,
        aifw_common::Direction::In,
        aifw_common::Protocol::Tcp,
        aifw_common::RuleMatch {
            src_addr: aifw_common::Address::Any,
            src_port: None,
            dst_addr: aifw_common::Address::Any,
            dst_port: None,
        },
    );
    state.rule_engine.add(rule).await.unwrap();
    state.rule_engine.apply_rules().await.unwrap();
    state
        .rule_engine
        .verify_applied()
        .await
        .expect("freshly applied ruleset must verify");

    state.pf.flush_rules("aifw").await.unwrap();
    assert!(
        state.rule_engine.verify_applied().await.is_err(),
        "flushed anchor must fail verification"
    );
}

#[tokio::test]
async fn test_prevalidation_rejects_bad_config_without_mutation() {
    // A config that would abort mid-apply (rule priority out of range)
    // must be rejected up front with 400 and zero rows touched (#535).
    let state = crate::create_app_state_in_memory(plain_auth_settings())
        .await
        .unwrap();
    let rule = aifw_common::Rule::new(
        aifw_common::Action::Pass,
        aifw_common::Direction::In,
        aifw_common::Protocol::Tcp,
        aifw_common::RuleMatch {
            src_addr: aifw_common::Address::Any,
            src_port: None,
            dst_addr: aifw_common::Address::Any,
            dst_port: None,
        },
    );
    state.rule_engine.add(rule).await.unwrap();

    let mut config = crate::backup::build_current_config(&state).await.unwrap();
    config.rules[0].priority = 20_000; // validate_rule caps at 10000

    let res =
        crate::backup::apply_firewall_config_or_rollback(&state, &config, &Default::default())
            .await;
    assert_eq!(res, Err(axum::http::StatusCode::BAD_REQUEST));
    let rules = state.rule_engine.list().await.unwrap();
    assert_eq!(rules.len(), 1, "prevalidation failure must not touch rows");
}

#[tokio::test]
async fn test_prevalidation_rejects_duplicate_wg_ports() {
    let state = crate::create_app_state_in_memory(plain_auth_settings())
        .await
        .unwrap();
    let mut config = crate::backup::build_current_config(&state).await.unwrap();
    for name in ["wg-a", "wg-b"] {
        config
            .vpn
            .wireguard
            .push(aifw_core::config::WireguardTunnelConfig {
                id: uuid::Uuid::new_v4().to_string(),
                name: name.to_string(),
                interface: "wg0".to_string(),
                listen_port: 51820,
                address: "10.9.0.1/24".to_string(),
                address6: None,
                private_key: "k".into(),
                public_key: "K".into(),
                dns: None,
                mtu: None,
                enabled: None,
                peers: vec![],
            });
    }
    let res =
        crate::backup::apply_firewall_config_or_rollback(&state, &config, &Default::default())
            .await;
    assert_eq!(res, Err(axum::http::StatusCode::BAD_REQUEST));
}

/// #313: exports never carry live secrets — GET redacts, POST wraps
/// under a passphrase — and imports resolve/unlock them again.
#[tokio::test]
async fn test_config_export_secrets_redacted_and_passphrase_round_trip() {
    use aifw_core::config_secrets::{PW_PREFIX, REDACTED};
    let state = crate::create_app_state_in_memory(plain_auth_settings())
        .await
        .unwrap();
    let cluster = state.cluster_engine.clone();
    let vip = cluster
        .add_carp_vip(aifw_common::CarpVip {
            id: uuid::Uuid::new_v4(),
            vhid: 7,
            virtual_ip: "192.0.2.10".parse().unwrap(),
            prefix: 24,
            interface: aifw_common::Interface("em0".into()),
            password: "carp-secret".into(),
            status: aifw_common::CarpStatus::Init,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        })
        .await
        .unwrap();
    let server = TestServer::new(crate::build_router(state, None, "*", false));
    let token = create_user_and_login(&server).await;

    // GET: redacted
    let resp = server
        .get("/api/v1/config/export")
        .authorization_bearer(&token)
        .await;
    resp.assert_status_ok();
    let redacted: Value = resp.json();
    assert_eq!(redacted["secrets"], "redacted");
    assert_eq!(
        redacted["config"]["ha"]["carp_vips"][0]["password"],
        REDACTED
    );
    assert!(redacted["config"].get("secrets").is_none());

    // POST: passphrase-wrapped; short passphrase rejected
    let resp = server
        .post("/api/v1/config/export")
        .authorization_bearer(&token)
        .json(&json!({"passphrase": "short"}))
        .await;
    resp.assert_status(StatusCode::BAD_REQUEST);
    let resp = server
        .post("/api/v1/config/export")
        .authorization_bearer(&token)
        .json(&json!({"passphrase": "correct horse battery"}))
        .await;
    resp.assert_status_ok();
    let wrapped: Value = resp.json();
    assert_eq!(wrapped["secrets"], "passphrase");
    let pw_val = wrapped["config"]["ha"]["carp_vips"][0]["password"]
        .as_str()
        .unwrap();
    assert!(pw_val.starts_with(PW_PREFIX), "{pw_val}");
    assert!(!pw_val.contains("carp-secret"));
    assert_eq!(wrapped["config"]["secrets"]["kdf"], "argon2id");

    // Preview of the redacted file: this box holds every secret
    let resp = server
        .post("/api/v1/config/import-preview")
        .authorization_bearer(&token)
        .json(&redacted)
        .await;
    resp.assert_status_ok();
    let preview: Value = resp.json();
    assert_eq!(preview["secrets"]["state"], "redacted");
    assert_eq!(preview["secrets"]["count"], 1);
    assert_eq!(preview["unresolved_secrets"].as_array().unwrap().len(), 0);

    // Importing the redacted file fills the secret from live state
    let resp = server
        .post("/api/v1/config/import")
        .authorization_bearer(&token)
        .json(&redacted)
        .await;
    assert!(resp.status_code().is_success(), "{}", resp.text());
    let vips = cluster.list_carp_vips().await.unwrap();
    assert_eq!(vips.len(), 1);
    assert_eq!(vips[0].password, "carp-secret");

    // Wrapped file: no passphrase → 400, wrong → 400, right → applied
    let resp = server
        .post("/api/v1/config/import")
        .authorization_bearer(&token)
        .json(&wrapped)
        .await;
    resp.assert_status(StatusCode::BAD_REQUEST);
    assert!(resp.text().contains("passphrase"), "{}", resp.text());
    let mut with_bad = wrapped.clone();
    with_bad["passphrase"] = json!("wrong passphrase");
    let resp = server
        .post("/api/v1/config/import")
        .authorization_bearer(&token)
        .json(&with_bad)
        .await;
    resp.assert_status(StatusCode::BAD_REQUEST);
    let mut with_good = wrapped.clone();
    with_good["passphrase"] = json!("correct horse battery");
    let resp = server
        .post("/api/v1/config/import")
        .authorization_bearer(&token)
        .json(&with_good)
        .await;
    assert!(resp.status_code().is_success(), "{}", resp.text());
    let vips = cluster.list_carp_vips().await.unwrap();
    assert_eq!(vips[0].password, "carp-secret");

    // Box no longer holds the VIP: redacted import is refused by name
    cluster.delete_carp_vip(vip.id).await.unwrap();
    let resp = server
        .post("/api/v1/config/import-preview")
        .authorization_bearer(&token)
        .json(&redacted)
        .await;
    let preview: Value = resp.json();
    assert_eq!(
        preview["unresolved_secrets"][0],
        format!("carp[{}].password", vip.id)
    );
    let resp = server
        .post("/api/v1/config/import")
        .authorization_bearer(&token)
        .json(&redacted)
        .await;
    resp.assert_status(StatusCode::BAD_REQUEST);
    assert!(resp.text().contains(&vip.id.to_string()), "{}", resp.text());
    assert!(cluster.list_carp_vips().await.unwrap().is_empty());

    // History view is a display surface — redacted too
    let resp = server
        .get("/api/v1/config/history")
        .authorization_bearer(&token)
        .await;
    resp.assert_status_ok();
}

#[tokio::test]
async fn test_restore_round_trips_plugin_config_and_secrets() {
    use aifw_core::config_secrets::REDACTED;
    let state = crate::create_app_state_in_memory(plain_auth_settings())
        .await
        .unwrap();
    let mgr = state.plugin_manager.clone();
    let patch: aifw_plugins::SettingsPatch = serde_json::from_value(json!({
        "values": {"rate_limit_per_minute": 20},
        "secrets": {"ntfy_url": "https://ntfy.sh/aifw-test-topic"}
    }))
    .unwrap();
    mgr.update_settings("notifier", patch).await.unwrap();
    mgr.set_enabled("notifier", true).await.unwrap();

    let config = crate::backup::build_current_config(&state).await.unwrap();
    let entry = config
        .plugins
        .as_ref()
        .and_then(|p| p.iter().find(|e| e.name == "notifier"))
        .expect("export must include the notifier");
    assert!(entry.enabled);
    assert_eq!(entry.settings["rate_limit_per_minute"], 20);
    assert_eq!(entry.secrets["ntfy_url"], "https://ntfy.sh/aifw-test-topic");

    // Exported (redacted) form hides the secret.
    let mut redacted = config.clone();
    aifw_core::config_secrets::redact(&mut redacted);
    let r = redacted.plugins.as_ref().unwrap();
    assert_eq!(r[0].secrets["ntfy_url"], REDACTED);

    // Drift, then restore.
    mgr.reset("notifier").await.unwrap();
    assert!(!mgr.get("notifier").unwrap().enabled);
    crate::backup::apply_firewall_config(&state, &config, &Default::default())
        .await
        .expect("restore must succeed");

    let detail = mgr.detail("notifier").await.unwrap();
    assert!(detail.summary.enabled);
    assert_eq!(detail.summary.state, aifw_plugins::PluginState::Running);
    assert_eq!(detail.values["rate_limit_per_minute"], 20);
    assert_eq!(detail.secrets_set, vec!["ntfy_url".to_string()]);

    // A redacted export restores onto the same box: the secret is resolved
    // from live state.
    let current = crate::backup::build_current_config(&state).await.unwrap();
    let mut back = redacted.clone();
    let unresolved = aifw_core::config_secrets::resolve_redacted(&mut back, &current);
    assert!(unresolved.is_empty(), "{unresolved:?}");
    assert_eq!(
        back.plugins.unwrap()[0].secrets["ntfy_url"],
        "https://ntfy.sh/aifw-test-topic"
    );
}

#[tokio::test]
async fn test_restore_skips_unknown_and_invalid_plugins() {
    let state = crate::create_app_state_in_memory(plain_auth_settings())
        .await
        .unwrap();
    let mut config = crate::backup::build_current_config(&state).await.unwrap();
    config.plugins = Some(vec![
        aifw_core::config::PluginConfigEntry {
            name: "ip-reputation".into(),
            enabled: true,
            settings: Default::default(),
            secrets: Default::default(),
        },
        aifw_core::config::PluginConfigEntry {
            name: "threat-feeds".into(),
            enabled: false,
            settings: serde_json::from_value(json!({"refresh_hours": 9999})).unwrap(),
            secrets: Default::default(),
        },
        aifw_core::config::PluginConfigEntry {
            name: "notifier".into(),
            enabled: false,
            settings: serde_json::from_value(json!({"dedupe_minutes": 30})).unwrap(),
            secrets: Default::default(),
        },
    ]);
    crate::backup::apply_firewall_config(&state, &config, &Default::default())
        .await
        .expect("restore must succeed despite skipped plugins");
    let names: Vec<String> = sqlx::query_scalar("SELECT name FROM plugin_config ORDER BY name")
        .fetch_all(&state.pool)
        .await
        .unwrap();
    assert_eq!(names, vec!["notifier".to_string()]);
}

/// #712: replication must converge. After a standby applies the master's
/// snapshot, both nodes produce the same snapshot hash (otherwise the master
/// re-pushes every 10 s forever), and the standby keeps its own cluster
/// identity: node rows + peer keys, pfsync config, DHCP-HA peer.
#[tokio::test]
async fn cluster_sync_converges_and_keeps_node_identity() {
    use aifw_common::{CarpVip, ClusterNode, ClusterRole, Interface, PfsyncConfig};

    let master = crate::create_app_state_in_memory(plain_auth_settings())
        .await
        .unwrap();
    let standby = crate::create_app_state_in_memory(plain_auth_settings())
        .await
        .unwrap();

    // Master: a VIP, its own node table and pfsync peer.
    master
        .cluster_engine
        .add_carp_vip(CarpVip::new(
            7,
            "10.0.0.1".parse().unwrap(),
            24,
            Interface("em1".into()),
            "sharedkey".into(),
        ))
        .await
        .unwrap();
    let mut mp = PfsyncConfig::new(Interface("em2".into()));
    mp.sync_peer = Some("10.9.9.2".parse().unwrap());
    master.cluster_engine.set_pfsync(mp).await.unwrap();
    master
        .cluster_engine
        .add_node(ClusterNode::new(
            "fw-b".into(),
            "10.0.0.3".parse().unwrap(),
            ClusterRole::Secondary,
        ))
        .await
        .unwrap();

    // Standby: its own identity, which replication must not touch.
    let mut sp = PfsyncConfig::new(Interface("em2".into()));
    sp.sync_peer = Some("10.9.9.1".parse().unwrap());
    sp.wg_deconfigure_on_backup = true;
    standby.cluster_engine.set_pfsync(sp).await.unwrap();
    let peer = standby
        .cluster_engine
        .add_node(ClusterNode::new(
            "fw-a".into(),
            "10.0.0.2".parse().unwrap(),
            ClusterRole::Primary,
        ))
        .await
        .unwrap();
    let key = standby
        .cluster_engine
        .generate_peer_api_key(peer.id)
        .await
        .unwrap();
    sqlx::query("INSERT OR REPLACE INTO dhcp_ha_config (key, value) VALUES ('peer', '10.0.0.2')")
        .execute(&standby.pool)
        .await
        .unwrap();

    // The IDS tables belong to aifw-ids; create the one the sync writes.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS ids_suppressions (id TEXT PRIMARY KEY, sid INTEGER, \
         suppress_type TEXT, ip_cidr TEXT)",
    )
    .execute(&standby.pool)
    .await
    .unwrap();

    let (body, master_hash) = master.cluster_snapshot_data().await.unwrap();
    crate::backup::apply_cluster_snapshot(&standby, &body)
        .await
        .expect("cluster snapshot applies");
    standby
        .config_generation
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let (_, standby_hash) = standby.cluster_snapshot_data().await.unwrap();
    assert_eq!(
        master_hash, standby_hash,
        "snapshot hash must converge after sync"
    );

    // Replicated: the VIP.
    let vips = standby.cluster_engine.list_carp_vips().await.unwrap();
    assert_eq!(vips.len(), 1);
    assert_eq!(vips[0].vhid, 7);
    // Kept: node table + outbound key, pfsync peer + flags, DHCP-HA peer.
    let nodes = standby.cluster_engine.list_nodes().await.unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].name, "fw-a");
    assert_eq!(
        standby
            .cluster_engine
            .peer_api_key(peer.id)
            .await
            .unwrap()
            .as_deref(),
        Some(key.as_str())
    );
    let p = standby.cluster_engine.get_pfsync().await.unwrap().unwrap();
    assert_eq!(p.sync_peer.unwrap().to_string(), "10.9.9.1");
    assert!(p.wg_deconfigure_on_backup);
    let (dhcp_peer,): (String,) =
        sqlx::query_as("SELECT value FROM dhcp_ha_config WHERE key = 'peer'")
            .fetch_one(&standby.pool)
            .await
            .unwrap();
    assert_eq!(dhcp_peer, "10.0.0.2");
}

/// #712: a WireGuard tunnel's running state survives export/restore — a
/// tunnel imported as `down` would never start on failover.
#[tokio::test]
async fn wireguard_enabled_state_round_trips() {
    let state = crate::create_app_state_in_memory(plain_auth_settings())
        .await
        .unwrap();
    let mut config = crate::backup::build_current_config(&state).await.unwrap();
    config
        .vpn
        .wireguard
        .push(aifw_core::config::WireguardTunnelConfig {
            id: uuid::Uuid::new_v4().to_string(),
            name: "site".into(),
            interface: "wg3".into(),
            listen_port: 51823,
            address: "10.77.0.1/24".into(),
            address6: None,
            private_key: "cGl6emFwaXp6YXBpenphcGl6emFwaXp6YXBpenphcGk=".into(),
            public_key: "cHViY3B1YmNwdWJjcHViY3B1YmNwdWJjcHViY3B1YmM=".into(),
            dns: None,
            mtu: None,
            enabled: Some(true),
            peers: vec![],
        });
    crate::backup::apply_firewall_config(&state, &config, &Default::default())
        .await
        .expect("restore");
    let t = state.vpn_engine.list_wg_tunnels().await.unwrap();
    assert_eq!(t.len(), 1);
    assert_eq!(t[0].status, aifw_common::VpnStatus::Up);
    let again = crate::backup::build_current_config(&state).await.unwrap();
    assert_eq!(again.vpn.wireguard[0].enabled, Some(true));
}

/// #735 review: a backup taken before #735 has no `direction`; its `allow`
/// entries did nothing then and would be an allow-list now, so they come
/// back disabled with a notice. Duplicate countries (allowed then) can't
/// all be restored under one-rule-per-country; the first wins.
#[tokio::test]
async fn test_restore_pre_735_geoip_allow_rules_come_back_disabled() {
    let state = crate::create_app_state_in_memory(plain_auth_settings())
        .await
        .unwrap();
    let mut config = crate::backup::build_current_config(&state).await.unwrap();
    let entry = |country: &str, action| aifw_core::config::GeoIpEntry {
        id: uuid::Uuid::new_v4().to_string(),
        country: country.to_string(),
        action,
        direction: None,
        label: None,
        status: aifw_common::GeoIpRuleStatus::Active,
    };
    config.geoip = vec![
        entry("US", aifw_common::GeoIpAction::Allow),
        entry("RU", aifw_common::GeoIpAction::Block),
        entry("RU", aifw_common::GeoIpAction::Allow),
    ];
    crate::backup::apply_firewall_config_or_rollback(&state, &config, &Default::default())
        .await
        .expect("restore succeeds");

    let rules = state.geoip_engine.list().await.unwrap();
    assert_eq!(rules.len(), 2, "duplicate RU skipped: {rules:?}");
    let us = rules.iter().find(|r| r.country.0 == "US").unwrap();
    assert_eq!(us.status, aifw_common::GeoIpRuleStatus::Disabled);
    let ru = rules.iter().find(|r| r.country.0 == "RU").unwrap();
    assert_eq!(ru.action, aifw_common::GeoIpAction::Block);
    assert_eq!(ru.status, aifw_common::GeoIpRuleStatus::Active);
    let notice = state.geoip_engine.notice().await.unwrap().unwrap();
    assert!(
        notice.contains("US") && notice.contains("restore"),
        "{notice}"
    );
}
