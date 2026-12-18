use super::*;

// --- Shaping engine tests ---

async fn create_shaping_engine() -> crate::shaping::ShapingEngine {
    let db = Database::new_in_memory().await.unwrap();
    let pf: Arc<dyn PfBackend> = Arc::new(aifw_pf::PfMock::new());
    let engine = crate::shaping::ShapingEngine::new(db.pool().clone(), pf);
    engine.migrate().await.unwrap();
    engine
}

#[tokio::test]
async fn test_queue_add_list_delete() {
    let engine = create_shaping_engine().await;

    let q = QueueConfig::new(
        Interface("em0".to_string()),
        QueueType::Codel,
        Bandwidth {
            value: 100,
            unit: BandwidthUnit::Mbps,
        },
        "test_queue".to_string(),
        TrafficClass::Default,
    );
    let id = q.id;
    engine.add_queue(q).await.unwrap();

    let queues = engine.list_queues().await.unwrap();
    assert_eq!(queues.len(), 1);
    assert_eq!(queues[0].name, "test_queue");

    engine.delete_queue(id).await.unwrap();
    assert!(engine.list_queues().await.unwrap().is_empty());
}

#[tokio::test]
async fn test_queue_db_roundtrip() {
    let engine = create_shaping_engine().await;

    let mut q = QueueConfig::new(
        Interface("em0".to_string()),
        QueueType::Priq,
        Bandwidth {
            value: 1,
            unit: BandwidthUnit::Gbps,
        },
        "voip".to_string(),
        TrafficClass::Voip,
    );
    q.bandwidth_pct = Some(20);
    q.default = true;
    engine.add_queue(q).await.unwrap();

    let queues = engine.list_queues().await.unwrap();
    let fetched = &queues[0];
    assert_eq!(fetched.queue_type, QueueType::Priq);
    assert_eq!(fetched.bandwidth.value, 1);
    assert_eq!(fetched.bandwidth.unit, BandwidthUnit::Gbps);
    assert_eq!(fetched.traffic_class, TrafficClass::Voip);
    assert_eq!(fetched.bandwidth_pct, Some(20));
    assert!(fetched.default);
}

#[tokio::test]
async fn test_queue_apply() {
    let db = Database::new_in_memory().await.unwrap();
    let mock = Arc::new(aifw_pf::PfMock::new());
    let pf: Arc<dyn PfBackend> = mock.clone();
    let engine = crate::shaping::ShapingEngine::new(db.pool().clone(), pf);
    engine.migrate().await.unwrap();

    engine
        .add_queue(QueueConfig::new(
            Interface("em0".to_string()),
            QueueType::Codel,
            Bandwidth {
                value: 100,
                unit: BandwidthUnit::Mbps,
            },
            "default_q".to_string(),
            TrafficClass::Default,
        ))
        .await
        .unwrap();

    engine.apply_queues().await.unwrap();

    let pf_queues = mock.get_queues("aifw").await.unwrap();
    assert!(pf_queues.is_empty()); // FQ-CoDel is entirely dummynet
}

#[test]
fn test_fq_codel_uses_dummynet_not_false_pf_queue_options() {
    let q = QueueConfig::new(
        Interface("em0".to_string()),
        QueueType::Codel,
        Bandwidth {
            value: 100,
            unit: BandwidthUnit::Mbps,
        },
        "bulk".to_string(),
        TrafficClass::Bulk,
    );
    assert!(q.to_pf_queue().is_empty());
    assert!(!q.to_pf_queue().contains("flows 1024"));
    assert!(q.fq_codel.validate().is_ok());
}

#[tokio::test]
async fn test_ratelimit_add_list_delete() {
    let engine = create_shaping_engine().await;

    let rl = RateLimitRule::new(
        "ssh-protect".to_string(),
        Protocol::Tcp,
        5,
        30,
        "bruteforce".to_string(),
    );
    let id = rl.id;
    engine.add_rate_limit(rl).await.unwrap();

    let rules = engine.list_rate_limits().await.unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].name, "ssh-protect");

    engine.delete_rate_limit(id).await.unwrap();
    assert!(engine.list_rate_limits().await.unwrap().is_empty());
}

#[tokio::test]
async fn test_ratelimit_db_roundtrip() {
    let engine = create_shaping_engine().await;

    let mut rl = RateLimitRule::new(
        "web-limit".to_string(),
        Protocol::Tcp,
        100,
        60,
        "web_flood".to_string(),
    );
    rl.dst_port = Some(PortRange { start: 80, end: 80 });
    rl.interface = Some(Interface("em0".to_string()));
    rl.flush_states = false;
    engine.add_rate_limit(rl).await.unwrap();

    let rules = engine.list_rate_limits().await.unwrap();
    let fetched = &rules[0];
    assert_eq!(fetched.name, "web-limit");
    assert_eq!(fetched.max_connections, 100);
    assert_eq!(fetched.window_secs, 60);
    assert_eq!(fetched.overload_table, "web_flood");
    assert_eq!(fetched.dst_port.as_ref().unwrap().start, 80);
    assert_eq!(fetched.interface.as_ref().unwrap().0, "em0");
    assert!(!fetched.flush_states);
}

#[tokio::test]
async fn test_ratelimit_validation() {
    let engine = create_shaping_engine().await;

    // max_connections = 0 should fail
    let rl = RateLimitRule::new("bad".to_string(), Protocol::Tcp, 0, 60, "t".to_string());
    assert!(engine.add_rate_limit(rl).await.is_err());

    // window_secs = 0 should fail
    let rl = RateLimitRule::new("bad".to_string(), Protocol::Tcp, 5, 0, "t".to_string());
    assert!(engine.add_rate_limit(rl).await.is_err());

    // empty table should fail
    let rl = RateLimitRule::new("bad".to_string(), Protocol::Tcp, 5, 60, String::new());
    assert!(engine.add_rate_limit(rl).await.is_err());
}

/// #736: rate limits load inside the filter anchor — overload table and
/// block first, then each limit attached right before the pass rule it
/// covers — and the legacy `aifw-ratelimit` anchor is emptied.
#[tokio::test]
async fn test_ratelimit_apply_rides_on_filter_pass_rules() {
    let db = Database::new_in_memory().await.unwrap();
    let mock = Arc::new(aifw_pf::PfMock::new());
    let pf: Arc<dyn PfBackend> = mock.clone();
    let shaping = crate::shaping::ShapingEngine::new(db.pool().clone(), pf.clone());
    shaping.migrate().await.unwrap();
    let rules = RuleEngine::new(db.pool().clone(), pf);

    let mut ssh = RateLimitRule::new(
        "ssh".to_string(),
        Protocol::Tcp,
        5,
        30,
        "bruteforce".to_string(),
    );
    ssh.dst_port = Some(PortRange { start: 22, end: 22 });
    shaping.add_rate_limit(ssh).await.unwrap();
    // A limit with no covering pass rule must not open anything.
    let mut dns = RateLimitRule::new("dns".to_string(), Protocol::Tcp, 50, 10, "dnsflood".into());
    dns.dst_port = Some(PortRange { start: 53, end: 53 });
    shaping.add_rate_limit(dns).await.unwrap();

    let mut pass_ssh = Rule::new(
        Action::Pass,
        Direction::In,
        Protocol::Tcp,
        RuleMatch {
            src_addr: Address::Any,
            src_port: None,
            dst_addr: Address::Any,
            dst_port: Some(PortRange { start: 22, end: 22 }),
        },
    );
    pass_ssh.priority = 10;
    rules.add(pass_ssh).await.unwrap();
    let mut block_all = Rule::new(
        Action::Block,
        Direction::In,
        Protocol::Any,
        RuleMatch {
            src_addr: Address::Any,
            src_port: None,
            dst_addr: Address::Any,
            dst_port: None,
        },
    );
    block_all.priority = 1000;
    rules.add(block_all).await.unwrap();
    rules
        .set_extra_rules(vec![
            "pass in quick proto udp to any port 51820".to_string(),
        ])
        .await;

    shaping.apply_rate_limits().await.unwrap();
    rules.apply_rules().await.unwrap();

    assert!(mock.get_rules("aifw-ratelimit").await.unwrap().is_empty());
    let got = mock.get_rules("aifw").await.unwrap();
    assert_eq!(
        got,
        vec![
            "table <bruteforce> persist",
            "table <dnsflood> persist",
            "block in quick from <bruteforce> label \"overload-ssh\"",
            "block in quick from <dnsflood> label \"overload-dns\"",
            "pass in quick proto tcp to any port 22 keep state (max-src-conn 5, \
             max-src-conn-rate 5/30, overload <bruteforce> flush global) label \"ratelimit-ssh\"",
            "pass in quick proto tcp to any port 22 keep state",
            "pass in quick proto udp to any port 51820",
            "block in log quick",
        ]
    );
    // Nothing passes port 53: the dns limit permitted nothing on its own.
    assert!(
        !got.iter()
            .any(|l| l.starts_with("pass") && l.contains("port 53"))
    );
}

fn host_alias(name: &str) -> aifw_common::Alias {
    let now = chrono::Utc::now();
    aifw_common::Alias {
        id: uuid::Uuid::new_v4(),
        name: name.to_string(),
        alias_type: aifw_common::AliasType::Host,
        entries: vec!["198.51.100.7".into()],
        description: None,
        enabled: false,
        created_at: now,
        updated_at: now,
    }
}

/// #776 review: a rate-limit row pfctl would reject (bad name) or one whose
/// overload table shadows an alias is skipped; the filter anchor still
/// loads with everything else.
#[tokio::test]
async fn bad_or_colliding_rate_limits_are_skipped_not_fatal() {
    let db = Database::new_in_memory().await.unwrap();
    let mock = Arc::new(aifw_pf::PfMock::new());
    let pf: Arc<dyn PfBackend> = mock.clone();
    let shaping = crate::shaping::ShapingEngine::new(db.pool().clone(), pf.clone());
    shaping.migrate().await.unwrap();
    let aliases = crate::alias::AliasEngine::new(db.pool().clone(), pf.clone());
    aliases.migrate().await.unwrap();
    let rules = RuleEngine::new(db.pool().clone(), pf);

    shaping
        .add_rate_limit(RateLimitRule::new(
            "good".into(),
            Protocol::Tcp,
            5,
            30,
            "goodtbl".into(),
        ))
        .await
        .unwrap();
    aliases.add(host_alias("attackers")).await.unwrap();
    // Written straight to the DB, as an older release or a restore could.
    for (name, table) in [("bad \"name\"", "badtbl"), ("collides", "attackers")] {
        let r = RateLimitRule::new(name.into(), Protocol::Tcp, 5, 30, table.into());
        sqlx::query(
            "INSERT INTO rate_limit_rules (id, name, interface, protocol, src_addr, dst_addr, \
             dst_port_start, dst_port_end, max_connections, window_secs, overload_table, \
             flush_states, status, created_at, updated_at) \
             VALUES (?1, ?2, NULL, 'tcp', 'any', 'any', NULL, NULL, 5, 30, ?3, 1, 'active', ?4, ?4)",
        )
        .bind(r.id.to_string())
        .bind(name)
        .bind(table)
        .bind(chrono::Utc::now().to_rfc3339())
        .execute(db.pool())
        .await
        .unwrap();
    }

    rules.apply_rules().await.unwrap();
    let got = mock.get_rules("aifw").await.unwrap();
    assert!(
        got.iter().any(|l| l == "table <goodtbl> persist"),
        "{got:#?}"
    );
    assert!(
        !got.iter()
            .any(|l| l.contains("badtbl") || l.contains("<attackers>")),
        "{got:#?}"
    );
}

/// #776 review: alias names and overload tables can't collide, either way.
#[tokio::test]
async fn alias_and_overload_table_names_cannot_collide() {
    let db = Database::new_in_memory().await.unwrap();
    let pf: Arc<dyn PfBackend> = Arc::new(aifw_pf::PfMock::new());
    let shaping = crate::shaping::ShapingEngine::new(db.pool().clone(), pf.clone());
    shaping.migrate().await.unwrap();
    let aliases = crate::alias::AliasEngine::new(db.pool().clone(), pf);
    aliases.migrate().await.unwrap();

    aliases.add(host_alias("admins")).await.unwrap();
    let err = shaping
        .add_rate_limit(RateLimitRule::new(
            "x".into(),
            Protocol::Tcp,
            5,
            30,
            "admins".into(),
        ))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("alias"), "{err}");

    shaping
        .add_rate_limit(RateLimitRule::new(
            "ssh".into(),
            Protocol::Tcp,
            5,
            30,
            "sshflood".into(),
        ))
        .await
        .unwrap();
    let err = aliases.add(host_alias("sshflood")).await.unwrap_err();
    assert!(err.to_string().contains("overload table"), "{err}");
}
