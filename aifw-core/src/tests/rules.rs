use super::*;

fn make_test_rule() -> Rule {
    Rule::new(
        Action::Block,
        Direction::In,
        Protocol::Tcp,
        RuleMatch {
            src_addr: Address::Any,
            src_port: None,
            dst_addr: Address::Any,
            dst_port: Some(PortRange { start: 22, end: 22 }),
        },
    )
}

#[test]
fn test_validate_valid_rule() {
    let rule = make_test_rule();
    assert!(validate_rule(&rule).is_ok());
}

#[test]
fn test_validate_invalid_port_range() {
    let mut rule = make_test_rule();
    rule.rule_match.dst_port = Some(PortRange {
        start: 9000,
        end: 80,
    });
    assert!(validate_rule(&rule).is_err());
}

#[test]
fn test_validate_port_requires_tcp_udp() {
    let mut rule = make_test_rule();
    rule.protocol = Protocol::Icmp;
    assert!(validate_rule(&rule).is_err());
}

#[test]
fn test_validate_priority_bounds() {
    let mut rule = make_test_rule();
    rule.priority = -1;
    assert!(validate_rule(&rule).is_err());

    rule.priority = 10001;
    assert!(validate_rule(&rule).is_err());

    rule.priority = 0;
    assert!(validate_rule(&rule).is_ok());

    rule.priority = 10000;
    assert!(validate_rule(&rule).is_ok());
}

#[test]
fn test_validate_invalid_prefix() {
    let mut rule = make_test_rule();
    rule.rule_match.src_addr = Address::Network(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 0)),
        33,
    );
    assert!(validate_rule(&rule).is_err());
}

#[test]
fn test_validate_empty_table_name() {
    let mut rule = make_test_rule();
    rule.rule_match.src_addr = Address::Table(String::new());
    assert!(validate_rule(&rule).is_err());
}

#[test]
fn test_validate_rejects_table_name_injection() {
    // SEC-H6: a table name with a newline renders into pf rule text and lets
    // pf parse the second line as its own rule. validate_rule must reject it.
    let mut rule = make_test_rule();
    rule.rule_match.src_addr = Address::Table("x\n pass quick all keep state #".to_string());
    assert!(validate_rule(&rule).is_err());

    rule.rule_match.src_addr = Address::Table("blocklist".to_string());
    assert!(validate_rule(&rule).is_ok());
}

#[tokio::test]
async fn test_engine_add_list_rules() {
    let db = Database::new_in_memory().await.unwrap();
    let pf: Arc<dyn PfBackend> = Arc::new(aifw_pf::PfMock::new());
    let engine = RuleEngine::new(db.pool().clone(), pf);

    let rule = make_test_rule();
    let id = rule.id;
    engine.add(rule).await.unwrap();

    let rules = engine.list().await.unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].id, id);
}

#[tokio::test]
async fn test_engine_delete_rule() {
    let db = Database::new_in_memory().await.unwrap();
    let pf: Arc<dyn PfBackend> = Arc::new(aifw_pf::PfMock::new());
    let engine = RuleEngine::new(db.pool().clone(), pf);

    let rule = make_test_rule();
    let id = rule.id;
    engine.add(rule).await.unwrap();
    engine.delete(id).await.unwrap();

    let rules = engine.list().await.unwrap();
    assert!(rules.is_empty());
}

#[tokio::test]
async fn test_engine_delete_nonexistent() {
    let db = Database::new_in_memory().await.unwrap();
    let pf: Arc<dyn PfBackend> = Arc::new(aifw_pf::PfMock::new());
    let engine = RuleEngine::new(db.pool().clone(), pf);

    let result = engine.delete(uuid::Uuid::new_v4()).await;
    assert!(result.is_err());
}

#[tokio::test]
async fn test_engine_apply_rules() {
    let db = Database::new_in_memory().await.unwrap();
    let mock = Arc::new(aifw_pf::PfMock::new());
    let pf: Arc<dyn PfBackend> = mock.clone();
    let engine = RuleEngine::new(db.pool().clone(), pf);

    engine.add(make_test_rule()).await.unwrap();

    let mut rule2 = Rule::new(
        Action::Pass,
        Direction::In,
        Protocol::Tcp,
        RuleMatch {
            src_addr: Address::Any,
            src_port: None,
            dst_addr: Address::Any,
            dst_port: Some(PortRange {
                start: 443,
                end: 443,
            }),
        },
    );
    rule2.priority = 50;
    engine.add(rule2).await.unwrap();

    engine.apply_rules().await.unwrap();

    let pf_rules = mock.get_rules("aifw").await.unwrap();
    assert_eq!(pf_rules.len(), 2);
    // Lower priority first
    assert!(pf_rules[0].contains("443"));
    assert!(pf_rules[1].contains("22"));
}

#[tokio::test]
async fn test_engine_schedule_gating() {
    // apply_rules must exclude rules whose schedule window is closed and
    // keep rules whose schedule is open, disabled, or dangling (#537).
    let db = Database::new_in_memory().await.unwrap();
    let mock = Arc::new(aifw_pf::PfMock::new());
    let pf: Arc<dyn PfBackend> = mock.clone();
    let engine = RuleEngine::new(db.pool().clone(), pf);

    let insert_schedule = |id: &str, name: &str, ranges: &str, days: &str, enabled: bool| {
        let q = sqlx::query(
            "INSERT INTO schedules (id, name, time_ranges, days_of_week, enabled, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(id.to_string())
        .bind(name.to_string())
        .bind(ranges.to_string())
        .bind(days.to_string())
        .bind(enabled)
        .bind("2026-01-01T00:00:00Z");
        let pool = db.pool().clone();
        async move { q.execute(&pool).await.unwrap() }
    };
    // No listed days → never inside the window, regardless of clock
    insert_schedule("never", "never", "00:00-00:00", "", true).await;
    // All days, full-day range → always inside the window
    insert_schedule(
        "always",
        "always",
        "00:00-00:00",
        "mon,tue,wed,thu,fri,sat,sun",
        true,
    )
    .await;
    // Disabled → doesn't constrain
    insert_schedule("off", "off", "00:00-00:00", "", false).await;

    let mut gated = make_test_rule();
    gated.schedule_id = Some("never".to_string());
    gated.label = Some("gated".to_string());
    let mut open = make_test_rule();
    open.schedule_id = Some("always".to_string());
    open.label = Some("open".to_string());
    let mut disabled_sched = make_test_rule();
    disabled_sched.schedule_id = Some("off".to_string());
    disabled_sched.label = Some("disabled-sched".to_string());
    // The engine refuses unknown schedule ids, so a dangling reference only
    // arises when the schedule row disappears afterwards.
    insert_schedule("deleted-schedule", "doomed", "00:00-00:00", "", true).await;
    let mut dangling = make_test_rule();
    dangling.schedule_id = Some("deleted-schedule".to_string());
    dangling.label = Some("dangling".to_string());
    for r in [gated, open, disabled_sched, dangling] {
        engine.add(r).await.unwrap();
    }
    sqlx::query("DELETE FROM schedules WHERE id = 'deleted-schedule'")
        .execute(db.pool())
        .await
        .unwrap();

    engine.apply_rules().await.unwrap();

    let pf_rules = mock.get_rules("aifw").await.unwrap();
    let joined = pf_rules.join("\n");
    assert!(
        !joined.contains("\"gated\""),
        "closed-window rule must not load: {joined}"
    );
    assert!(joined.contains("\"open\""));
    assert!(joined.contains("\"disabled-sched\""));
    assert!(joined.contains("\"dangling\""));
    assert_eq!(pf_rules.len(), 3);
}

#[tokio::test]
async fn test_engine_rejects_unknown_schedule_reference() {
    // A rule pointing at a schedule that doesn't exist would fail open and
    // run around the clock — the engine refuses it on add and update.
    let db = Database::new_in_memory().await.unwrap();
    let pf: Arc<dyn PfBackend> = Arc::new(aifw_pf::PfMock::new());
    let engine = RuleEngine::new(db.pool().clone(), pf);

    let mut rule = make_test_rule();
    rule.schedule_id = Some("no-such-schedule".to_string());
    let err = engine.add(rule).await.unwrap_err();
    assert!(
        matches!(err, aifw_common::AifwError::Validation(ref m) if m.contains("no-such-schedule")),
        "{err:?}"
    );

    // Blank means "no schedule", stored as NULL.
    let mut rule = make_test_rule();
    rule.schedule_id = Some("  ".to_string());
    let added = engine.add(rule).await.unwrap();
    assert_eq!(added.schedule_id, None);

    sqlx::query(
        "INSERT INTO schedules (id, name, time_ranges, days_of_week, enabled, created_at) \
         VALUES ('work', 'work', '08:00-17:00', 'mon', 1, '2026-01-01T00:00:00Z')",
    )
    .execute(db.pool())
    .await
    .unwrap();
    let mut linked = added.clone();
    linked.schedule_id = Some("work".to_string());
    engine.update(linked.clone()).await.unwrap();
    let stored = engine.get(added.id).await.unwrap();
    assert_eq!(stored.schedule_id.as_deref(), Some("work"));

    linked.schedule_id = Some("gone".to_string());
    assert!(matches!(
        engine.update(linked).await,
        Err(aifw_common::AifwError::Validation(_))
    ));
}

/// Helper: rule labels in evaluation order.
async fn labels_in_order(engine: &RuleEngine) -> Vec<String> {
    engine
        .list()
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.label.unwrap_or_default())
        .collect()
}

#[tokio::test]
async fn test_engine_reorder_subset_keeps_other_rules_in_place() {
    // The UI reorders one filtered section (an interface + direction). The
    // listed rules swap within the slots they hold; hidden rules don't move.
    let db = Database::new_in_memory().await.unwrap();
    let pf: Arc<dyn PfBackend> = Arc::new(aifw_pf::PfMock::new());
    let engine = RuleEngine::new(db.pool().clone(), pf);
    let mut ids = std::collections::HashMap::new();
    for (i, label) in ["lan-a", "wan-x", "lan-b", "wan-y", "lan-c"]
        .iter()
        .enumerate()
    {
        let mut r = make_test_rule();
        r.priority = i as i32;
        r.label = Some(label.to_string());
        ids.insert(*label, engine.add(r).await.unwrap().id);
    }

    // Move lan-c "up" within the LAN section: [lan-a, lan-c, lan-b]
    engine
        .reorder(&[ids["lan-a"], ids["lan-c"], ids["lan-b"]])
        .await
        .unwrap();
    assert_eq!(
        labels_in_order(&engine).await,
        ["lan-a", "wan-x", "lan-c", "wan-y", "lan-b"]
    );
    // Priorities are renumbered 0..n, so pf order is unambiguous.
    let prios: Vec<i32> = engine
        .list()
        .await
        .unwrap()
        .iter()
        .map(|r| r.priority)
        .collect();
    assert_eq!(prios, [0, 1, 2, 3, 4]);
}

#[tokio::test]
async fn test_engine_reorder_breaks_priority_ties() {
    // Rules created at the default priority all tie; swapping equal
    // priorities used to change nothing.
    let db = Database::new_in_memory().await.unwrap();
    let pf: Arc<dyn PfBackend> = Arc::new(aifw_pf::PfMock::new());
    let engine = RuleEngine::new(db.pool().clone(), pf);
    let mut ids = Vec::new();
    for label in ["first", "second", "third"] {
        let mut r = make_test_rule();
        r.priority = 100;
        r.label = Some(label.to_string());
        ids.push(engine.add(r).await.unwrap().id);
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    engine.reorder(&[ids[2], ids[0]]).await.unwrap();
    assert_eq!(labels_in_order(&engine).await, ["third", "second", "first"]);
}

#[tokio::test]
async fn test_engine_reorder_rejects_bad_input_atomically() {
    let db = Database::new_in_memory().await.unwrap();
    let pf: Arc<dyn PfBackend> = Arc::new(aifw_pf::PfMock::new());
    let engine = RuleEngine::new(db.pool().clone(), pf);
    let mut a = make_test_rule();
    a.priority = 0;
    a.label = Some("a".into());
    let a = engine.add(a).await.unwrap().id;
    let mut b = make_test_rule();
    b.priority = 1;
    b.label = Some("b".into());
    let b = engine.add(b).await.unwrap().id;

    assert!(matches!(
        engine.reorder(&[b, a, b]).await,
        Err(aifw_common::AifwError::Validation(_))
    ));
    assert!(matches!(
        engine.reorder(&[]).await,
        Err(aifw_common::AifwError::Validation(_))
    ));
    assert!(matches!(
        engine.reorder(&[b, uuid::Uuid::new_v4()]).await,
        Err(aifw_common::AifwError::NotFound(_))
    ));
    assert_eq!(labels_in_order(&engine).await, ["a", "b"], "nothing moved");
}

#[tokio::test]
async fn test_engine_dangling_schedule_does_not_block_edits_or_reorder() {
    // Appliances can hold rules whose schedule row is gone (pre-#742
    // restores). Keeping that reference must not make the rule uneditable
    // or break reordering; pointing at a *new* unknown id is still refused.
    let db = Database::new_in_memory().await.unwrap();
    let pf: Arc<dyn PfBackend> = Arc::new(aifw_pf::PfMock::new());
    let engine = RuleEngine::new(db.pool().clone(), pf);
    let mut r = make_test_rule();
    r.label = Some("legacy".into());
    let r = engine.add(r).await.unwrap();
    let mut other = make_test_rule();
    other.label = Some("other".into());
    let other = engine.add(other).await.unwrap();
    sqlx::query("UPDATE rules SET schedule_id = 'vanished' WHERE id = ?1")
        .bind(r.id.to_string())
        .execute(db.pool())
        .await
        .unwrap();

    let mut edited = engine.get(r.id).await.unwrap();
    edited.label = Some("legacy-edited".into());
    engine.update(edited.clone()).await.unwrap();
    assert_eq!(
        engine.get(r.id).await.unwrap().schedule_id.as_deref(),
        Some("vanished")
    );
    engine.reorder(&[other.id, r.id]).await.unwrap();

    edited.schedule_id = Some("also-missing".into());
    assert!(matches!(
        engine.update(edited).await,
        Err(aifw_common::AifwError::Validation(_))
    ));
}

#[allow(clippy::too_many_arguments)]
fn pf_state(
    id: u64,
    proto: &str,
    src: &str,
    sport: u16,
    dst: &str,
    dport: u16,
    dir: Option<aifw_pf::StateDirection>,
) -> aifw_pf::PfState {
    aifw_pf::PfState {
        id,
        protocol: proto.into(),
        src_addr: src.parse().unwrap(),
        src_port: sport,
        dst_addr: dst.parse().unwrap(),
        dst_port: dport,
        state: "ESTABLISHED:ESTABLISHED".into(),
        packets_in: 0,
        packets_out: 0,
        bytes_in: 0,
        bytes_out: 0,
        age_secs: 0,
        iface: None,
        rtable: None,
        direction: dir,
    }
}

fn kids_rule() -> Rule {
    // block in from 172.29.11.0/24 to any (the "Kids" schedule rule)
    let mut r = make_test_rule();
    r.protocol = Protocol::Any;
    r.rule_match.src_addr = Address::parse("172.29.11.0/24").unwrap();
    r.rule_match.dst_addr = Address::Any;
    r.rule_match.dst_port = None;
    r
}

#[tokio::test]
async fn test_schedule_block_window_cuts_only_matching_states() {
    use aifw_pf::StateDirection::{In, Out};
    let db = Database::new_in_memory().await.unwrap();
    let mock = Arc::new(aifw_pf::PfMock::new());
    let pf: Arc<dyn PfBackend> = mock.clone();
    let engine = RuleEngine::new(db.pool().clone(), pf);
    mock.inject_states(vec![
        pf_state(
            1,
            "tcp",
            "172.29.11.20",
            40000,
            "142.250.1.1",
            443,
            Some(In),
        ),
        pf_state(2, "udp", "172.29.11.21", 5000, "17.0.0.1", 3478, None),
        pf_state(
            3,
            "tcp",
            "172.29.69.10",
            40001,
            "142.250.1.1",
            443,
            Some(In),
        ),
        // same kid, outbound-direction state: an `in` rule doesn't match it
        pf_state(4, "tcp", "172.29.11.20", 40002, "10.0.0.9", 80, Some(Out)),
    ])
    .await;

    let rule = kids_rule();
    // Leaving the window doesn't cut anything for a block rule.
    assert_eq!(
        engine.cut_connections_for_schedule_flip(&rule, false).await,
        0
    );
    assert_eq!(
        engine.cut_connections_for_schedule_flip(&rule, true).await,
        2
    );
    let mut left: Vec<u64> = mock
        .get_states()
        .await
        .unwrap()
        .iter()
        .map(|s| s.id)
        .collect();
    left.sort_unstable();
    assert_eq!(left, vec![3, 4]);
}

#[tokio::test]
async fn test_schedule_flip_respects_protocol_and_ports() {
    // A scheduled `block in proto tcp from LAN to any port 80` must not cut
    // the LAN's SSH / DNS / web-UI sessions (review: lockout risk).
    let db = Database::new_in_memory().await.unwrap();
    let mock = Arc::new(aifw_pf::PfMock::new());
    let pf: Arc<dyn PfBackend> = mock.clone();
    let engine = RuleEngine::new(db.pool().clone(), pf);
    mock.inject_states(vec![
        pf_state(1, "tcp", "172.29.11.20", 40000, "93.184.216.34", 80, None),
        pf_state(2, "tcp", "172.29.11.20", 40001, "172.29.69.1", 22, None),
        pf_state(3, "udp", "172.29.11.20", 40002, "172.29.69.1", 53, None),
        pf_state(4, "tcp", "172.29.11.20", 40003, "172.29.69.1", 8080, None),
    ])
    .await;
    let mut rule = kids_rule();
    rule.protocol = Protocol::Tcp;
    rule.rule_match.dst_port = Some(PortRange { start: 80, end: 80 });
    assert_eq!(
        engine.cut_connections_for_schedule_flip(&rule, true).await,
        1
    );
    assert_eq!(mock.get_states().await.unwrap().len(), 3);
}

#[test]
fn test_schedule_flip_cut_rules() {
    use crate::engine::{schedule_flip_cuts, schedule_flip_scope};
    let mut r = kids_rule();

    // Pass rule: cut when its window closes; block rules when it opens.
    r.action = Action::Pass;
    assert!(!schedule_flip_cuts(&r, true));
    assert!(schedule_flip_cuts(&r, false));
    for a in [Action::Block, Action::BlockDrop, Action::BlockReturn] {
        r.action = a;
        assert!(schedule_flip_cuts(&r, true));
        assert!(!schedule_flip_cuts(&r, false));
    }

    assert!(schedule_flip_scope(&r).is_ok());
    // Inverted addresses: `! 10/8` would otherwise cut the traffic it spares.
    let mut inv = r.clone();
    inv.src_invert = true;
    assert!(schedule_flip_scope(&inv).is_err());
    // any -> any, including explicit /0, would flush every state.
    let mut all = r.clone();
    all.rule_match.src_addr = Address::Any;
    assert!(schedule_flip_scope(&all).is_err());
    all.rule_match.src_addr = Address::parse("0.0.0.0/0").unwrap();
    assert!(schedule_flip_scope(&all).is_err());
    all.rule_match.dst_addr = Address::parse("::/0").unwrap();
    assert!(schedule_flip_scope(&all).is_err());
    // Tables can't be matched here.
    let mut tbl = r.clone();
    tbl.rule_match.src_addr = Address::Table("kids".into());
    assert!(schedule_flip_scope(&tbl).is_err());
}

#[tokio::test]
async fn test_schedule_flip_skips_unsafe_rules_without_killing() {
    let db = Database::new_in_memory().await.unwrap();
    let mock = Arc::new(aifw_pf::PfMock::new());
    let pf: Arc<dyn PfBackend> = mock.clone();
    let engine = RuleEngine::new(db.pool().clone(), pf);
    mock.inject_states(vec![
        pf_state(1, "tcp", "10.0.0.5", 1, "1.1.1.1", 443, None),
        pf_state(2, "tcp", "8.8.8.8", 1, "1.1.1.1", 443, None),
    ])
    .await;
    let mut inv = kids_rule();
    inv.rule_match.src_addr = Address::parse("10.0.0.0/8").unwrap();
    inv.src_invert = true;
    assert_eq!(
        engine.cut_connections_for_schedule_flip(&inv, true).await,
        0
    );
    let mut all = kids_rule();
    all.rule_match.src_addr = Address::parse("0.0.0.0/0").unwrap();
    assert_eq!(
        engine.cut_connections_for_schedule_flip(&all, true).await,
        0
    );
    assert_eq!(mock.get_states().await.unwrap().len(), 2);
}

#[tokio::test]
async fn test_schedule_window_state_persists() {
    let db = Database::new_in_memory().await.unwrap();
    let pf: Arc<dyn PfBackend> = Arc::new(aifw_pf::PfMock::new());
    let engine = RuleEngine::new(db.pool().clone(), pf);
    let (a, b) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    engine
        .save_schedule_window_state(&[(a, true), (b, false)])
        .await
        .unwrap();
    let got = engine.load_schedule_window_state().await.unwrap();
    assert_eq!(got.get(&a), Some(&true));
    assert_eq!(got.get(&b), Some(&false));
    // Replaced wholesale, not merged.
    engine
        .save_schedule_window_state(&[(b, true)])
        .await
        .unwrap();
    let got = engine.load_schedule_window_state().await.unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got.get(&b), Some(&true));
}

#[tokio::test]
async fn test_reorder_keeps_priority_numbers_when_unambiguous() {
    let db = Database::new_in_memory().await.unwrap();
    let pf: Arc<dyn PfBackend> = Arc::new(aifw_pf::PfMock::new());
    let engine = RuleEngine::new(db.pool().clone(), pf);
    let mut ids = Vec::new();
    for (p, label) in [(10, "a"), (20, "b"), (30, "c")] {
        let mut r = make_test_rule();
        r.priority = p;
        r.label = Some(label.into());
        ids.push(engine.add(r).await.unwrap().id);
    }
    engine.reorder(&[ids[2], ids[0]]).await.unwrap();
    let got: Vec<(String, i32)> = engine
        .list()
        .await
        .unwrap()
        .into_iter()
        .map(|r| (r.label.unwrap(), r.priority))
        .collect();
    assert_eq!(
        got,
        vec![("c".into(), 10), ("b".into(), 20), ("a".into(), 30)],
        "gapped priorities are kept, just swapped"
    );
}

#[tokio::test]
async fn test_dangling_schedule_refs_cleared_on_startup() {
    let db = Database::new_in_memory().await.unwrap();
    let pf: Arc<dyn PfBackend> = Arc::new(aifw_pf::PfMock::new());
    let engine = RuleEngine::new(db.pool().clone(), pf);
    let r = engine.add(make_test_rule()).await.unwrap();
    sqlx::query("UPDATE rules SET schedule_id = 'gone' WHERE id = ?1")
        .bind(r.id.to_string())
        .execute(db.pool())
        .await
        .unwrap();
    db.migrate().await.unwrap(); // what every start runs
    assert_eq!(engine.get(r.id).await.unwrap().schedule_id, None);
}

#[tokio::test]
async fn test_scheduled_rule_windows_reports_each_scheduled_rule() {
    let db = Database::new_in_memory().await.unwrap();
    let pf: Arc<dyn PfBackend> = Arc::new(aifw_pf::PfMock::new());
    let engine = RuleEngine::new(db.pool().clone(), pf);
    sqlx::query(
        "INSERT INTO schedules (id, name, time_ranges, days_of_week, enabled, created_at) \
         VALUES ('kids', 'Kids', '21:30-10:00', 'sun,mon,tue,wed,thu', 1, '2026-01-01T00:00:00Z')",
    )
    .execute(db.pool())
    .await
    .unwrap();
    let mut scheduled = make_test_rule();
    scheduled.schedule_id = Some("kids".into());
    let scheduled = engine.add(scheduled).await.unwrap();
    engine.add(make_test_rule()).await.unwrap(); // unscheduled: not reported

    let at = |d: u32, h: u32, m: u32| {
        chrono::NaiveDate::from_ymd_opt(2026, 12, d)
            .unwrap()
            .and_hms_opt(h, m, 0)
            .unwrap()
    };
    // Wed 2 Dec 09:31 — inside Tue-night window (Tue listed).
    let w = engine.scheduled_rule_windows(at(2, 9, 31)).await.unwrap();
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].0.id, scheduled.id);
    assert!(w[0].1);
    // Wed 14:31 — outside.
    assert!(!engine.scheduled_rule_windows(at(2, 14, 31)).await.unwrap()[0].1);
    // Fri 4 Dec 09:00 — Thursday night's window still running.
    assert!(engine.scheduled_rule_windows(at(4, 9, 0)).await.unwrap()[0].1);
    // Sat 5 Dec 09:00 — Friday night not listed.
    assert!(!engine.scheduled_rule_windows(at(5, 9, 0)).await.unwrap()[0].1);
}

#[tokio::test]
async fn test_engine_gateway_route_to() {
    // Rules referencing a healthy gateway compile route-to; down or
    // dangling gateway references fall back to default routing (#540).
    let db = Database::new_in_memory().await.unwrap();
    let mock = Arc::new(aifw_pf::PfMock::new());
    let pf: Arc<dyn PfBackend> = mock.clone();
    mock.set_fib_count(4).await;
    let inst = crate::multiwan::InstanceEngine::new(db.pool().clone(), mock.clone());
    inst.migrate().await.unwrap();
    let gw_engine = crate::multiwan::GatewayEngine::new(db.pool().clone());
    gw_engine.migrate().await.unwrap();
    let engine = RuleEngine::new(db.pool().clone(), pf);

    let insert_gw = |id: &str, name: &str, state: &str| {
        let q = sqlx::query(
            "INSERT INTO multiwan_gateways \
             (id, name, instance_id, interface, next_hop, state, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
        )
        .bind(id.to_string())
        .bind(name.to_string())
        .bind(aifw_common::DEFAULT_INSTANCE_ID.to_string())
        .bind("igb1")
        .bind("203.0.113.1")
        .bind(state.to_string())
        .bind("2026-01-01T00:00:00Z");
        let pool = db.pool().clone();
        async move { q.execute(&pool).await.unwrap() }
    };
    let up_id = uuid::Uuid::new_v4().to_string();
    let down_id = uuid::Uuid::new_v4().to_string();
    insert_gw(&up_id, "wan-up", "up").await;
    insert_gw(&down_id, "wan-down", "down").await;

    let mk = |label: &str, gw: Option<String>| {
        let mut r = Rule::new(
            Action::Pass,
            Direction::In,
            Protocol::Tcp,
            RuleMatch {
                src_addr: Address::Any,
                src_port: None,
                dst_addr: Address::Any,
                dst_port: Some(PortRange { start: 80, end: 80 }),
            },
        );
        r.label = Some(label.to_string());
        r.gateway = gw;
        r
    };
    engine.add(mk("routed", Some(up_id.clone()))).await.unwrap();
    engine
        .add(mk("gw-down", Some(down_id.clone())))
        .await
        .unwrap();
    engine
        .add(mk("gw-dangling", Some(uuid::Uuid::new_v4().to_string())))
        .await
        .unwrap();

    engine.apply_rules().await.unwrap();
    let pf_rules = mock.get_rules("aifw").await.unwrap();
    let find = |label: &str| {
        pf_rules
            .iter()
            .find(|r| r.contains(&format!("\"{label}\"")))
            .unwrap_or_else(|| panic!("rule {label} missing"))
    };
    assert!(find("routed").contains("route-to (igb1 203.0.113.1)"));
    assert!(!find("gw-down").contains("route-to"));
    assert!(!find("gw-dangling").contains("route-to"));

    // Round-trip: the gateway reference survives persistence
    let rules = engine.list().await.unwrap();
    let routed = rules
        .iter()
        .find(|r| r.label.as_deref() == Some("routed"))
        .unwrap();
    assert_eq!(routed.gateway.as_deref(), Some(up_id.as_str()));
}

#[tokio::test]
async fn test_engine_flush_rules() {
    let db = Database::new_in_memory().await.unwrap();
    let mock = Arc::new(aifw_pf::PfMock::new());
    let pf: Arc<dyn PfBackend> = mock.clone();
    let engine = RuleEngine::new(db.pool().clone(), pf);

    engine.add(make_test_rule()).await.unwrap();
    engine.apply_rules().await.unwrap();

    let before = mock.get_rules("aifw").await.unwrap();
    assert_eq!(before.len(), 1);

    engine.flush_rules().await.unwrap();
    let after = mock.get_rules("aifw").await.unwrap();
    assert!(after.is_empty());
}

#[tokio::test]
async fn test_db_roundtrip() {
    let db = Database::new_in_memory().await.unwrap();

    let rule = make_test_rule();
    let id = rule.id;
    db.insert_rule(&rule).await.unwrap();

    let fetched = db.get_rule(id).await.unwrap().unwrap();
    assert_eq!(fetched.id, id);
    assert_eq!(fetched.action, Action::Block);
    assert_eq!(fetched.direction, Direction::In);
    assert_eq!(fetched.protocol, Protocol::Tcp);
    assert_eq!(fetched.rule_match.dst_port.as_ref().unwrap().start, 22);
}

#[tokio::test]
async fn test_db_list_ordering() {
    let db = Database::new_in_memory().await.unwrap();

    let mut r1 = make_test_rule();
    r1.priority = 200;
    let mut r2 = make_test_rule();
    r2.priority = 50;
    let mut r3 = make_test_rule();
    r3.priority = 100;

    db.insert_rule(&r1).await.unwrap();
    db.insert_rule(&r2).await.unwrap();
    db.insert_rule(&r3).await.unwrap();

    let rules = db.list_rules().await.unwrap();
    assert_eq!(rules[0].priority, 50);
    assert_eq!(rules[1].priority, 100);
    assert_eq!(rules[2].priority, 200);
}

#[tokio::test]
async fn test_db_state_options_roundtrip() {
    let db = Database::new_in_memory().await.unwrap();

    let mut rule = make_test_rule();
    rule.state_options = StateOptions {
        tracking: StateTracking::ModulateState,
        policy: Some(StatePolicy::IfBound),
        adaptive_timeouts: Some(AdaptiveTimeouts {
            start: 5000,
            end: 10000,
        }),
        timeout_tcp: Some(3600),
        timeout_udp: Some(60),
        timeout_icmp: None,
    };
    let id = rule.id;
    db.insert_rule(&rule).await.unwrap();

    let fetched = db.get_rule(id).await.unwrap().unwrap();
    assert_eq!(fetched.state_options.tracking, StateTracking::ModulateState);
    assert_eq!(fetched.state_options.policy, Some(StatePolicy::IfBound));
    let adaptive = fetched.state_options.adaptive_timeouts.unwrap();
    assert_eq!(adaptive.start, 5000);
    assert_eq!(adaptive.end, 10000);
    assert_eq!(fetched.state_options.timeout_tcp, Some(3600));
    assert_eq!(fetched.state_options.timeout_udp, Some(60));
    assert_eq!(fetched.state_options.timeout_icmp, None);
}

#[tokio::test]
async fn test_audit_trail() {
    let db = Database::new_in_memory().await.unwrap();
    let pf: Arc<dyn PfBackend> = Arc::new(aifw_pf::PfMock::new());
    let engine = RuleEngine::new(db.pool().clone(), pf);

    let rule = make_test_rule();
    let id = rule.id;
    engine.add(rule).await.unwrap();
    engine.delete(id).await.unwrap();

    let entries = engine.audit().list(10).await.unwrap();
    assert_eq!(entries.len(), 2);
    // Most recent first
    assert_eq!(entries[0].action, crate::audit::AuditAction::RuleRemoved);
    assert_eq!(entries[1].action, crate::audit::AuditAction::RuleAdded);
}

#[tokio::test]
async fn test_audit_for_apply_and_flush() {
    let db = Database::new_in_memory().await.unwrap();
    let mock = Arc::new(aifw_pf::PfMock::new());
    let pf: Arc<dyn PfBackend> = mock.clone();
    let engine = RuleEngine::new(db.pool().clone(), pf);

    engine.add(make_test_rule()).await.unwrap();
    engine.apply_rules().await.unwrap();
    engine.flush_rules().await.unwrap();

    let entries = engine.audit().list(10).await.unwrap();
    assert_eq!(entries.len(), 3); // add + apply + flush
    assert_eq!(entries[0].action, crate::audit::AuditAction::RulesFlushed);
    assert_eq!(entries[1].action, crate::audit::AuditAction::RulesApplied);
}
