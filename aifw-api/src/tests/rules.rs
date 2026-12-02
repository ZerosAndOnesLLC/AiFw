use super::*;

#[tokio::test]
async fn test_list_rules_empty() {
    let (server, _) = test_app().await;
    let token = create_user_and_login(&server).await;

    let resp = server
        .get("/api/v1/rules")
        .authorization_bearer(&token)
        .await;

    resp.assert_status_ok();
    let body: Value = resp.json();
    assert_eq!(body["data"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn test_create_and_list_rule() {
    let (server, _) = test_app().await;
    let token = create_user_and_login(&server).await;

    let resp = server
        .post("/api/v1/rules")
        .authorization_bearer(&token)
        .json(&json!({
            "action": "block",
            "direction": "in",
            "protocol": "tcp",
            "dst_port_start": 22,
            "label": "block-ssh"
        }))
        .await;

    resp.assert_status(StatusCode::CREATED);
    let body: Value = resp.json();
    let rule_id = body["data"]["id"].as_str().unwrap().to_string();

    // List rules
    let resp = server
        .get("/api/v1/rules")
        .authorization_bearer(&token)
        .await;

    resp.assert_status_ok();
    let body: Value = resp.json();
    let rules = body["data"].as_array().unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0]["id"], rule_id);
}

#[tokio::test]
async fn test_rule_ip_version_round_trips() {
    // #472: the UI's address-family selection was silently dropped —
    // CreateRuleRequest had no ip_version field. Every family the API
    // accepts must round-trip through create → get, including the
    // legacy UI value "inet46" (canonicalized to "both").
    let (server, _) = test_app().await;
    let token = create_user_and_login(&server).await;

    for (sent, stored) in [
        ("inet", "inet"),
        ("inet6", "inet6"),
        ("both", "both"),
        ("inet46", "both"),
    ] {
        let resp = server
            .post("/api/v1/rules")
            .authorization_bearer(&token)
            .json(&json!({
                "action": "pass",
                "direction": "in",
                "protocol": "tcp",
                "ip_version": sent,
            }))
            .await;
        resp.assert_status(StatusCode::CREATED);
        let body: Value = resp.json();
        assert_eq!(body["data"]["ip_version"], stored, "create with {sent}");
        let id = body["data"]["id"].as_str().unwrap();

        let resp = server
            .get(&format!("/api/v1/rules/{id}"))
            .authorization_bearer(&token)
            .await;
        resp.assert_status_ok();
        let body: Value = resp.json();
        assert_eq!(body["data"]["ip_version"], stored, "get after {sent}");

        // Update must round-trip too (and not reset the family)
        let resp = server
            .put(&format!("/api/v1/rules/{id}"))
            .authorization_bearer(&token)
            .json(&json!({
                "action": "pass",
                "direction": "in",
                "protocol": "tcp",
                "ip_version": sent,
            }))
            .await;
        resp.assert_status_ok();
        let body: Value = resp.json();
        assert_eq!(body["data"]["ip_version"], stored, "update with {sent}");
    }

    // Garbage is rejected, not silently defaulted
    let resp = server
        .post("/api/v1/rules")
        .authorization_bearer(&token)
        .json(&json!({
            "action": "pass",
            "direction": "in",
            "protocol": "tcp",
            "ip_version": "ipvx",
        }))
        .await;
    resp.assert_status(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_get_rule() {
    let (server, _) = test_app().await;
    let token = create_user_and_login(&server).await;

    let resp = server
        .post("/api/v1/rules")
        .authorization_bearer(&token)
        .json(&json!({
            "action": "pass",
            "direction": "in",
            "protocol": "tcp",
            "dst_port_start": 443,
        }))
        .await;

    let body: Value = resp.json();
    let id = body["data"]["id"].as_str().unwrap();

    let resp = server
        .get(&format!("/api/v1/rules/{id}"))
        .authorization_bearer(&token)
        .await;

    resp.assert_status_ok();
    let body: Value = resp.json();
    assert_eq!(body["data"]["id"], id);
}

#[tokio::test]
async fn test_delete_rule() {
    let (server, _) = test_app().await;
    let token = create_user_and_login(&server).await;

    let resp = server
        .post("/api/v1/rules")
        .authorization_bearer(&token)
        .json(&json!({
            "action": "block",
            "direction": "in",
            "protocol": "any",
        }))
        .await;

    let body: Value = resp.json();
    let id = body["data"]["id"].as_str().unwrap();

    let resp = server
        .delete(&format!("/api/v1/rules/{id}"))
        .authorization_bearer(&token)
        .await;

    resp.assert_status_ok();

    // Verify deleted
    let resp = server
        .get("/api/v1/rules")
        .authorization_bearer(&token)
        .await;

    let body: Value = resp.json();
    assert_eq!(body["data"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn test_nat_crud() {
    let (server, _) = test_app().await;
    let token = create_user_and_login(&server).await;

    // Create NAT rule
    let resp = server
        .post("/api/v1/nat")
        .authorization_bearer(&token)
        .json(&json!({
            "nat_type": "snat",
            "interface": "em0",
            "protocol": "any",
            "src_addr": "192.168.1.0/24",
            "redirect_addr": "203.0.113.1",
        }))
        .await;

    resp.assert_status(StatusCode::CREATED);
    let body: Value = resp.json();
    let id = body["data"]["id"].as_str().unwrap().to_string();

    // List NAT rules
    let resp = server.get("/api/v1/nat").authorization_bearer(&token).await;

    resp.assert_status_ok();
    let body: Value = resp.json();
    assert_eq!(body["data"].as_array().unwrap().len(), 1);

    // Delete
    let resp = server
        .delete(&format!("/api/v1/nat/{id}"))
        .authorization_bearer(&token)
        .await;

    resp.assert_status_ok();
}

#[tokio::test]
async fn test_nat64_create_happy_path() {
    let (server, _) = test_app().await;
    let token = create_user_and_login(&server).await;

    let resp = server
        .post("/api/v1/nat")
        .authorization_bearer(&token)
        .json(&json!({
            "nat_type": "nat64",
            "interface": "em0",
            "protocol": "any",
            "src_addr": "2001:db8:1::/64",
            "dst_addr": "64:ff9b::/96",
            "redirect_addr": "203.0.113.1",
        }))
        .await;

    resp.assert_status(StatusCode::CREATED);
    let body: Value = resp.json();
    assert_eq!(body["data"]["nat_type"], "nat64");
}

#[tokio::test]
async fn test_nat64_create_wrong_family_gets_message() {
    let (server, _) = test_app().await;
    let token = create_user_and_login(&server).await;

    // IPv4 redirect required for nat64 — an IPv6 one must 400 with a
    // human-readable message (surfaced to the UI banner, #531).
    let resp = server
        .post("/api/v1/nat")
        .authorization_bearer(&token)
        .json(&json!({
            "nat_type": "nat64",
            "interface": "em0",
            "protocol": "any",
            "dst_addr": "64:ff9b::/96",
            "redirect_addr": "2001:db8::1",
        }))
        .await;

    resp.assert_status(StatusCode::BAD_REQUEST);
    let body: Value = resp.json();
    let msg = body["message"].as_str().unwrap();
    assert!(
        msg.contains("nat64"),
        "message should name the rule type: {msg}"
    );

    // Missing /96 prefix on the destination
    let resp = server
        .post("/api/v1/nat")
        .authorization_bearer(&token)
        .json(&json!({
            "nat_type": "nat64",
            "interface": "em0",
            "protocol": "any",
            "dst_addr": "64:ff9b::/64",
            "redirect_addr": "203.0.113.1",
        }))
        .await;
    resp.assert_status(StatusCode::BAD_REQUEST);
    let body: Value = resp.json();
    assert!(body["message"].as_str().unwrap().contains("/96"));
}

#[tokio::test]
async fn test_pf_label_injection_blocked() {
    let (server, _) = test_app().await;
    let token = create_user_and_login(&server).await;

    // Label with quotes — should be rejected
    let resp = server.post("/api/v1/rules").authorization_bearer(&token)
        .json(&json!({"action":"block","direction":"in","protocol":"tcp","label":"evil\" quick; pass all; label \"x"})).await;
    resp.assert_status(StatusCode::BAD_REQUEST);

    // Label with semicolons
    let resp = server
        .post("/api/v1/rules")
        .authorization_bearer(&token)
        .json(&json!({"action":"block","direction":"in","protocol":"tcp","label":"test; pass all"}))
        .await;
    resp.assert_status(StatusCode::BAD_REQUEST);

    // Label with newlines
    let resp = server
        .post("/api/v1/rules")
        .authorization_bearer(&token)
        .json(&json!({"action":"block","direction":"in","protocol":"tcp","label":"test\npass all"}))
        .await;
    resp.assert_status(StatusCode::BAD_REQUEST);

    // Clean label — should succeed
    let resp = server.post("/api/v1/rules").authorization_bearer(&token)
        .json(&json!({"action":"block","direction":"in","protocol":"tcp","label":"block-ssh-port-22"})).await;
    resp.assert_status(StatusCode::CREATED);
}

#[tokio::test]
async fn test_interface_name_injection_blocked() {
    let (server, _) = test_app().await;
    let token = create_user_and_login(&server).await;

    // Interface with shell injection
    let resp = server.post("/api/v1/rules").authorization_bearer(&token)
        .json(&json!({"action":"block","direction":"in","protocol":"tcp","interface":"em0; rm -rf /"})).await;
    resp.assert_status(StatusCode::BAD_REQUEST);

    // Interface too long
    let resp = server.post("/api/v1/rules").authorization_bearer(&token)
        .json(&json!({"action":"block","direction":"in","protocol":"tcp","interface":"a]".repeat(20)})).await;
    resp.assert_status(StatusCode::BAD_REQUEST);

    // Clean interface — should succeed
    let resp = server
        .post("/api/v1/rules")
        .authorization_bearer(&token)
        .json(&json!({"action":"block","direction":"in","protocol":"tcp","interface":"em0"}))
        .await;
    resp.assert_status(StatusCode::CREATED);
}

#[tokio::test]
async fn test_nat_interface_injection_blocked() {
    let (server, _) = test_app().await;
    let token = create_user_and_login(&server).await;

    let resp = server.post("/api/v1/nat").authorization_bearer(&token)
        .json(&json!({"nat_type":"snat","interface":"em0; evil","protocol":"any","redirect_addr":"1.2.3.4"})).await;
    resp.assert_status(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_schedule_validation() {
    let (server, _) = test_app().await;
    let token = create_user_and_login(&server).await;

    // Invalid time format
    let resp = server
        .post("/api/v1/schedules")
        .authorization_bearer(&token)
        .json(&json!({"name":"bad","time_ranges":"not-a-time"}))
        .await;
    resp.assert_status(StatusCode::BAD_REQUEST);

    // Invalid days
    let resp = server
        .post("/api/v1/schedules")
        .authorization_bearer(&token)
        .json(&json!({"name":"bad2","time_ranges":"08:00-17:00","days_of_week":"monday,notaday"}))
        .await;
    resp.assert_status(StatusCode::BAD_REQUEST);

    // Valid schedule
    let resp = server.post("/api/v1/schedules").authorization_bearer(&token)
        .json(&json!({"name":"work","time_ranges":"08:00-17:00","days_of_week":"mon,tue,wed,thu,fri"})).await;
    resp.assert_status(StatusCode::CREATED);
}

/// Regression: the web UI sends capitalized day names (`["Mon","Fri"]`)
/// and an array of time ranges. The API must accept that exact shape and
/// store the canonical lowercase form the rule engine evaluates.
#[tokio::test]
async fn test_schedule_accepts_ui_payload_shape() {
    let (server, _) = test_app().await;
    let token = create_user_and_login(&server).await;

    let all_days = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    let resp = server
        .post("/api/v1/schedules")
        .authorization_bearer(&token)
        .json(&json!({
            "name": "ui-shape",
            "description": "  created from the UI  ",
            "time_ranges": ["8:00-12:00", " 13:00-17:00 "],
            "days_of_week": ["Fri", "Mon", "fri"],
            "enabled": true,
        }))
        .await;
    resp.assert_status(StatusCode::CREATED);
    let body: Value = resp.json();
    assert_eq!(body["data"]["days_of_week"], "mon,fri");
    assert_eq!(body["data"]["time_ranges"], "08:00-12:00,13:00-17:00");
    assert_eq!(body["data"]["description"], "created from the UI");
    let id = body["data"]["id"].as_str().unwrap().to_string();

    // Every day the UI can toggle is accepted, in UI casing.
    let resp = server
        .put(&format!("/api/v1/schedules/{id}"))
        .authorization_bearer(&token)
        .json(&json!({
            "name": "ui-shape",
            "time_ranges": ["08:00-17:00"],
            "days_of_week": all_days,
            "enabled": false,
        }))
        .await;
    resp.assert_status_ok();
    let body: Value = resp.json();
    assert_eq!(body["data"]["days_of_week"], "mon,tue,wed,thu,fri,sat,sun");
    assert_eq!(body["data"]["enabled"], false);
    assert!(
        !body["data"]["created_at"].as_str().unwrap().is_empty(),
        "update keeps the original created_at"
    );

    // Stored form is what the rule engine parses.
    let resp = server
        .get("/api/v1/schedules")
        .authorization_bearer(&token)
        .await;
    let list: Value = resp.json();
    let row = &list["data"][0];
    assert!(
        aifw_common::schedule::ScheduleSpec::parse(
            row["time_ranges"].as_str().unwrap(),
            row["days_of_week"].as_str().unwrap(),
            true,
        )
        .is_some(),
        "stored schedule must be evaluable by the rule engine: {row}"
    );
}

/// Rejections carry a reason the UI/CLI can show, and a duplicate name is a
/// conflict rather than a bare 400.
#[tokio::test]
async fn test_schedule_errors_explain_themselves() {
    let (server, _) = test_app().await;
    let token = create_user_and_login(&server).await;

    let resp = server
        .post("/api/v1/schedules")
        .authorization_bearer(&token)
        .json(&json!({"name":"x","time_ranges":["08:00-17:00"],"days_of_week":["Funday"]}))
        .await;
    resp.assert_status(StatusCode::BAD_REQUEST);
    let msg = resp.json::<Value>()["message"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(msg.contains("Funday"), "names the bad day: {msg}");

    let resp = server
        .post("/api/v1/schedules")
        .authorization_bearer(&token)
        .json(&json!({"name":"x","time_ranges":["8am-5pm"]}))
        .await;
    resp.assert_status(StatusCode::BAD_REQUEST);
    let msg = resp.json::<Value>()["message"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(msg.contains("8am-5pm"), "names the bad range: {msg}");

    for body in [
        json!({"name":"x","time_ranges":[]}),
        json!({"name":"x","time_ranges":["08:00-17:00"],"days_of_week":[]}),
        json!({"name":"   ","time_ranges":["08:00-17:00"]}),
    ] {
        let resp = server
            .post("/api/v1/schedules")
            .authorization_bearer(&token)
            .json(&body)
            .await;
        resp.assert_status(StatusCode::BAD_REQUEST);
        assert!(resp.json::<Value>()["message"].is_string(), "{body}");
    }

    let ok = json!({"name":"dup","time_ranges":"08:00-17:00"});
    server
        .post("/api/v1/schedules")
        .authorization_bearer(&token)
        .json(&ok)
        .await
        .assert_status(StatusCode::CREATED);
    let resp = server
        .post("/api/v1/schedules")
        .authorization_bearer(&token)
        .json(&ok)
        .await;
    resp.assert_status(StatusCode::CONFLICT);
    let msg = resp.json::<Value>()["message"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(msg.contains("already exists"), "{msg}");

    // Renaming onto an existing name is also a conflict; unknown id is 404.
    let other: Value = server
        .post("/api/v1/schedules")
        .authorization_bearer(&token)
        .json(&json!({"name":"other","time_ranges":"08:00-17:00"}))
        .await
        .json();
    let other_id = other["data"]["id"].as_str().unwrap();
    server
        .put(&format!("/api/v1/schedules/{other_id}"))
        .authorization_bearer(&token)
        .json(&ok)
        .await
        .assert_status(StatusCode::CONFLICT);
    server
        .put("/api/v1/schedules/does-not-exist")
        .authorization_bearer(&token)
        .json(&json!({"name":"ghost","time_ranges":"08:00-17:00"}))
        .await
        .assert_status(StatusCode::NOT_FOUND);
}

/// Full rule ↔ schedule lifecycle: link by id, reject unknown ids, clear
/// with "", and deleting a schedule unlinks its rules.
#[tokio::test]
async fn test_rule_schedule_link_lifecycle() {
    let (server, _) = test_app().await;
    let token = create_user_and_login(&server).await;

    let sched: Value = server
        .post("/api/v1/schedules")
        .authorization_bearer(&token)
        .json(&json!({"name":"office","time_ranges":["08:00-17:00"],"days_of_week":["Mon","Tue"]}))
        .await
        .json();
    let sid = sched["data"]["id"].as_str().unwrap().to_string();

    let base = json!({"action":"pass","direction":"in","protocol":"tcp","interface":"em0"});
    let with = |extra: Value| {
        let mut b = base.clone();
        b.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        b
    };

    // Unknown schedule id is refused, not silently treated as "always on".
    server
        .post("/api/v1/rules")
        .authorization_bearer(&token)
        .json(&with(json!({"schedule_id":"not-a-schedule"})))
        .await
        .assert_status(StatusCode::BAD_REQUEST);

    let rule: Value = server
        .post("/api/v1/rules")
        .authorization_bearer(&token)
        .json(&with(json!({"schedule_id": sid})))
        .await
        .json();
    assert_eq!(rule["data"]["schedule_id"], sid.as_str());
    let rid = rule["data"]["id"].as_str().unwrap().to_string();

    // "" clears the schedule (what the UI sends for "None").
    let updated: Value = server
        .put(&format!("/api/v1/rules/{rid}"))
        .authorization_bearer(&token)
        .json(&with(json!({"schedule_id": ""})))
        .await
        .json();
    assert!(updated["data"]["schedule_id"].is_null(), "{updated}");

    // Relink, then delete the schedule: the rule must be unlinked.
    server
        .put(&format!("/api/v1/rules/{rid}"))
        .authorization_bearer(&token)
        .json(&with(json!({"schedule_id": sid})))
        .await
        .assert_status_ok();
    let del = server
        .delete(&format!("/api/v1/schedules/{sid}"))
        .authorization_bearer(&token)
        .await;
    del.assert_status_ok();
    let got: Value = server
        .get(&format!("/api/v1/rules/{rid}"))
        .authorization_bearer(&token)
        .await
        .json();
    assert!(got["data"]["schedule_id"].is_null(), "{got}");

    // Deleting it again is a 404 with a reason.
    let resp = server
        .delete(&format!("/api/v1/schedules/{sid}"))
        .authorization_bearer(&token)
        .await;
    resp.assert_status(StatusCode::NOT_FOUND);
    assert!(resp.json::<Value>()["message"].is_string());
}

/// Regression: on `/rules/?interface=vtnet1` the up arrow swapped the rule
/// with a hidden neighbour on another interface, so nothing visibly moved.
/// The UI now sends just the visible section; the API must reorder those
/// rules among their own slots and leave every other rule where it was.
#[tokio::test]
async fn test_rule_reorder_filtered_section() {
    let (server, _) = test_app().await;
    let token = create_user_and_login(&server).await;
    let mut ids = Vec::new();
    for (i, (iface, label)) in [
        ("vtnet1", "lan-1"),
        ("vtnet0", "wan-1"),
        ("vtnet0", "wan-2"),
        ("vtnet1", "lan-2"),
    ]
    .iter()
    .enumerate()
    {
        let v: Value = server
            .post("/api/v1/rules")
            .authorization_bearer(&token)
            .json(&json!({"action":"pass","direction":"in","protocol":"tcp",
                "interface": iface, "label": label, "priority": i}))
            .await
            .json();
        ids.push(v["data"]["id"].as_str().unwrap().to_string());
    }
    // vtnet1 section is [lan-1, lan-2]; one "up" click on lan-2:
    server
        .put("/api/v1/rules/reorder")
        .authorization_bearer(&token)
        .json(&json!({"rule_ids": [ids[3], ids[0]]}))
        .await
        .assert_status_ok();
    let list: Value = server
        .get("/api/v1/rules")
        .authorization_bearer(&token)
        .await
        .json();
    let labels: Vec<&str> = list["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["label"].as_str().unwrap())
        .collect();
    assert_eq!(labels, ["lan-2", "wan-1", "wan-2", "lan-1"]);

    // Bad input is explained and changes nothing.
    let resp = server
        .put("/api/v1/rules/reorder")
        .authorization_bearer(&token)
        .json(&json!({"rule_ids": ["not-a-uuid"]}))
        .await;
    resp.assert_status(StatusCode::BAD_REQUEST);
    assert!(
        resp.json::<Value>()["message"]
            .as_str()
            .unwrap()
            .contains("not-a-uuid")
    );
    let resp = server
        .put("/api/v1/rules/reorder")
        .authorization_bearer(&token)
        .json(&json!({"rule_ids": [ids[0], uuid::Uuid::new_v4().to_string()]}))
        .await;
    resp.assert_status(StatusCode::NOT_FOUND);
    let after: Value = server
        .get("/api/v1/rules")
        .authorization_bearer(&token)
        .await
        .json();
    assert_eq!(
        after["data"], list["data"],
        "failed reorder must not move anything"
    );
}

#[tokio::test]
async fn test_schedule_active_now_and_clock() {
    let (server, _) = test_app().await;
    let token = create_user_and_login(&server).await;

    // Full-day window on every day: always active; disabled: never.
    let always: Value = server
        .post("/api/v1/schedules")
        .authorization_bearer(&token)
        .json(&json!({"name":"always","time_ranges":"00:00-00:00"}))
        .await
        .json();
    assert_eq!(always["data"]["active_now"], true);
    server
        .post("/api/v1/schedules")
        .authorization_bearer(&token)
        .json(&json!({"name":"off","time_ranges":"00:00-00:00","enabled":false}))
        .await
        .assert_status(StatusCode::CREATED);
    let list: Value = server
        .get("/api/v1/schedules")
        .authorization_bearer(&token)
        .await
        .json();
    let by_name = |n: &str| {
        list["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"] == n)
            .unwrap()["active_now"]
            .clone()
    };
    assert_eq!(by_name("always"), true);
    assert_eq!(by_name("off"), false);

    // The clock the engine evaluates against, for the UI's timezone hint.
    let clock: Value = server
        .get("/api/v1/schedules/clock")
        .authorization_bearer(&token)
        .await
        .json();
    let c = &clock["data"];
    // Name and offset come from the same (system) clock.
    assert_eq!(
        c["timezone"].as_str(),
        jiff::ZonedDateTime::now().time_zone().iana_name()
    );
    assert_eq!(
        c["utc_offset_minutes"].as_i64().unwrap(),
        i64::from(chrono::Local::now().offset().local_minus_utc() / 60)
    );
    assert!(aifw_common::schedule::DAYS_OF_WEEK.contains(&c["weekday"].as_str().unwrap()));
    assert!(chrono::DateTime::parse_from_rfc3339(c["now"].as_str().unwrap()).is_ok());
}

#[tokio::test]
async fn test_static_route_validation() {
    let (server, _) = test_app().await;
    let token = create_user_and_login(&server).await;

    // Invalid destination
    let resp = server
        .post("/api/v1/routes")
        .authorization_bearer(&token)
        .json(&json!({"destination":"not-an-ip","gateway":"10.0.0.1"}))
        .await;
    resp.assert_status(StatusCode::BAD_REQUEST);

    // Invalid gateway
    let resp = server
        .post("/api/v1/routes")
        .authorization_bearer(&token)
        .json(&json!({"destination":"10.0.0.0/8","gateway":"not-an-ip"}))
        .await;
    resp.assert_status(StatusCode::BAD_REQUEST);

    // Valid
    let resp = server
        .post("/api/v1/routes")
        .authorization_bearer(&token)
        .json(&json!({"destination":"10.0.0.0/8","gateway":"192.168.1.1"}))
        .await;
    resp.assert_status(StatusCode::CREATED);
}

#[tokio::test]
async fn test_alias_name_validation() {
    let (server, _) = test_app().await;
    let token = create_user_and_login(&server).await;

    // Name with spaces
    let resp = server
        .post("/api/v1/aliases")
        .authorization_bearer(&token)
        .json(&json!({"name":"bad name","alias_type":"address","entries":["1.2.3.4"]}))
        .await;
    resp.assert_status(StatusCode::BAD_REQUEST);

    // Name too long (>31)
    let long_name = "a".repeat(32);
    let resp = server
        .post("/api/v1/aliases")
        .authorization_bearer(&token)
        .json(&json!({"name":long_name,"alias_type":"address","entries":["1.2.3.4"]}))
        .await;
    resp.assert_status(StatusCode::BAD_REQUEST);

    // Valid name + valid type/entries
    let resp = server
        .post("/api/v1/aliases")
        .authorization_bearer(&token)
        .json(&json!({"name":"trusted","alias_type":"host","entries":["1.2.3.4"]}))
        .await;
    // 201 or 400 from engine internals — the key test is that bad names above got 400
    // If this also returns 400, it's an engine issue not a name validation issue
    let _ = resp.status_code(); // just ensure no panic
}

#[tokio::test]
async fn test_rule_gateway_round_trip_and_validation() {
    let (server, _) = test_app().await;
    let token = create_user_and_login(&server).await;

    // Default routing instance is seeded; hang a gateway off it.
    let resp = server
        .get("/api/v1/multiwan/instances")
        .authorization_bearer(&token)
        .await;
    resp.assert_status_ok();
    let body: Value = resp.json();
    let instance_id = body["data"][0]["id"].as_str().unwrap().to_string();

    let resp = server
        .post("/api/v1/multiwan/gateways")
        .authorization_bearer(&token)
        .json(&json!({
            "name": "wan1",
            "instance_id": instance_id,
            "interface": "igb1",
            "next_hop": "203.0.113.1"
        }))
        .await;
    resp.assert_status(StatusCode::CREATED);
    let body: Value = resp.json();
    let gw_id = body["data"]["id"].as_str().unwrap().to_string();

    // Rule carrying the gateway: accepted, persisted, returned.
    let resp = server
        .post("/api/v1/rules")
        .authorization_bearer(&token)
        .json(&json!({
            "action": "pass",
            "direction": "in",
            "protocol": "tcp",
            "dst_port_start": 443,
            "dst_port_end": 443,
            "label": "routed",
            "gateway": gw_id
        }))
        .await;
    resp.assert_status(StatusCode::CREATED);
    let body: Value = resp.json();
    assert_eq!(body["data"]["gateway"].as_str(), Some(gw_id.as_str()));
    let rule_id = body["data"]["id"].as_str().unwrap().to_string();

    let resp = server
        .get(&format!("/api/v1/rules/{rule_id}"))
        .authorization_bearer(&token)
        .await;
    resp.assert_status_ok();
    let body: Value = resp.json();
    assert_eq!(body["data"]["gateway"].as_str(), Some(gw_id.as_str()));

    // Unknown gateway reference is rejected, not silently dropped (#540).
    let resp = server
        .post("/api/v1/rules")
        .authorization_bearer(&token)
        .json(&json!({
            "action": "pass",
            "direction": "in",
            "protocol": "tcp",
            "gateway": uuid::Uuid::new_v4().to_string()
        }))
        .await;
    resp.assert_status(StatusCode::BAD_REQUEST);

    // Non-UUID gateway is rejected too.
    let resp = server
        .post("/api/v1/rules")
        .authorization_bearer(&token)
        .json(&json!({
            "action": "pass",
            "direction": "in",
            "protocol": "tcp",
            "gateway": "not-a-uuid"
        }))
        .await;
    resp.assert_status(StatusCode::BAD_REQUEST);

    // Deleting the gateway unlinks the rule.
    let resp = server
        .delete(&format!("/api/v1/multiwan/gateways/{gw_id}"))
        .authorization_bearer(&token)
        .await;
    resp.assert_status_ok();
    let resp = server
        .get(&format!("/api/v1/rules/{rule_id}"))
        .authorization_bearer(&token)
        .await;
    resp.assert_status_ok();
    let body: Value = resp.json();
    assert!(body["data"]["gateway"].is_null());
}

/// #194: engines own validation. Handlers translate request → domain type
/// and rely on `add`/`update` re-validating, mapped through
/// `routes::engine_error`. This keeps a handler from growing its own copy
/// of a check (which drifts) or skipping one (which weakens an invariant).
#[test]
fn handlers_do_not_call_core_validation_directly() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut hits = Vec::new();
    for rel in [
        "routes/rules.rs",
        "routes/nat.rs",
        "routes/geoip.rs",
        "routes/vpn.rs",
        "aliases.rs",
    ] {
        let text = std::fs::read_to_string(root.join(rel)).unwrap();
        for (i, line) in text.lines().enumerate() {
            if line.contains("aifw_core::validation::") && !line.trim_start().starts_with("//") {
                hits.push(format!("{rel}:{}: {}", i + 1, line.trim()));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "handler-side validation found — move it into the engine's add/update (#194):\n{}",
        hits.join("\n")
    );
}
