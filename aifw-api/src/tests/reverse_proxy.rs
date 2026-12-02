//! TrafficCop 2.0 support: backend TLS profiles, write-time middleware
//! rules, the one-time 1.x compatibility migration, and config generation.

use super::*;
use crate::reverse_proxy_v2::{CompatReport, migrate_v2_compat};

const RP: &str = "/api/v1/reverse-proxy";

fn yaml(s: &str) -> serde_json::Value {
    serde_yaml_ng::from_str(s).expect("generated config is YAML")
}

#[tokio::test]
async fn servers_transport_crud_and_generation() {
    let (server, _) = test_app().await;
    let token = create_user_and_login(&server).await;

    // The Mattermost case: backend reached by IP, cert issued for its name.
    let created: Value = server
        .post(&format!("{RP}/servers-transports"))
        .authorization_bearer(&token)
        .json(&json!({"name":"mattermost-tls","config_json":
            json!({"serverName":"chat.byteme.sh"}).to_string()}))
        .await
        .json();
    let tid = created["id"].as_str().unwrap().to_string();
    server
        .post(&format!("{RP}/http/services"))
        .authorization_bearer(&token)
        .json(
            &json!({"name":"mattermost","service_type":"loadBalancer","config_json":
            json!({"servers":[{"url":"https://172.29.50.221:443"}],"passHostHeader":true,
                   "serversTransport":"mattermost-tls"}).to_string()}),
        )
        .await
        .assert_status_ok();

    // Validation: bad name, relative CA path, non-object, duplicate.
    for (body, status) in [
        (
            json!({"name":"bad name","config_json":"{}"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"name":"x","config_json":json!({"rootCAs":["ca.pem"]}).to_string()}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"name":"x","config_json":"[]"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"name":"mattermost-tls","config_json":"{}"}),
            StatusCode::CONFLICT,
        ),
    ] {
        let resp = server
            .post(&format!("{RP}/servers-transports"))
            .authorization_bearer(&token)
            .json(&body)
            .await;
        resp.assert_status(status);
        assert!(resp.json::<Value>()["message"].is_string(), "{body}");
    }

    // Rename keeps the service pointing at it.
    server
        .put(&format!("{RP}/servers-transports/{tid}"))
        .authorization_bearer(&token)
        .json(&json!({"name":"mm-tls","config_json":json!({"serverName":"chat.byteme.sh"}).to_string()}))
        .await
        .assert_status_ok();
    let services: Value = server
        .get(&format!("{RP}/http/services"))
        .authorization_bearer(&token)
        .await
        .json();
    let svc_cfg: Value =
        serde_json::from_str(services[0]["config_json"].as_str().unwrap()).unwrap();
    assert_eq!(svc_cfg["serversTransport"], "mm-tls");

    // In use: can't delete.
    let resp = server
        .delete(&format!("{RP}/servers-transports/{tid}"))
        .authorization_bearer(&token)
        .await;
    resp.assert_status(StatusCode::CONFLICT);
    assert!(
        resp.json::<Value>()["message"]
            .as_str()
            .unwrap()
            .contains("mattermost")
    );

    // Listed for readers.
    let list: Value = server
        .get(&format!("{RP}/servers-transports"))
        .authorization_bearer(&token)
        .await
        .json();
    assert_eq!(list.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn generator_emits_servers_transports() {
    let state = crate::create_app_state_in_memory(plain_auth_settings())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO tc_servers_transports (id, name, config_json, created_at) VALUES ('t1','mm-tls',?1,'now')",
    )
    .bind(json!({"serverName":"chat.byteme.sh","rootCAs":["/usr/local/etc/aifw/ca.pem"]}).to_string())
    .execute(&state.pool)
    .await
    .unwrap();
    let cfg = yaml(
        &crate::reverse_proxy::generate_trafficcop_config(&state.pool)
            .await
            .unwrap(),
    );
    assert_eq!(
        cfg["http"]["serversTransports"]["mm-tls"]["serverName"],
        "chat.byteme.sh"
    );
    assert_eq!(
        cfg["http"]["serversTransports"]["mm-tls"]["rootCAs"][0],
        "/usr/local/etc/aifw/ca.pem"
    );
}

/// A real MD5-crypt hash TrafficCop 2.0 accepts (from its own tests).
const APR1: &str = "$apr1$Xy12Ab34$CMRwyEbD4qD9acmonDTWw.";

#[tokio::test]
async fn middleware_save_rules_for_trafficcop_2() {
    let (server, _) = test_app().await;
    let token = create_user_and_login(&server).await;

    // buffering: rejected at load by 2.0, so refused on save when enabled…
    let resp = server
        .post(&format!("{RP}/http/middlewares"))
        .authorization_bearer(&token)
        .json(&json!({"name":"buf","middleware_type":"buffering","config_json":"{}"}))
        .await;
    resp.assert_status(StatusCode::BAD_REQUEST);
    assert!(
        resp.json::<Value>()["message"]
            .as_str()
            .unwrap()
            .contains("buffering")
    );
    // …but a disabled one (what the upgrade leaves) can still be saved.
    server
        .post(&format!("{RP}/http/middlewares"))
        .authorization_bearer(&token)
        .json(
            &json!({"name":"buf","middleware_type":"buffering","config_json":"{}","enabled":false}),
        )
        .await
        .assert_status_ok();

    // basicAuth: plaintext hashed on save, valid hashes kept, malformed refused.
    let created: Value = server
        .post(&format!("{RP}/http/middlewares"))
        .authorization_bearer(&token)
        .json(
            &json!({"name":"auth","middleware_type":"basicAuth","config_json":
            json!({"users":["alice:s3cret", format!("bob:{APR1}")]}).to_string()}),
        )
        .await
        .json();
    let cfg: Value = serde_json::from_str(created["config_json"].as_str().unwrap()).unwrap();
    let alice = cfg["users"][0].as_str().unwrap();
    assert!(bcrypt::verify("s3cret", alice.strip_prefix("alice:").unwrap()).unwrap());
    assert_eq!(cfg["users"][1], format!("bob:{APR1}"));
    let resp = server
        .post(&format!("{RP}/http/middlewares"))
        .authorization_bearer(&token)
        .json(
            &json!({"name":"auth2","middleware_type":"basicAuth","config_json":
            json!({"users":["eve:$2y$05$abc"]}).to_string()}),
        )
        .await;
    resp.assert_status(StatusCode::BAD_REQUEST);
    assert!(
        resp.json::<Value>()["message"]
            .as_str()
            .unwrap()
            .contains("malformed")
    );

    // Update path applies the same rules.
    let id = created["id"].as_str().unwrap();
    server
        .put(&format!("{RP}/http/middlewares/{id}"))
        .authorization_bearer(&token)
        .json(
            &json!({"name":"auth","middleware_type":"basicAuth","config_json":
            json!({"users":["carol:pw"]}).to_string()}),
        )
        .await
        .assert_status_ok();

    // digestAuth: user:password converted to htdigest with the realm.
    let created: Value = server
        .post(&format!("{RP}/http/middlewares"))
        .authorization_bearer(&token)
        .json(
            &json!({"name":"dig","middleware_type":"digestAuth","config_json":
            json!({"realm":"lan","users":["dave:pw"]}).to_string()}),
        )
        .await
        .json();
    let cfg: Value = serde_json::from_str(created["config_json"].as_str().unwrap()).unwrap();
    let entry = cfg["users"][0].as_str().unwrap();
    assert!(
        entry.starts_with("dave:lan:") && entry.len() == "dave:lan:".len() + 32,
        "{entry}"
    );

    let list: Value = server
        .get(&format!("{RP}/http/middlewares"))
        .authorization_bearer(&token)
        .await
        .json();
    assert!(!list.to_string().contains("carol:pw"));
}

#[tokio::test]
async fn generator_drops_empty_transport_and_validate_reports_problems() {
    let (server, _) = test_app().await;
    let token = create_user_and_login(&server).await;
    // What the UI saves for "Default — verify with public CAs".
    server
        .post(&format!("{RP}/http/services"))
        .authorization_bearer(&token)
        .json(
            &json!({"name":"app","service_type":"loadBalancer","config_json":
            json!({"servers":[{"url":"http://10.0.0.5:8080"}],"serversTransport":""}).to_string()}),
        )
        .await
        .assert_status_ok();
    // A service pointing at a profile that doesn't exist.
    server
        .post(&format!("{RP}/http/services"))
        .authorization_bearer(&token)
        .json(
            &json!({"name":"ghost","service_type":"loadBalancer","config_json":
            json!({"servers":[{"url":"https://10.0.0.6"}],"serversTransport":"nope"}).to_string()}),
        )
        .await
        .assert_status_ok();

    let msg: Value = server
        .post(&format!("{RP}/validate"))
        .authorization_bearer(&token)
        .await
        .json();
    let msg = msg["message"].as_str().unwrap();
    assert!(msg.starts_with("Configuration invalid"), "{msg}");
    assert!(
        msg.contains("service 'ghost' references unknown backend TLS profile 'nope'"),
        "{msg}"
    );
    assert!(
        !msg.contains("'app'"),
        "empty transport is dropped, not reported: {msg}"
    );
}

#[tokio::test]
async fn status_reports_config_problem() {
    let state = crate::create_app_state_in_memory(plain_auth_settings())
        .await
        .unwrap();
    let pool = state.pool.clone();
    let server = TestServer::new(crate::build_router(state, None, "*", false));
    let token = create_user_and_login(&server).await;
    crate::reverse_proxy_v2::set_problem(&pool, Some("TrafficCop exited on start: Error: x")).await;
    let st: Value = server
        .get(&format!("{RP}/status"))
        .authorization_bearer(&token)
        .await
        .json();
    assert_eq!(st["config_problem"], "TrafficCop exited on start: Error: x");
}

async fn seed_1x_config(pool: &sqlx::SqlitePool) {
    for (name, cfg) in [
        // HTTPS backend, no transport → legacy transport
        (
            "mattermost",
            json!({"servers":[{"url":"https://172.29.50.221:443"}],"passHostHeader":true}),
        ),
        // Saved by the UI with an empty transport → legacy transport
        (
            "ui saved",
            json!({"servers":[{"url":"HTTPS://10.0.0.7"}],"serversTransport":""}),
        ),
        // 1.x free-text name of a transport that doesn't exist, HTTPS → legacy
        (
            "typo",
            json!({"servers":[{"url":"https://10.0.0.8"}],"serversTransport":"missing"}),
        ),
        // HTTP backend with an empty transport → key dropped
        (
            "plain",
            json!({"servers":[{"url":"http://10.0.0.5:8080"}],"serversTransport":""}),
        ),
        // HTTP backend, nothing to do
        (
            "plain2",
            json!({"servers":[{"url":"http://10.0.0.9:8080"}]}),
        ),
    ] {
        sqlx::query(
            "INSERT INTO tc_http_services (id, name, service_type, config_json, enabled, created_at) \
             VALUES (?1, ?2, 'loadBalancer', ?3, 1, 'now')",
        )
        .bind(format!("svc-{name}"))
        .bind(name)
        .bind(cfg.to_string())
        .execute(pool)
        .await
        .unwrap();
    }
    for (name, mtype, cfg) in [
        (
            "auth",
            "basicAuth",
            json!({"users":["alice:plain", format!("bob:{APR1}"), "mallory:$2y$05$abc"]}),
        ),
        ("dig", "digestAuth", json!({"users":["dave:pw"]})),
        ("buf", "buffering", json!({"maxRequestBodyBytes": 1})),
        ("hdr", "headers", json!({"customRequestHeaders":{"X":"1"}})),
        ("ch", "chain", json!({"middlewares":["buf@file","hdr"]})),
    ] {
        sqlx::query(
            "INSERT INTO tc_http_middlewares (id, name, middleware_type, config_json, enabled, created_at) \
             VALUES (?1, ?2, ?3, ?4, 1, 'now')",
        )
        .bind(format!("mw-{name}"))
        .bind(name)
        .bind(mtype)
        .bind(cfg.to_string())
        .execute(pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO tc_http_routers (id, name, rule, service, entry_points, middlewares, priority, enabled, created_at) \
         VALUES ('r1', 'mm', 'Host(`chat.byteme.sh`)', 'mattermost', '[\"web\"]', '[\"buf\",\"hdr\",\"auth\",\"dig\",\"ch\"]', 0, 1, 'now')",
    )
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO tc_entrypoints (id, name, address, config_json, enabled, created_at) \
         VALUES ('e1', 'web', ':8080', '{\"http\":{\"middlewares\":[\"buf\"]}}', 1, 'now')",
    )
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn compat_migration_keeps_1x_configs_working() {
    use crate::reverse_proxy_v2::REWRITE_PENDING_KEY;
    let state = crate::create_app_state_in_memory(plain_auth_settings())
        .await
        .unwrap();
    // The app-state migration already ran once on an empty DB and recorded
    // itself; simulate an upgrade from 1.x by clearing the marker.
    sqlx::query("DELETE FROM tc_config WHERE key = 'compat_v2_migrated'")
        .execute(&state.pool)
        .await
        .unwrap();
    seed_1x_config(&state.pool).await;

    let report = migrate_v2_compat(&state.pool).await.unwrap();
    assert_eq!(
        report,
        CompatReport {
            legacy_tls_services: vec!["mattermost".into(), "typo".into(), "ui saved".into()],
            dropped_transport_refs: vec!["plain".into()],
            rewritten_basic_auth: vec!["auth".into()],
            rewritten_digest_auth: vec!["dig".into()],
            disabled_middlewares: vec!["buf".into()],
        }
    );
    let pending: Option<String> = sqlx::query_scalar("SELECT value FROM tc_config WHERE key = ?1")
        .bind(REWRITE_PENDING_KEY)
        .fetch_optional(&state.pool)
        .await
        .unwrap();
    assert!(
        pending.is_some(),
        "config rewrite left pending until it lands"
    );

    let raw = crate::reverse_proxy::generate_trafficcop_config(&state.pool)
        .await
        .unwrap();
    let cfg = yaml(&raw);
    // 1.x never verified backends; behaviour preserved explicitly.
    let lb = |svc: &str| cfg["http"]["services"][svc]["loadBalancer"].clone();
    assert_eq!(
        lb("mattermost")["serversTransport"],
        "mattermost-legacy-tls"
    );
    assert_eq!(
        lb("ui saved")["serversTransport"],
        "ui-saved-legacy-tls",
        "name sanitized"
    );
    assert_eq!(lb("typo")["serversTransport"], "typo-legacy-tls");
    assert!(lb("plain")["serversTransport"].is_null());
    assert_eq!(
        cfg["http"]["serversTransports"]["mattermost-legacy-tls"]["insecureSkipVerify"],
        true
    );
    // buffering gone from config, the router, the chain and the entrypoint.
    assert!(cfg["http"]["middlewares"]["buf"].is_null());
    assert_eq!(
        cfg["http"]["routers"]["mm"]["middlewares"],
        json!(["hdr", "auth", "dig", "ch"])
    );
    assert_eq!(
        cfg["http"]["middlewares"]["ch"]["chain"]["middlewares"],
        json!(["hdr"])
    );
    assert_eq!(cfg["entryPoints"]["web"]["http"]["middlewares"], json!([]));
    // basicAuth: plaintext hashed (same password), valid hash kept, the
    // malformed hash (never matched under 1.x) locked but loadable.
    let users = &cfg["http"]["middlewares"]["auth"]["basicAuth"]["users"];
    assert!(
        bcrypt::verify(
            "plain",
            users[0].as_str().unwrap().strip_prefix("alice:").unwrap()
        )
        .unwrap()
    );
    assert_eq!(users[1], format!("bob:{APR1}"));
    assert_ne!(users[2], "mallory:$2y$05$abc");
    // digestAuth: 1.x realm pinned, entries htdigest.
    let dig = &cfg["http"]["middlewares"]["dig"]["digestAuth"];
    assert_eq!(dig["realm"], "Restricted");
    assert!(
        dig["users"][0]
            .as_str()
            .unwrap()
            .starts_with("dave:Restricted:")
    );

    // The migrated config passes every startup-only TrafficCop 2.0 check.
    let problems = crate::reverse_proxy_v2::preflight(&cfg).await;
    assert!(problems.is_empty(), "{problems:#?}");

    // Runs once.
    assert!(!migrate_v2_compat(&state.pool).await.unwrap().changed());
}
