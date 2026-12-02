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

#[tokio::test]
async fn middleware_save_rules_for_trafficcop_2() {
    let (server, _) = test_app().await;
    let token = create_user_and_login(&server).await;

    // buffering: rejected at load by 2.0, so refused on save.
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

    // basicAuth: plaintext hashed on save, existing hashes kept.
    let created: Value = server
        .post(&format!("{RP}/http/middlewares"))
        .authorization_bearer(&token)
        .json(
            &json!({"name":"auth","middleware_type":"basicAuth","config_json":
            json!({"users":["alice:s3cret","bob:$apr1$x$y"]}).to_string()}),
        )
        .await
        .json();
    let cfg: Value = serde_json::from_str(created["config_json"].as_str().unwrap()).unwrap();
    let alice = cfg["users"][0].as_str().unwrap();
    assert!(bcrypt::verify("s3cret", alice.strip_prefix("alice:").unwrap()).unwrap());
    assert_eq!(cfg["users"][1], "bob:$apr1$x$y");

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
    let list: Value = server
        .get(&format!("{RP}/http/middlewares"))
        .authorization_bearer(&token)
        .await
        .json();
    let stored = list[0]["config_json"].as_str().unwrap();
    assert!(!stored.contains("carol:pw"), "{stored}");
}

async fn seed_1x_config(pool: &sqlx::SqlitePool) {
    for (name, cfg) in [
        // HTTPS backend, no transport → needs legacy transport
        (
            "mattermost",
            json!({"servers":[{"url":"https://172.29.50.221:443"}],"passHostHeader":true}),
        ),
        // Saved by the UI with an empty transport → still needs one
        (
            "ui-saved",
            json!({"servers":[{"url":"HTTPS://10.0.0.7"}],"serversTransport":""}),
        ),
        // HTTP backend → untouched
        ("plain", json!({"servers":[{"url":"http://10.0.0.5:8080"}]})),
        // HTTPS with a transport already → untouched
        (
            "pinned",
            json!({"servers":[{"url":"https://10.0.0.6"}],"serversTransport":"x"}),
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
            json!({"users":["alice:plain","bob:$2y$05$abc"]}),
        ),
        ("buf", "buffering", json!({"maxRequestBodyBytes": 1})),
        ("hdr", "headers", json!({"customRequestHeaders":{"X":"1"}})),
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
         VALUES ('r1', 'mm', 'Host(`chat.byteme.sh`)', 'mattermost', '[]', '[\"buf\",\"hdr\"]', 0, 1, 'now')",
    )
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn compat_migration_keeps_1x_configs_working() {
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
            legacy_tls_services: vec!["mattermost".into(), "ui-saved".into()],
            hashed_basic_auth: vec!["auth".into()],
            disabled_middlewares: vec!["buf".into()],
        }
    );

    let cfg = yaml(
        &crate::reverse_proxy::generate_trafficcop_config(&state.pool)
            .await
            .unwrap(),
    );
    // 1.x never verified backends; behaviour preserved explicitly.
    assert_eq!(
        cfg["http"]["services"]["mattermost"]["loadBalancer"]["serversTransport"],
        "mattermost-legacy-tls"
    );
    assert_eq!(
        cfg["http"]["serversTransports"]["mattermost-legacy-tls"]["insecureSkipVerify"],
        true
    );
    assert!(cfg["http"]["services"]["plain"]["loadBalancer"]["serversTransport"].is_null());
    assert_eq!(
        cfg["http"]["services"]["pinned"]["loadBalancer"]["serversTransport"],
        "x"
    );
    // buffering gone from config and from the router; others kept.
    assert!(cfg["http"]["middlewares"]["buf"].is_null());
    assert_eq!(cfg["http"]["routers"]["mm"]["middlewares"], json!(["hdr"]));
    // basicAuth plaintext hashed, existing bcrypt kept.
    let users = &cfg["http"]["middlewares"]["auth"]["basicAuth"]["users"];
    assert!(
        bcrypt::verify(
            "plain",
            users[0].as_str().unwrap().strip_prefix("alice:").unwrap()
        )
        .unwrap()
    );
    assert_eq!(users[1], "bob:$2y$05$abc");

    // Runs once.
    assert!(!migrate_v2_compat(&state.pool).await.unwrap().changed());
}
