//! Checks TrafficCop 2.0 only performs at server start, not under
//! `--validate` (which just parses the file). Mirrors the load-time rules
//! in TrafficCop's middleware registry, TLS option builder and transport
//! registry so a config that would stop the proxy is refused before it is
//! written.

use serde_json::Value;

use super::auth::{BasicPassword, classify_basic_password};
use super::common::{REJECTED_MIDDLEWARES, bare_name};

/// Cipher suites TrafficCop 2.0 can map (Go names). CBC / RC4 / 3DES names
/// are accepted with a warning (skipped as weak); anything else is fatal.
const KNOWN_CIPHERS: &[&str] = &[
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
];

const TLS_VERSIONS: &[&str] = &[
    "VersionTLS10",
    "VersionTLS11",
    "VersionTLS12",
    "VersionTLS13",
];

const CLIENT_AUTH_TYPES: &[&str] = &[
    "NoClientCert",
    "RequestClientCert",
    "RequireAnyClientCert",
    "VerifyClientCertIfGiven",
    "RequireAndVerifyClientCert",
];

fn weak_cipher(name: &str) -> bool {
    name.starts_with("TLS_")
        && (name.contains("_CBC_") || name.contains("RC4") || name.contains("3DES"))
}

fn obj<'a>(v: &'a Value, pointer: &str) -> impl Iterator<Item = (&'a String, &'a Value)> {
    v.pointer(pointer)
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|m| m.iter())
}

fn strs(v: Option<&Value>) -> Vec<&str> {
    v.and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

/// Read a PEM file the way TrafficCop will (it runs as the same `aifw`
/// user); `what` names it in the error.
async fn check_pem(path: &str, marker: &str, what: &str, problems: &mut Vec<String>) {
    match tokio::fs::read_to_string(path).await {
        Ok(s) if s.contains(marker) => {}
        Ok(_) => problems.push(format!(
            "{what} '{path}' has no PEM {}",
            marker.trim_matches('-').trim()
        )),
        Err(e) => problems.push(format!("{what} '{path}' can't be read: {e}")),
    }
}

/// Every reason TrafficCop 2.0 would refuse to start on this config
/// (empty = none found).
pub async fn preflight(cfg: &Value) -> Vec<String> {
    let mut p = Vec::new();

    // Entrypoints with TLS need a certificate source.
    let has_certs = cfg
        .pointer("/tls/certificates")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());
    let has_resolvers = cfg
        .get("certificatesResolvers")
        .and_then(Value::as_object)
        .is_some_and(|m| !m.is_empty());
    for (name, ep) in obj(cfg, "/entryPoints") {
        if ep.pointer("/http/tls").is_some() && !has_certs && !has_resolvers {
            p.push(format!(
                "entrypoint '{name}' uses TLS but no certificate is configured (add one under TLS certificates or an ACME resolver)"
            ));
        }
    }

    // Middlewares.
    let middlewares: Vec<(&String, &Value)> = obj(cfg, "/http/middlewares").collect();
    let mw_exists = |r: &str| middlewares.iter().any(|(n, _)| n.as_str() == bare_name(r));
    for (name, m) in &middlewares {
        for rejected in REJECTED_MIDDLEWARES {
            if m.get(*rejected).is_some() {
                p.push(format!(
                    "middleware '{name}': '{rejected}' isn't supported by TrafficCop 2.0"
                ));
            }
        }
        if let Some(b) = m.get("basicAuth") {
            if b.get("usersFile").is_some() {
                p.push(format!(
                    "middleware '{name}': basicAuth usersFile isn't supported; list users instead"
                ));
            }
            let users = strs(b.get("users"));
            if users.is_empty() {
                p.push(format!(
                    "middleware '{name}': basicAuth needs at least one user"
                ));
            }
            for u in users {
                let (user, pw) = u.split_once(':').unwrap_or((u, ""));
                if classify_basic_password(pw) != BasicPassword::Hash {
                    p.push(format!(
                        "middleware '{name}': basicAuth user '{user}' needs a password hash (re-save the middleware to hash it)"
                    ));
                }
            }
        }
        if let Some(d) = m.get("digestAuth") {
            let users = strs(d.get("users"));
            if users.is_empty() {
                p.push(format!(
                    "middleware '{name}': digestAuth needs at least one user"
                ));
            }
            for u in users {
                let parts: Vec<&str> = u.split(':').collect();
                let ok = matches!(parts[..], [user, _, ha1]
                    if !user.is_empty() && ha1.len() == 32 && ha1.chars().all(|c| c.is_ascii_hexdigit()));
                if !ok {
                    p.push(format!(
                        "middleware '{name}': digestAuth user '{}' must be user:realm:HA1 (re-save the middleware to convert it)",
                        parts.first().unwrap_or(&"")
                    ));
                }
            }
        }
        if let Some(c) = m.get("chain") {
            for r in strs(c.get("middlewares")) {
                if !mw_exists(r) {
                    p.push(format!(
                        "chain '{name}' references unknown middleware '{r}'"
                    ));
                }
            }
        }
    }
    for (name, ep) in obj(cfg, "/entryPoints") {
        for r in strs(ep.pointer("/http/middlewares")) {
            if !mw_exists(r) {
                p.push(format!(
                    "entrypoint '{name}' references unknown middleware '{r}'"
                ));
            }
        }
    }

    // Routers: middlewares and TLS options must exist.
    let tls_options: Vec<&String> = obj(cfg, "/tls/options").map(|(n, _)| n).collect();
    for (name, r) in obj(cfg, "/http/routers") {
        for m in strs(r.get("middlewares")) {
            if !mw_exists(m) {
                p.push(format!(
                    "router '{name}' references unknown middleware '{m}'"
                ));
            }
        }
        if let Some(o) = r.pointer("/tls/options").and_then(Value::as_str)
            && o != "default"
            && !tls_options.iter().any(|t| t.as_str() == bare_name(o))
        {
            p.push(format!(
                "router '{name}' references unknown TLS option '{o}'"
            ));
        }
    }

    // Services -> backend TLS profiles.
    let transports: Vec<(&String, &Value)> = obj(cfg, "/http/serversTransports").collect();
    for (name, s) in obj(cfg, "/http/services") {
        if let Some(t) = s
            .pointer("/loadBalancer/serversTransport")
            .and_then(Value::as_str)
            && !transports.iter().any(|(n, _)| n.as_str() == bare_name(t))
        {
            p.push(format!(
                "service '{name}' references unknown backend TLS profile '{t}'"
            ));
        }
    }
    for (name, t) in &transports {
        let what = format!("backend TLS profile '{name}': CA file");
        for ca in strs(t.get("rootCAs")) {
            check_pem(ca, "-----BEGIN CERTIFICATE", &what, &mut p).await;
        }
        let certs = t
            .get("certificates")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if certs.len() > 1 {
            p.push(format!(
                "backend TLS profile '{name}': only one client certificate is supported"
            ));
        }
        for c in &certs {
            if let Some(f) = c.get("certFile").and_then(Value::as_str) {
                check_pem(
                    f,
                    "-----BEGIN CERTIFICATE",
                    &format!("backend TLS profile '{name}': client certificate"),
                    &mut p,
                )
                .await;
            }
            if let Some(f) = c.get("keyFile").and_then(Value::as_str) {
                check_pem(
                    f,
                    "-----BEGIN",
                    &format!("backend TLS profile '{name}': client key"),
                    &mut p,
                )
                .await;
            }
        }
        if let Some(sn) = t.get("serverName")
            && !sn
                .as_str()
                .is_some_and(|s| !s.is_empty() && !s.chars().any(char::is_whitespace))
        {
            p.push(format!("backend TLS profile '{name}': invalid serverName"));
        }
    }

    // TLS options.
    for (name, o) in obj(cfg, "/tls/options") {
        for key in ["minVersion", "maxVersion"] {
            if let Some(v) = o.get(key).and_then(Value::as_str)
                && !v.is_empty()
                && !TLS_VERSIONS.contains(&v)
            {
                p.push(format!("TLS option '{name}': unknown {key} '{v}'"));
            }
        }
        let ciphers = strs(o.get("cipherSuites"));
        for c in &ciphers {
            if !KNOWN_CIPHERS.contains(c) && !weak_cipher(c) {
                p.push(format!("TLS option '{name}': unknown cipher suite '{c}'"));
            }
        }
        if !ciphers.is_empty()
            && o.get("maxVersion").and_then(Value::as_str) == Some("VersionTLS12")
            && ciphers.iter().all(|c| {
                weak_cipher(c) || c.starts_with("TLS_AES") || c.starts_with("TLS_CHACHA20")
            })
        {
            p.push(format!(
                "TLS option '{name}': cipherSuites leave no usable TLS 1.2 suite"
            ));
        }
        if let Some(ca) = o.get("clientAuth") {
            let files = strs(ca.get("caFiles"));
            let mode = ca
                .get("clientAuthType")
                .and_then(Value::as_str)
                .unwrap_or("");
            if !mode.is_empty() && !CLIENT_AUTH_TYPES.contains(&mode) {
                p.push(format!(
                    "TLS option '{name}': unknown clientAuthType '{mode}'"
                ));
            }
            if matches!(
                mode,
                "VerifyClientCertIfGiven" | "RequireAndVerifyClientCert"
            ) && files.is_empty()
            {
                p.push(format!(
                    "TLS option '{name}': clientAuthType {mode} requires CA files"
                ));
            }
            for f in files {
                check_pem(
                    f,
                    "-----BEGIN CERTIFICATE",
                    &format!("TLS option '{name}': client CA file"),
                    &mut p,
                )
                .await;
            }
        }
    }
    p
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn flags_every_startup_only_rule() {
        let cfg = json!({
            "entryPoints": {"web": {"address": ":443", "http": {"tls": {}, "middlewares": ["gone"]}}},
            "http": {
                "routers": {"r": {"rule": "Host(`a`)", "service": "s", "middlewares": ["nope"], "tls": {"options": "strict"}}},
                "services": {"s": {"loadBalancer": {"servers": [{"url": "https://10.0.0.1"}], "serversTransport": ""}}},
                "serversTransports": {"t": {"rootCAs": ["/nonexistent/ca.pem"], "serverName": "bad name"}},
                "middlewares": {
                    "buf": {"buffering": {}},
                    "ba": {"basicAuth": {"users": ["alice:plain"]}},
                    "da": {"digestAuth": {"users": ["bob:pw"]}},
                    "ch": {"chain": {"middlewares": ["missing@file"]}}
                }
            },
            "tls": {"options": {"o": {"minVersion": "TLS1.2", "cipherSuites": ["TLS_FAKE"],
                "clientAuth": {"clientAuthType": "RequireAndVerifyClientCert"}}}}
        });
        let p = preflight(&cfg).await.join("\n");
        for needle in [
            "entrypoint 'web' uses TLS but no certificate",
            "entrypoint 'web' references unknown middleware 'gone'",
            "router 'r' references unknown middleware 'nope'",
            "router 'r' references unknown TLS option 'strict'",
            "service 's' references unknown backend TLS profile ''",
            "backend TLS profile 't': CA file '/nonexistent/ca.pem' can't be read",
            "backend TLS profile 't': invalid serverName",
            "middleware 'buf': 'buffering' isn't supported",
            "basicAuth user 'alice' needs a password hash",
            "digestAuth user 'bob' must be user:realm:HA1",
            "chain 'ch' references unknown middleware 'missing@file'",
            "unknown minVersion 'TLS1.2'",
            "unknown cipher suite 'TLS_FAKE'",
            "clientAuthType RequireAndVerifyClientCert requires CA files",
        ] {
            assert!(p.contains(needle), "missing {needle:?} in:\n{p}");
        }
    }

    #[tokio::test]
    async fn clean_config_passes() {
        let dir = std::env::temp_dir().join(format!("aifw-preflight-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca = dir.join("ca.pem");
        std::fs::write(
            &ca,
            "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let hash = bcrypt::hash("pw", 4).unwrap();
        let cfg = json!({
            "entryPoints": {"web": {"address": ":443", "http": {"tls": {}}}},
            "http": {
                "routers": {"r": {"rule": "Host(`a`)", "service": "s", "middlewares": ["ba@file"], "tls": {}}},
                "services": {"s": {"loadBalancer": {"servers": [{"url": "https://10.0.0.1"}], "serversTransport": "t"}}},
                "serversTransports": {"t": {"rootCAs": [ca.to_str().unwrap()], "serverName": "a.example"}},
                "middlewares": {"ba": {"basicAuth": {"users": [format!("alice:{hash}")]}}}
            },
            "tls": {"certificates": [{"certFile": "/x", "keyFile": "/y"}],
                    "options": {"o": {"minVersion": "VersionTLS12", "cipherSuites": ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]}}}
        });
        let p = preflight(&cfg).await;
        std::fs::remove_dir_all(&dir).ok();
        assert!(p.is_empty(), "{p:#?}");
    }
}
