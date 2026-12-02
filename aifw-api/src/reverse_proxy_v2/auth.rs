//! basicAuth / digestAuth user handling, mirroring TrafficCop 2.0's own
//! load-time checks (`middleware/builtin/{basic,digest}_auth.rs`).

use base64::Engine;
use md5::{Digest, Md5};
use serde_json::Value;

use super::common::REJECTED_MIDDLEWARES;

/// How a stored basicAuth password field reads to TrafficCop.
#[derive(Debug, PartialEq, Eq)]
pub enum BasicPassword {
    /// A hash 2.0 accepts (MD5-crypt `$apr1$`/`$1$`, bcrypt `$2…`, `{SHA}`)
    Hash,
    /// A known hash prefix with a malformed body. 1.x never matched these
    /// (no plaintext fallback for hash prefixes); 2.0 refuses to load them.
    Malformed,
    /// Anything else — 1.x compared it as plaintext; 2.0 rejects it.
    Plaintext,
}

/// Classify a basicAuth password exactly as TrafficCop 2.0's `validate_hash`.
pub fn classify_basic_password(stored: &str) -> BasicPassword {
    let md5_ok = |rest: &str| {
        matches!(rest.split_once('$'), Some((salt, hash))
            if !salt.is_empty() && salt.len() <= 8 && hash.len() == 22)
    };
    let ok = if let Some(rest) = stored.strip_prefix("$apr1$") {
        md5_ok(rest)
    } else if let Some(rest) = stored.strip_prefix("$1$") {
        md5_ok(rest)
    } else if stored.starts_with("$2") {
        stored.parse::<bcrypt::HashParts>().is_ok()
    } else if let Some(sha) = stored.strip_prefix("{SHA}") {
        base64::engine::general_purpose::STANDARD
            .decode(sha)
            .is_ok_and(|d| d.len() == 20)
    } else {
        return BasicPassword::Plaintext;
    };
    if ok {
        BasicPassword::Hash
    } else {
        BasicPassword::Malformed
    }
}

/// bcrypt off the async runtime (≈0.25 s at the default cost).
pub async fn bcrypt_hash(password: String) -> Result<String, String> {
    tokio::task::spawn_blocking(move || bcrypt::hash(password, bcrypt::DEFAULT_COST))
        .await
        .map_err(|e| format!("hashing task failed: {e}"))?
        .map_err(|e| format!("hashing failed: {e}"))
}

/// A hash nobody can log in with: keeps an account locked rather than
/// dropping it (an empty user list would change what the middleware does).
async fn locked_hash() -> Result<String, String> {
    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret).map_err(|e| format!("OS CSPRNG unavailable: {e}"))?;
    bcrypt_hash(hex::encode(secret)).await
}

/// What to do with a malformed hash.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MalformedPolicy {
    /// Refuse (operator is editing; let them fix it)
    Reject,
    /// Lock the account (upgrade: 1.x never let it in either)
    Lock,
}

/// Rewrite basicAuth users into a form TrafficCop 2.0 loads: plaintext is
/// bcrypt-hashed, valid hashes are kept, malformed ones per `policy`.
/// Returns the new config JSON and whether anything changed.
pub async fn rewrite_basic_auth(
    config_json: &str,
    policy: MalformedPolicy,
) -> Result<(String, bool), String> {
    let mut config: Value =
        serde_json::from_str(config_json).map_err(|e| format!("invalid basicAuth config: {e}"))?;
    let Some(users) = config.get_mut("users").and_then(Value::as_array_mut) else {
        return Ok((config_json.to_string(), false));
    };
    let mut changed = false;
    for entry in users.iter_mut() {
        let Some(line) = entry.as_str() else {
            return Err("basicAuth users must be strings like user:password".to_string());
        };
        let Some((user, password)) = line.split_once(':') else {
            return Err(format!(
                "basicAuth user '{line}' must be user:password or user:hash"
            ));
        };
        if user.is_empty() || password.is_empty() {
            return Err(format!(
                "basicAuth user '{user}' has an empty name or password"
            ));
        }
        let new_hash = match classify_basic_password(password) {
            BasicPassword::Hash => continue,
            BasicPassword::Plaintext => bcrypt_hash(password.to_string()).await?,
            BasicPassword::Malformed => match policy {
                MalformedPolicy::Reject => {
                    return Err(format!(
                        "basicAuth user '{user}' has a malformed password hash; enter the password or a valid $apr1$/$2y$/{{SHA}} hash"
                    ));
                }
                MalformedPolicy::Lock => {
                    tracing::warn!(
                        user,
                        "basicAuth: malformed hash locked (it never matched under 1.x)"
                    );
                    locked_hash().await?
                }
            },
        };
        *entry = Value::String(format!("{user}:{new_hash}"));
        changed = true;
    }
    Ok((
        serde_json::to_string(&config).map_err(|e| e.to_string())?,
        changed,
    ))
}

fn md5_hex(s: &str) -> String {
    hex::encode(Md5::digest(s.as_bytes()))
}

fn is_htdigest(line: &str) -> bool {
    let parts: Vec<&str> = line.split(':').collect();
    matches!(parts[..], [user, _realm, ha1]
        if !user.is_empty() && ha1.len() == 32 && ha1.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Rewrite digestAuth users into htdigest `user:realm:HA1` form, as 2.0
/// requires. `user:password` entries (the 1.x format) are converted using
/// the middleware's realm, defaulting to `default_realm`; when `pin_realm`
/// is set the realm is written into the config so it can't change under
/// the users (1.x defaulted to "Restricted", 2.0 to "traefik").
pub fn rewrite_digest_auth(
    config_json: &str,
    default_realm: &str,
    pin_realm: bool,
) -> Result<(String, bool), String> {
    let mut config: Value =
        serde_json::from_str(config_json).map_err(|e| format!("invalid digestAuth config: {e}"))?;
    let realm = config
        .get("realm")
        .and_then(Value::as_str)
        .filter(|r| !r.is_empty())
        .unwrap_or(default_realm)
        .to_string();
    let Some(users) = config.get_mut("users").and_then(Value::as_array_mut) else {
        return Err("digestAuth requires at least one user".to_string());
    };
    if users.is_empty() {
        return Err("digestAuth requires at least one user".to_string());
    }
    let mut changed = false;
    for entry in users.iter_mut() {
        let Some(line) = entry.as_str() else {
            return Err("digestAuth users must be strings".to_string());
        };
        if is_htdigest(line) {
            continue;
        }
        let Some((user, password)) = line.split_once(':') else {
            return Err(format!(
                "digestAuth user '{line}' must be user:password or user:realm:HA1"
            ));
        };
        if user.is_empty() {
            return Err("digestAuth user has an empty name".to_string());
        }
        let ha1 = md5_hex(&format!("{user}:{realm}:{password}"));
        *entry = Value::String(format!("{user}:{realm}:{ha1}"));
        changed = true;
    }
    if changed
        && pin_realm
        && config
            .get("realm")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
    {
        config["realm"] = Value::String(realm);
    }
    Ok((
        serde_json::to_string(&config).map_err(|e| e.to_string())?,
        changed,
    ))
}

/// Validate and normalize a middleware before it is stored: refuse an
/// enabled type 2.0 won't load (a disabled one may still be edited/kept),
/// hash basicAuth plaintext, convert digestAuth `user:password`.
pub async fn normalize_middleware(
    middleware_type: &str,
    config_json: &str,
    enabled: bool,
) -> Result<String, String> {
    if REJECTED_MIDDLEWARES.contains(&middleware_type) {
        if enabled {
            return Err(format!(
                "the '{middleware_type}' middleware isn't supported by TrafficCop 2.0 and would stop the proxy from loading; keep it disabled or delete it"
            ));
        }
        return Ok(config_json.to_string());
    }
    match middleware_type {
        "basicAuth" => Ok(rewrite_basic_auth(config_json, MalformedPolicy::Reject)
            .await?
            .0),
        "digestAuth" => Ok(rewrite_digest_auth(config_json, "traefik", false)?.0),
        _ => Ok(config_json.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn classify_matches_trafficcop_rules() {
        use BasicPassword::*;
        assert_eq!(
            classify_basic_password("$apr1$Xy12Ab34$CMRwyEbD4qD9acmonDTWw."),
            Hash
        );
        assert_eq!(
            classify_basic_password("$1$saltsalt$qjXMvbEw8oaL.CzflDtaK/"),
            Hash
        );
        let b = bcrypt::hash("x", 4).unwrap();
        assert_eq!(classify_basic_password(&b), Hash);
        assert_eq!(
            classify_basic_password("{SHA}qUqP5cyxm6YcTAhz05Hph5gvu9M="),
            Hash
        );
        assert_eq!(classify_basic_password("$2y$05$abc"), Malformed);
        assert_eq!(classify_basic_password("$apr1$short"), Malformed);
        assert_eq!(classify_basic_password("{SHA}nope"), Malformed);
        assert_eq!(classify_basic_password("hunter2"), Plaintext);
        assert_eq!(classify_basic_password("$dollar-start"), Plaintext);
    }

    #[tokio::test]
    async fn basic_auth_rewrite() {
        let cfg = json!({"users": ["alice:s3cret", "bob:$apr1$Xy12Ab34$CMRwyEbD4qD9acmonDTWw.", "eve:$x"]}).to_string();
        let (out, changed) = rewrite_basic_auth(&cfg, MalformedPolicy::Reject)
            .await
            .unwrap();
        assert!(changed);
        let v: Value = serde_json::from_str(&out).unwrap();
        let alice = v["users"][0]
            .as_str()
            .unwrap()
            .strip_prefix("alice:")
            .unwrap();
        assert!(bcrypt::verify("s3cret", alice).unwrap());
        assert_eq!(v["users"][1], "bob:$apr1$Xy12Ab34$CMRwyEbD4qD9acmonDTWw.");
        // "$x" has no known prefix: 1.x compared it as plaintext.
        let eve = v["users"][2]
            .as_str()
            .unwrap()
            .strip_prefix("eve:")
            .unwrap();
        assert!(bcrypt::verify("$x", eve).unwrap());

        let dead = json!({"users": ["bob:$2y$05$abc"]}).to_string();
        assert!(
            rewrite_basic_auth(&dead, MalformedPolicy::Reject)
                .await
                .is_err()
        );
        let (out, _) = rewrite_basic_auth(&dead, MalformedPolicy::Lock)
            .await
            .unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        let h = v["users"][0]
            .as_str()
            .unwrap()
            .strip_prefix("bob:")
            .unwrap();
        assert_eq!(
            classify_basic_password(h),
            BasicPassword::Hash,
            "locked, still loads"
        );
    }

    #[test]
    fn digest_auth_rewrite() {
        // 1.x shape, no realm: 1.x used "Restricted" — pinned so it stays.
        let (out, changed) = rewrite_digest_auth(
            &json!({"users": ["alice:pw"]}).to_string(),
            "Restricted",
            true,
        )
        .unwrap();
        assert!(changed);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["realm"], "Restricted");
        assert_eq!(
            v["users"][0],
            format!("alice:Restricted:{}", md5_hex("alice:Restricted:pw"))
        );
        // Already htdigest: untouched.
        let ok =
            json!({"realm":"r","users": [format!("bob:r:{}", md5_hex("bob:r:x"))]}).to_string();
        assert_eq!(
            rewrite_digest_auth(&ok, "traefik", false).unwrap(),
            (ok.clone(), false)
        );
        assert!(rewrite_digest_auth(&json!({"users": []}).to_string(), "traefik", false).is_err());
    }

    #[tokio::test]
    async fn buffering_only_blocked_when_enabled() {
        assert!(normalize_middleware("buffering", "{}", true).await.is_err());
        assert_eq!(
            normalize_middleware("buffering", "{}", false)
                .await
                .unwrap(),
            "{}"
        );
        assert_eq!(
            normalize_middleware("headers", "{\"a\":1}", true)
                .await
                .unwrap(),
            "{\"a\":1}"
        );
    }
}
