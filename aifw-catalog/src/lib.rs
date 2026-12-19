//! The signed feed catalog (#780): which DNS blocklists and IP threat feeds
//! AiFw offers, published at <https://aifw.zerosandones.us/catalog/v1/> so
//! a dead or moved feed can be fixed without a release.
//!
//! # Signature
//! `catalog.json.sig` is JSON: `{"alg":"ML-DSA-65","key_id":"…","sig":"<b64>"}`.
//! The signature is pure ML-DSA-65 (FIPS 204) over [`SIGNING_LABEL`] followed
//! by the exact bytes of `catalog.json`; the label keeps a catalog signature
//! from being valid for anything else. `alg` and `key_id` let the algorithm
//! and key rotate: installs accept any key in their built-in list.
//!
//! The signing key is a 32-byte ML-DSA seed, kept only as the
//! `AIFW_CATALOG_SIGNING_SEED` GitHub Actions secret (base64).

use aws_lc_rs::signature::{
    KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};

/// Bytes signed before the catalog itself (domain separation)
pub const SIGNING_LABEL: &[u8] = b"aifw-feed-catalog-v1\0";
/// The only signature algorithm this version understands
pub const ALG_ML_DSA_65: &str = "ML-DSA-65";
/// `format` field every catalog carries
pub const FORMAT: &str = "aifw-feed-catalog";
/// Catalog schema version this code reads
pub const VERSION: u32 = 1;

/// The catalog built into this binary: the same file that is published,
/// as of this build. Used until a newer signed catalog is applied
pub const BUILTIN_JSON: &str = include_str!("../../docs/catalog/v1/catalog.json");

/// [`BUILTIN_JSON`], parsed
pub fn builtin() -> &'static Catalog {
    static BUILTIN: std::sync::LazyLock<Catalog> = std::sync::LazyLock::new(|| {
        // Checked by the `builtin_catalog_parses` test, so this can't fail
        // in a build that passed CI.
        parse(BUILTIN_JSON.as_bytes()).unwrap_or_else(|e| panic!("built-in catalog: {e}"))
    });
    &BUILTIN
}

/// A trusted catalog signing key
#[derive(Debug, Clone, Copy)]
pub struct TrustedKey {
    /// Identifier carried in `.sig` files
    pub key_id: &'static str,
    /// Algorithm the key is for
    pub alg: &'static str,
    /// Raw ML-DSA-65 public key, base64
    pub public_key_b64: &'static str,
}

/// Keys installs trust. Empty until the first key is generated with
/// `aifw-catalog-sign keygen`; with no key, remote catalogs are ignored and
/// the catalog built into the binary is used
pub const TRUSTED_KEYS: &[TrustedKey] = &[];

/// Contents of a `.sig` file
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Signature {
    /// Signature algorithm
    pub alg: String,
    /// Which key signed
    pub key_id: String,
    /// The signature, base64
    pub sig: String,
}

/// One DNS blocklist entry
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsList {
    /// Unique display name; built-in rows are matched by it
    pub name: String,
    /// UI grouping (ads, tracking, malware, phishing, crypto, adult, social)
    pub category: String,
    /// Download URL
    pub url: String,
    /// `hosts`, `domains`, `adblock` or `rpz`
    pub format: String,
    /// Dropped from the catalog: installs delete the built-in row
    #[serde(default)]
    pub retired: bool,
}

/// One IP threat feed entry
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThreatFeed {
    /// Stable id stored in plugin settings
    pub id: String,
    /// Display name
    pub name: String,
    /// Download URL
    pub url: String,
    /// `lines` or `dshield`
    pub format: String,
    /// One-line description for the settings form
    pub description: String,
    /// Enabled on a fresh install
    #[serde(default)]
    pub default_on: bool,
    /// Dropped from the catalog: no longer offered or downloaded
    #[serde(default)]
    pub retired: bool,
}

/// The catalog document
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Catalog {
    /// Always [`FORMAT`]
    pub format: String,
    /// Schema version, [`VERSION`]
    pub version: u32,
    /// Increases with every published change. Installs never go back to a
    /// lower serial than one they have applied, so an old (validly signed)
    /// catalog can't be replayed
    pub serial: u64,
    /// DNS blocklists
    pub dns_blocklists: Vec<DnsList>,
    /// IP threat feeds
    pub threat_feeds: Vec<ThreatFeed>,
}

/// Why a catalog was rejected
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogError {
    /// The signature file doesn't parse
    BadSignatureFile(String),
    /// Unknown algorithm or key, or no keys are trusted
    UntrustedKey(String),
    /// The signature doesn't verify
    BadSignature,
    /// The catalog JSON is malformed or the wrong format / version
    BadCatalog(String),
}

impl std::fmt::Display for CatalogError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadSignatureFile(e) => write!(f, "signature file: {e}"),
            Self::UntrustedKey(e) => write!(f, "untrusted key: {e}"),
            Self::BadSignature => write!(f, "signature does not verify"),
            Self::BadCatalog(e) => write!(f, "catalog: {e}"),
        }
    }
}

impl std::error::Error for CatalogError {}

fn signed_message(catalog: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(SIGNING_LABEL.len() + catalog.len());
    msg.extend_from_slice(SIGNING_LABEL);
    msg.extend_from_slice(catalog);
    msg
}

/// Verify `catalog` against `sig_file` with one of `keys`, then parse it
pub fn verify(
    catalog: &[u8],
    sig_file: &[u8],
    keys: &[TrustedKey],
) -> Result<Catalog, CatalogError> {
    let sig: Signature = serde_json::from_slice(sig_file)
        .map_err(|e| CatalogError::BadSignatureFile(e.to_string()))?;
    if sig.alg != ALG_ML_DSA_65 {
        return Err(CatalogError::UntrustedKey(format!("algorithm {}", sig.alg)));
    }
    let key = keys
        .iter()
        .find(|k| k.key_id == sig.key_id && k.alg == sig.alg)
        .ok_or_else(|| CatalogError::UntrustedKey(format!("key id {}", sig.key_id)))?;
    let public = B64
        .decode(key.public_key_b64)
        .map_err(|e| CatalogError::UntrustedKey(format!("key {}: {e}", key.key_id)))?;
    let raw_sig = B64
        .decode(sig.sig.trim())
        .map_err(|e| CatalogError::BadSignatureFile(e.to_string()))?;
    UnparsedPublicKey::new(&ML_DSA_65, &public)
        .verify(&signed_message(catalog), &raw_sig)
        .map_err(|_| CatalogError::BadSignature)?;
    parse(catalog)
}

/// Parse and sanity-check catalog JSON (no signature check)
pub fn parse(catalog: &[u8]) -> Result<Catalog, CatalogError> {
    let c: Catalog =
        serde_json::from_slice(catalog).map_err(|e| CatalogError::BadCatalog(e.to_string()))?;
    if c.format != FORMAT {
        return Err(CatalogError::BadCatalog(format!("format {}", c.format)));
    }
    if c.version != VERSION {
        return Err(CatalogError::BadCatalog(format!(
            "version {} (this build reads {VERSION})",
            c.version
        )));
    }
    let mut names = std::collections::HashSet::new();
    for l in &c.dns_blocklists {
        if !names.insert(l.name.as_str()) {
            return Err(CatalogError::BadCatalog(format!(
                "duplicate list {}",
                l.name
            )));
        }
        if !l.url.starts_with("https://") {
            return Err(CatalogError::BadCatalog(format!(
                "{}: url must be https",
                l.name
            )));
        }
        if !matches!(l.format.as_str(), "hosts" | "domains" | "adblock" | "rpz") {
            return Err(CatalogError::BadCatalog(format!(
                "{}: format {}",
                l.name, l.format
            )));
        }
    }
    let mut ids = std::collections::HashSet::new();
    for f in &c.threat_feeds {
        if !ids.insert(f.id.as_str()) {
            return Err(CatalogError::BadCatalog(format!("duplicate feed {}", f.id)));
        }
        if !f.url.starts_with("https://") {
            return Err(CatalogError::BadCatalog(format!(
                "{}: url must be https",
                f.id
            )));
        }
        if !matches!(f.format.as_str(), "lines" | "dshield") {
            return Err(CatalogError::BadCatalog(format!(
                "{}: format {}",
                f.id, f.format
            )));
        }
    }
    Ok(c)
}

/// A new signing key: `(seed_b64, public_key_b64)`
pub fn keygen() -> Result<(String, String), String> {
    let kp = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).map_err(|_| "keygen failed".to_string())?;
    let seed = kp.seed().map_err(|_| "no seed".to_string())?;
    Ok((
        B64.encode(seed.as_ref()),
        B64.encode(kp.public_key().as_ref()),
    ))
}

/// Sign `catalog` with the base64 seed, after checking it parses
pub fn sign(catalog: &[u8], seed_b64: &str, key_id: &str) -> Result<Signature, String> {
    parse(catalog).map_err(|e| e.to_string())?;
    let seed = B64
        .decode(seed_b64.trim())
        .map_err(|e| format!("seed: {e}"))?;
    let kp =
        PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed).map_err(|e| format!("seed: {e}"))?;
    let mut sig = vec![0u8; ML_DSA_65_SIGNING.signature_len()];
    let n = kp
        .sign(&signed_message(catalog), &mut sig)
        .map_err(|_| "signing failed".to_string())?;
    sig.truncate(n);
    Ok(Signature {
        alg: ALG_ML_DSA_65.to_string(),
        key_id: key_id.to_string(),
        sig: B64.encode(&sig),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CATALOG: &str = r#"{"format":"aifw-feed-catalog","version":1,"serial":7,
        "dns_blocklists":[{"name":"A","category":"ads","url":"https://a.test/l","format":"hosts"}],
        "threat_feeds":[{"id":"x","name":"X","url":"https://x.test/l","format":"lines","description":"d"}]}"#;

    fn leak(s: String) -> &'static str {
        Box::leak(s.into_boxed_str())
    }

    #[test]
    fn round_trip_and_tamper_detection() {
        let (seed, public) = keygen().unwrap();
        let keys = [TrustedKey {
            key_id: "k1",
            alg: ALG_ML_DSA_65,
            public_key_b64: leak(public),
        }];
        let sig = sign(CATALOG.as_bytes(), &seed, "k1").unwrap();
        let sig_file = serde_json::to_vec(&sig).unwrap();
        let c = verify(CATALOG.as_bytes(), &sig_file, &keys).unwrap();
        assert_eq!(c.serial, 7);
        assert!(!c.threat_feeds[0].default_on);

        let tampered = CATALOG.replace("\"serial\":7", "\"serial\":8");
        assert_eq!(
            verify(tampered.as_bytes(), &sig_file, &keys),
            Err(CatalogError::BadSignature)
        );
        // Unknown key id, wrong algorithm, no trusted keys.
        let mut other = sig.clone();
        other.key_id = "k2".into();
        let other = serde_json::to_vec(&other).unwrap();
        assert!(matches!(
            verify(CATALOG.as_bytes(), &other, &keys),
            Err(CatalogError::UntrustedKey(_))
        ));
        let mut ed = sig.clone();
        ed.alg = "Ed25519".into();
        let ed = serde_json::to_vec(&ed).unwrap();
        assert!(verify(CATALOG.as_bytes(), &ed, &keys).is_err());
        assert!(verify(CATALOG.as_bytes(), &sig_file, &[]).is_err());
        // A signature made without the label doesn't verify.
        let kp = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &B64.decode(&seed).unwrap()).unwrap();
        let mut raw = vec![0u8; ML_DSA_65_SIGNING.signature_len()];
        let n = kp.sign(CATALOG.as_bytes(), &mut raw).unwrap();
        raw.truncate(n);
        let unlabeled = serde_json::to_vec(&Signature {
            alg: ALG_ML_DSA_65.into(),
            key_id: "k1".into(),
            sig: B64.encode(&raw),
        })
        .unwrap();
        assert_eq!(
            verify(CATALOG.as_bytes(), &unlabeled, &keys),
            Err(CatalogError::BadSignature)
        );
    }

    #[test]
    fn parse_rejects_bad_catalogs() {
        assert!(parse(CATALOG.as_bytes()).is_ok());
        for (from, to) in [
            ("\"version\":1", "\"version\":2"),
            ("aifw-feed-catalog", "other"),
            ("https://a.test/l", "http://a.test/l"),
            ("\"format\":\"hosts\"", "\"format\":\"exe\""),
            ("\"format\":\"lines\"", "\"format\":\"csv\""),
        ] {
            let bad = CATALOG.replace(from, to);
            assert!(parse(bad.as_bytes()).is_err(), "{from} -> {to}");
        }
        let dup = CATALOG.replace(
            r#"{"name":"A""#,
            r#"{"name":"A","category":"ads","url":"https://a.test/2","format":"hosts"},{"name":"A""#,
        );
        assert!(parse(dup.as_bytes()).is_err());
    }

    #[test]
    fn builtin_catalog_parses() {
        let c = parse(BUILTIN_JSON.as_bytes()).unwrap();
        assert!(c.serial > 0);
        assert_eq!(builtin(), &c);
    }
}
