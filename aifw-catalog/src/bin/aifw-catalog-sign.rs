//! Sign and check AiFw feed catalogs.
//!
//! ```text
//! aifw-catalog-sign keygen                     # prints seed + public key
//! aifw-catalog-sign sign <catalog.json> <key_id>   # seed from $AIFW_CATALOG_SIGNING_SEED; prints .sig JSON
//! aifw-catalog-sign verify <catalog.json> <catalog.json.sig>   # against the built-in trusted keys
//! aifw-catalog-sign check <catalog.json>           # parse only
//! ```

use std::process::ExitCode;

fn read(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{path}: {e}"))
}

fn run(args: &[String]) -> Result<(), String> {
    match args {
        [cmd] if cmd == "keygen" => {
            let (seed, public) = aifw_catalog::keygen()?;
            println!("seed (secret, store as AIFW_CATALOG_SIGNING_SEED): {seed}");
            println!("public key (add to aifw_catalog::TRUSTED_KEYS): {public}");
            Ok(())
        }
        [cmd, catalog, key_id] if cmd == "sign" => {
            let seed = std::env::var("AIFW_CATALOG_SIGNING_SEED")
                .map_err(|_| "AIFW_CATALOG_SIGNING_SEED is not set".to_string())?;
            let sig = aifw_catalog::sign(&read(catalog)?, &seed, key_id)?;
            println!(
                "{}",
                serde_json::to_string(&sig).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        [cmd, catalog, sig] if cmd == "verify" => {
            let c = aifw_catalog::verify(&read(catalog)?, &read(sig)?, aifw_catalog::TRUSTED_KEYS)
                .map_err(|e| e.to_string())?;
            println!("ok: serial {}", c.serial);
            Ok(())
        }
        [cmd, catalog] if cmd == "check" => {
            let c = aifw_catalog::parse(&read(catalog)?).map_err(|e| e.to_string())?;
            println!(
                "ok: serial {}, {} DNS lists, {} threat feeds",
                c.serial,
                c.dns_blocklists.len(),
                c.threat_feeds.len()
            );
            Ok(())
        }
        _ => Err("usage: aifw-catalog-sign keygen | sign <catalog> <key_id> | verify <catalog> <sig> | check <catalog>".into()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("aifw-catalog-sign: {e}");
            ExitCode::FAILURE
        }
    }
}
