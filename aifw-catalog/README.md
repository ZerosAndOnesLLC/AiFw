# aifw-catalog

The signed feed catalog: the DNS blocklists and IP threat feeds AiFw
offers. Installs fetch it daily from
`https://aifw.zerosandones.us/catalog/v1/catalog.json`, so a dead or moved
feed can be fixed without a release (#780).

- **Source of truth:** `docs/catalog/v1/catalog.json`. The binary embeds the
  same file as its built-in catalog, so code and the published catalog
  can't disagree.
- **Signature:** pure ML-DSA-65 (FIPS 204, via `aws-lc-rs`) over
  `aifw-feed-catalog-v1\0` followed by the catalog bytes. `catalog.json.sig`
  carries `alg` and `key_id`, so the algorithm and key can rotate.
- **Trust:** installs accept a catalog only if it verifies against a key in
  `TRUSTED_KEYS` (`src/lib.rs`) and its `serial` is higher than the one in
  use, which stops an old catalog being replayed. With no trusted key,
  nothing is fetched.

## Changing a feed

1. Edit `docs/catalog/v1/catalog.json`. Raise `serial`, for example to
   `YYYYMMDDNN`. To drop a list, set `"retired": true`; don't delete it.
   Never rename a threat-feed `id`, because ids are stored in settings.
2. `cargo run -p aifw-catalog --bin aifw-catalog-sign -- check docs/catalog/v1/catalog.json`
3. Merge to `main`. The **Deploy GitHub Pages** workflow signs the catalog
   with the `AIFW_CATALOG_SIGNING_SEED` secret and publishes both files.

## Weekly health check

`.github/workflows/feed-health.yml` runs every Monday. It downloads every
catalog list (`cargo test -p aifw-core --lib live_catalog -- --ignored` and
`cargo test -p aifw-plugins live_catalog -- --ignored`). It fails on a
download error, a list with almost no entries, or a list whose header says
it is more than 30 days old. On failure it opens or comments on one
`feed-health` issue. Lists we keep offering although they are stale are
named in `KNOWN_STALE` in those tests (NoCoin Mining, feodo).

## One-time key setup

Do these steps in order. If the secret exists before the key is in a
merged build, the workflow's verify step fails.

1. On a trusted machine, run
   `cargo run -p aifw-catalog --bin aifw-catalog-sign -- keygen`.
2. Add the public key to `TRUSTED_KEYS` with a `key_id` (for example
   `catalog-2026-12`), and merge.
3. Set the repo variable `AIFW_CATALOG_KEY_ID` to that id. Set the secret
   `AIFW_CATALOG_SIGNING_SEED` to the seed with
   `gh secret set AIFW_CATALOG_SIGNING_SEED`, which reads it from stdin.
   Then delete every other copy of the seed.

To rotate the key, add the new key next to the old one and release. Then
switch the secret and variable. Remove the old key a release later.
