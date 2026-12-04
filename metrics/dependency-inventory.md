# Direct dependency inventory

Snapshot: `2026-12-03` / commit `687eb88`

Runtime dependency source: 2,763,224 lines total (533,774 npm, 2,229,450 Rust; 188 npm packages, 281 Rust crates in the resolved runtime graph).

| Scope | Count | Direct dependencies |
| --- | ---: | --- |
| Rust runtime (incl. vendored) | 33 | `aes-gcm`, `async-trait`, `axum`, `base64ct`, `ciborium`, `flate2`, `futures-util`, `hex`, `hkdf`, `hmac`, `log`, `ml-kem`, `p256`, `passauf`, `rand_core`, `reqwest`, `ring`, `rusqlite`, `rustls`, `rustls-pki-types`, `serde`, `serde_json`, `sha2`, `sha3`, `thiserror`, `tokio`, `tokio-rustls`, `tokio-stream`, `uniffi`, `url`, `webpki-roots`, `x25519-dalek`, `zeroize` |
| Rust build | 0 | — |
| Rust development | 3 | `axum`, `http-body-util`, `tower` |
| npm runtime | 2 | `firebase-admin`, `firebase-functions` |
| npm development | 2 | `typescript`, `wrangler` |
| Go direct modules | 0 | — |

The inventory lists direct manifest dependencies; the source-line total includes transitive packages resolved for the runtime. See [docs/security/cbom.cdx.json](../docs/security/cbom.cdx.json) and `npm run bom:generate` for the full CycloneDX 1.6 SBOM/CBOM.
