# Direct dependency inventory

Snapshot: `2026-12-06` / commit `ce31077`

Runtime dependency source: 2,854,965 lines total (148,028 npm, 2,706,937 Rust; 30 npm packages, 293 Rust crates in the resolved runtime graph).

| Scope | Count | Direct dependencies |
| --- | ---: | --- |
| Rust runtime (incl. vendored) | 37 | `aes-gcm`, `async-trait`, `axum`, `base64ct`, `camellia`, `chacha20poly1305`, `ciborium`, `flate2`, `fn-dsa`, `futures-util`, `getrandom`, `hex`, `hkdf`, `hmac`, `log`, `ml-kem`, `p256`, `passauf`, `reqwest`, `ring`, `rusqlite`, `rustls`, `rustls-pki-types`, `serde`, `serde_json`, `sha2`, `sha3`, `slh-dsa`, `thiserror`, `tokio`, `tokio-rustls`, `unicode-normalization`, `uniffi`, `url`, `webpki-roots`, `x25519-dalek`, `zeroize` |
| Rust build | 0 | — |
| Rust development | 3 | `axum`, `http-body-util`, `tower` |
| npm runtime | 9 | `@digitalbazaar/bbs-2023-cryptosuite`, `@digitalbazaar/bls12-381-multikey`, `@digitalbazaar/credentials-context`, `@digitalbazaar/data-integrity`, `@digitalbazaar/data-integrity-context`, `@digitalbazaar/multikey-context`, `jsonld-signatures`, `jsqr`, `qrcode-generator` |
| npm development | 3 | `@types/node`, `typescript`, `wrangler` |
| Go direct modules | 0 | — |

The inventory lists direct manifest dependencies; the source-line total includes transitive packages resolved for the runtime. See [docs/security/cbom.cdx.json](../docs/security/cbom.cdx.json) and `npm run bom:generate` for the full CycloneDX 1.6 SBOM/CBOM.
