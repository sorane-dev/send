# Full-Stack Cryptographic Agility and Crypto-Break Fire Drill Design

English · [日本語](crypto-agility-and-fire-drill-ja.md)

This specification extends soraneSend's cryptographic agility beyond KEMs and signatures so that **hash functions, KDFs, and symmetric AEAD ciphers** are all first-class policy-governed primitives.

The goal is **not** to immediately delete SHA-2 or ES256 from the codebase. `AES-256-GCM` remains the CNSA 2.0 / FIPS symmetric standard and `SHA-256` remains a mainstream FIPS default, while **strict NSA CNSA 2.0 compliance requires NIST Category 5 primitives (`SHA-384`/`SHA-512`, `ML-KEM-1024`, `ML-DSA-87`)**. Retaining legacy verifier code is also required to validate historical receipts, audit chains, and `KeySuccessionCert` transitions. Instead, the system keeps algorithms implemented while governing them through a **4-stage lifecycle policy + quantum security level floor (`minQuantumSecurityLevel`)**, **Crypto-Break Fire Drills**, and a strict **CNSA 2.0 profile** that demonstrate safe phase-out, downgrade rejection, and zero-downtime failover.

---

## 1. Agility Scope Boundary

All cryptographic usages are partitioned into two explicit scopes tracked in the CycloneDX 1.6 CBOM ([`docs/security/cbom.cdx.json`](../security/cbom.cdx.json) / [`scripts/generate-bom.mjs`](../../scripts/generate-bom.mjs)):

| Scope | CBOM Property | Coverage | Policy Control |
|---|---|---|---|
| **Sorane Core Protocol** | `send:agility-scope = "protocol-agile"` | `did:jwk` signing, COSE_Sign1 / COSE_Encrypt, KEK derivation, chunked AEAD, `TaggedDigest`, audit chain v2+, local vault KDF, blind aliases, webhook HMAC | Governed by 4-stage lifecycle and family kill switches |
| **External Standard Adapters** | `send:agility-scope = "external-standard-fixed"` | AWS S3 / R2 SigV4 & `x-amz-checksum-sha256`, ISO 18013-5 mdoc / OpenID4VP (`x5chain`, `IssuerAuth`, `DeviceAuth`, JAR, ECDH-ES JWE), OIDC / SD-JWT / JWT-VC, Web Push VAPID (RFC 8292), WebAuthn Passkey (FIDO2), ICAO 9303 ePassport (`passauf`), Android `assetlinks.json` | Fixed by external standards; isolated from core protocol kill switches (with key separation where needed, e.g. independent SD-JWT holder binding keys) |

---

## 2. 4-Stage Algorithm Lifecycle and Transitive Family Meet

The policy engine assigns one of four lifecycle states to every cryptographic family (`sha2`, `sha3`, `blake3`, `aes`, `camellia`, `chacha20`, `ecdsaP256`, `ecdhP256`, `mlKem`, `x25519`, `mlDsa`, `fnDsa`, `slhDsa`):

| State | Mint / Sign / Seal (`canMint`) | Verify / Open (`canVerify`) | Operational / Fire Drill Role |
|---|---|---|---|
| `preferred` | Highest selection priority | Allowed | Active recommended suite or migration target (e.g. `X-Wing`, `ML-DSA-65`, `AES-256-GCM` / `Camellia-256-GCM`, `SHA3-256`) |
| `allowed` | Fallback selection | Allowed | Transition period / interoperability fallback |
| `verify-only` | **Blocked** | Allowed | **Core phase-out & Fire Drill state**: blocks new minting while keeping historical verification and old-key → new-key `KeySuccessionCert` chains valid |
| `denied` | **Blocked** | **Blocked** | Emergency kill switch simulating complete compromise of a family |

### Transitive Family Meet (`effectiveState`)
An algorithm's effective lifecycle state is the strictest state (lattice meet: `denied < verify-only < allowed < preferred`) across all families it depends on:

- `ES256` → `[ecdsaP256, sha2]`
- `SLH-DSA-SHA2-128f` → `[slhDsa, sha2]`
- `SLH-DSA-SHAKE-128f` → `[slhDsa, sha3]`
- `ML-DSA-65` → `[mlDsa, sha3]`
- `FN-DSA-512` → `[fnDsa, sha3]`
- `HKDF-SHA256` → `[sha2]`

Consequently, setting `sha2 = denied` **transitively excludes `SHA-256`, `HKDF-SHA256`, `ES256`, and `SLH-DSA-SHA2-128f`** in one unified policy evaluation.

---

## 3. Full-Stack Provider Registries and Structural Diversity

### 3-1. Symmetric AEAD Structural Diversity (`AEAD_PROVIDERS`)

To avoid single-structure monoculture (SPN-only), the AEAD registry spans distinct mathematical constructions:

| Algorithm | Construction | COSE Alg ID | PoC Role |
|---|---|---|---|
| `AES-256-GCM` | SPN block cipher (128-bit) | `3` (IANA) | Default (CNSA 2.0 / FIPS) |
| `Camellia-256-GCM` | **Feistel block cipher (128-bit)** | `-65540` (private-use) | CRYPTREC / ISO 18033-3. Shares AES's 128-bit block size, reusing the exact GCM framing (96-bit nonce, 128-bit tag, AAD) and chunked blob format |
| `ChaCha20-Poly1305` | ARX stream cipher | `24` (IANA) | Non-block, non-GHASH standard alternative; constant-time without AES-NI |
| `AES256GCM+Camellia256GCM` | **SPN × Feistel cascade** | `-65541` (private-use) | Experimental hybrid AEAD using two independent KDF-derived keys to survive a single-family break |

> **Side-channel note**: Because mainstream CPUs lack hardware Camellia instructions, table-driven software implementations are susceptible to cache-timing attacks. The CBOM marks Camellia software implementations as PoC-grade; production deployments without bitsliced Camellia should prefer hardware-accelerated `AES-256-GCM` or constant-time `ChaCha20-Poly1305`.

### 3-2. Hash & KDF Agility (`HASH_PROVIDERS` / `KDF_PROVIDERS`)

1. **Self-Describing `TaggedDigest`**: Replaces implicit 64-hex strings with algorithm-tagged digests (`{ "alg": "sha-256" | "sha3-256" | "blake3", "value": "<hex>" }` or `"sha3-256:<hex>"`) and algorithm-neutral fields (`plain_digest`, `cipher_digest`, `doc_digest`, `entry_digest`). Legacy `*_sha256` fields remain decoded as `alg: "sha-256"` for backward compatibility. Algorithm-tag mismatches are always rejected even if raw digest bytes match.
2. **Opaque Routing IDs vs. Integrity Digests**: Extends the multipart random-`blob_id` + separate `cipher_digest` pattern so routing/storage keys do not break when hash functions rotate.
3. **KDF Registry**: Abstracts COSE KEK derivation and vault wrapping into `KDF_PROVIDERS` (`hkdf-sha256`, `hkdf-sha3-256`, `kmac256`), signaled via COSE protected headers and `WrappedVaultEnvelope.kdf`.
4. **Audit-Chain Hash Epoch Transitions**: Adds per-entry `hash_alg` and `TaggedDigest` links so an audit chain can transition from `sha-256` (`verify-only`) to `sha3-256` (`preferred`) without breaking continuity or tamper evidence.

### 3-3. `EndpointManifest` Capability Negotiation

```json
{
  "crypto_capabilities": {
    "aead": ["AES-256-GCM", "Camellia-256-GCM", "ChaCha20-Poly1305"],
    "hash": ["sha-256", "sha3-256"],
    "kdf": ["hkdf-sha256", "kmac256"]
  }
}
```

Manifests omitting `crypto_capabilities` default to `aead: ["AES-256-GCM"]`, `hash: ["sha-256"]`, `kdf: ["hkdf-sha256"]` for full v2 compatibility.

---

## 4. Three Crypto-Break Fire Drill Scenarios

1. **Drill 1 — ES256 Verify-Only & Succession Drill**: Set `ecdsaP256 = verify-only` and `mlDsa = preferred` (or `fnDsa = preferred`). New ES256 signing is blocked across envelopes, manifests, receipts, and delegations, while `KeySuccessionCert` verification from an existing ES256 root key to a new PQC root key continues to pass. After migration completes, `ecdsaP256 = denied` enforces full cutoff.
2. **Drill 2 — SHA-2 Kill-Switch Drill**: Set `sha2 = verify-only` or `denied` and `sha3 = preferred`. `SHA-256`, `HKDF-SHA256`, `ES256`, and `SLH-DSA-SHA2-128f` are transitively blocked from minting, failing over to `SHA3-256` + `KMAC256` + `ML-DSA-65` / `FN-DSA-512` while preserving cross-epoch audit-chain verification.
3. **Drill 3 — AES Kill-Switch Drill**: Set `aes = denied`, `camellia = preferred`, `chacha20 = allowed`. Senders automatically select `Camellia-256-GCM` for capable recipients and reject `AES-256-GCM` downgrades.

---

## 5. Phased Implementation Roadmap

| Phase | Scope | Deliverables |
|---|---|---|
| **Phase 1 (Complete)** | Design & Lean 4 | Bilingual design specification and 9 machine-checked theorems in [`DeliverySpec/CryptoAgility.lean`](../formal/delivery/DeliverySpec/CryptoAgility.lean) |
| **Phase 2 (Complete)** | `protocol/`, `docs/schemas/`, `scripts/generate-bom.mjs` | [`protocol/crypto-agility.ts`](../../protocol/crypto-agility.ts) (`AEAD_PROVIDERS`, `HASH_PROVIDERS`, `KDF_PROVIDERS`, `AgilityPolicy`), 3 Fire Drill E2E tests ([`test/crypto-agility-fire-drill.test.mjs`](../../test/crypto-agility-fire-drill.test.mjs)), CBOM `agility-scope` tags |
| **Phase 3 (Complete w/ Draft Interop Matrix)** | `crates/send-crypto`, `interop/go/send` | Rust [`crates/send-crypto/src/agility.rs`](../../crates/send-crypto/src/agility.rs) + [`cose.rs`](../../crates/send-crypto/src/cose.rs) (`Camellia-256-GCM`, `ChaCha20-Poly1305`, Cascade, `KMAC256`, `SLH-DSA`, `FN-DSA-512`), Go [`interop/go/send/agility.go`](../../interop/go/send/agility.go) (`Camellia-256-GCM`, `ChaCha20-Poly1305`, Cascade, `KMAC256`), and cross-SDK regression matrix |
| **Phase 4 (Complete — PQC Rollout & Migration)** | `protocol/`, `worker/` | Fail-closed unknown-algorithm rejection & manifest `agilityPolicy` enforcement (PR #70); `ML-DSA-65` / `FN-DSA-512` / `SLH-DSA` agent DIDs across `agent-workflow`, `agent-delegation`, and `delivery-receipt` (PR #100); `X-Wing` KEM in soraneSpot `COSE_Encrypt0` envelopes (PR #102); `ML-DSA-65` for OID4VP JAR signing/verification and SD-JWT holder key-binding (PR #103); one-click PQC identity migration (`KeySuccessionCert` + `ML-DSA-65` / `X-Wing` manifest) and organization readiness audit in [`protocol/pqc-migration.ts`](../../protocol/pqc-migration.ts) (PR #104) |
| **Phase 5 (Complete — CNSA 2.0 Strict Profile & Rust/Relay ML-DSA)** | `protocol/`, `worker/`, `crates/send-crypto`, `crates/send-relay-bin`, `scripts/generate-bom.mjs` | Implemented `ML-DSA-65` (`-49`), `ML-DSA-87` (`-50`), `ML-KEM-1024` (`-65542`), and `CoseSigner` / `SigningKeyPair` in Rust [`send-crypto`](../../crates/send-crypto/src/cose.rs) with TS ↔ Rust parity; added `SHA-384` / `SHA-512`, `HKDF-SHA384` / `HKDF-SHA512`, variable-length `TaggedDigest`, `createCnsa2Policy()` / `AgilityPolicy::cnsa2_strict()` (`minQuantumSecurityLevel = 5`), ML-DSA relay receipt signing, TLS 1.3-only `rustls`, and `migrateIdentityToPqc({ profile: 'cnsa-2.0' })` |
| **Phase 6 (Complete — Full-Stack Agility Hardening, PR #124)** | `protocol/`, `worker/`, `crates/`, `interop/go/`, `scripts/generate-bom.mjs` | Unified `effectiveAlgorithmState()` across seal/open/verify/succession/audit to prevent `minQuantumSecurityLevel` bypasses; fixed transitive family dependencies (`ECDH-ES+HKDF-256` → `sha2`, Cascade → `sha3`) and fail-closed empty-family checks in Rust/Go; wired `EndpointManifest.crypto_capabilities` and `AgilityPolicy` into Rust & Go seal/open; added `DELIVERY_AGILITY_POLICY` external policy parsing (`parseAgilityPolicy` / `AgilityPolicy::parse`) and `preferred > allowed` KEM selection; eliminated hardcoded crypto in blob chunk AEAD / `TaggedDigest`, Rust Vault (`rekey_vault_bytes` with agile KDF/AEAD), Write-Only PQC compliance sealing (`xwing1:` / `mlkem1024v1:`) & cross-epoch admin audit chains, webhook HMAC, and soraneSpot envelopes; hardened defaults (`fnDsa`, `camellia`, `blake3` default to `denied`, opt-in required); tightened `assessManifestPqcReadiness` for strict CNSA 2.0; added automated CBOM source-coverage drift detection (`checkCbomSourceCoverage`), `CryptoAlgorithmTelemetry`, and separated pure-TS primitives into [`protocol/crypto-primitives-pure.ts`](../../protocol/crypto-primitives-pure.ts) |

---

## 6. Cross-SDK Regression & Interoperability Matrix (TS ↔ Rust ↔ Go)

To preserve full visibility into draft-standard vs. finalized-standard agility behavior, **FN-DSA-512 is retained in both TypeScript and Rust** and tracked via explicit regression tests rather than removed.

| Algorithm | Standard Status | TS | Rust | Go | Cross-SDK Parity | Test Suite |
|---|---|---|---|---|---|---|
| **AES-256-GCM** (`3`) | FIPS 197 / SP 800-38D / **CNSA 2.0** | Yes | Yes | Yes | **Byte-identical (TS/Rust/Go)** | `delivery-protocol.test.mjs`, `cose.rs`, `interop_test.go` |
| **Camellia-256-GCM** (`-65540`) | RFC 3713 / SP 800-38D (Final) | Yes | Yes | Yes | **Byte-identical (TS/Rust/Go)** | `crypto-agility-fire-drill.test.mjs`, `agility.rs`, `agility_test.go` |
| **ChaCha20-Poly1305** (`24`) | RFC 8439 (Final) | Yes | Yes | Yes | **Byte-identical (TS/Rust/Go)** | `crypto-agility-fire-drill.test.mjs`, `agility.rs`, `agility_test.go` |
| **AES×Camellia Cascade** (`-65541`) | Experimental Hybrid | Yes | Yes | Yes | **Byte-identical (TS/Rust/Go)** | `crypto-agility-fire-drill.test.mjs`, `agility.rs`, `agility_test.go` |
| **SHA-384 / SHA-512 / HKDF-SHA384 / 512** | FIPS 180-4 / RFC 5869 / **CNSA 2.0** | Yes | Yes | — | **Byte-identical (TS ↔ Rust)** | `cnsa2-pqc.test.mjs`, `agility.rs` |
| **SHA3-256 / KMAC256** | FIPS 202 / SP 800-185 (Final) | Yes | Yes | Yes | **Byte-identical (TS/Rust/Go)** | `crypto-agility-fire-drill.test.mjs`, `agility.rs`, `agility_test.go` |
| **ML-KEM-1024** (`-65542`) | FIPS 203 / **CNSA 2.0** (Cat. 5) | Yes | Yes | — | **Byte-identical (TS ↔ Rust, 64B seed keygen & seal/open)** | `cnsa2-pqc.test.mjs`, `cose.rs` |
| **ML-DSA-65** (`-49`) | FIPS 204 / RFC 9964 (Cat. 3) | Yes | Yes | — | **Byte-identical (TS ↔ Rust, 32B seed keygen, COSE, receipts, relay)** | `ml-dsa.test.mjs`, `cnsa2-pqc.test.mjs`, `cose.rs` |
| **ML-DSA-87** (`-50`) | FIPS 204 / RFC 9964 / **CNSA 2.0** (Cat. 5) | Yes | Yes | — | **Byte-identical (TS ↔ Rust, 32B seed keygen, COSE, receipts, relay)** | `cnsa2-pqc.test.mjs`, `cose.rs`, `receipt.rs` |
| **SLH-DSA-SHA2-128f** (`-65538`) | FIPS 205 (Final) | Yes | Yes | — | **Byte-identical (TS ↔ Rust)** | `agility.rs` (`slh_dsa_sha2_and_shake_sign_verify_and_match_ts_keygen`) |
| **SLH-DSA-SHAKE-128f** (`-65543`) | FIPS 205 (Final) | Yes | Yes | — | Parity in TS & Rust | `delivery-verify.ts`, `agility.rs` |
| **SLH-DSA-SHA2-256f** (`-65544`) | FIPS 205 (Final, Cat. 5) | Yes | Yes | Policy | Non-lattice Cat. 5 backup + release signing | `delivery-verify.ts`, `agility.rs`, `release-pqc-sign.mjs` |
| **SLH-DSA-SHAKE-256f** (`-65545`) | FIPS 205 (Final, Cat. 5) | Yes | Yes | Policy | SHA-2-free non-lattice Cat. 5 backup + release signing | `delivery-verify.ts`, `agility.rs`, `release-pqc-sign.mjs` |
| **FN-DSA-512** (`-65539`) | **FIPS 206 (Draft)** | Yes *(Round 3)* | Yes *(FIPS 206 draft)* | — | **Divergent (3 gaps measured below)** | `agility.rs` (`fn_dsa_512_rust_roundtrip_and_draft_interop_gap_diagnostic`) |

### Measured FN-DSA-512 Draft Divergences (TS Round 3 vs. Rust `fn-dsa 0.4.0`)
Both implementations pass standalone keygen/sign/verify round-trips, but cross-SDK verification fails due to three concrete draft-evolution differences:
1. **Secret key length**: TS (`protocol/vendor/fn-dsa.mjs`, Falcon Round 3) = **1,281 bytes** vs. Rust (`fn-dsa 0.4.0`, FIPS 206 draft) = **1,345 bytes** (+64-byte embedded `hashed_vrfykey`).
2. **Public key decoding**: Both are **897 bytes**, yet Rust's FIPS 206 draft decoder rejects the TS Round 3 public key encoding at decode time.
3. **Signature framing & domain separation**: TS produces variable-length compressed signatures (**653 bytes** observed), whereas Rust produces fixed **666-byte** padded signatures with `DOMAIN_NONE` / `HASH_ID_RAW` domain separation.

Once NIST finalizes FIPS 206 and upstream TS/Rust libraries converge, the regression test will flip to assert full cross-SDK verification.

---

## 7. Formal Verification Coverage

[`docs/formal/delivery/DeliverySpec/CryptoAgility.lean`](../formal/delivery/DeliverySpec/CryptoAgility.lean) proves the following properties in Lean 4:

- `selectBest_never_mints_restricted`: `verify-only` and `denied` algorithms are never selected for minting.
- `selectBest_prefers_preferred`: When a `preferred` candidate exists, selection never downgrades to `allowed`.
- `sha2_kill_switch_excludes_all_sha2_dependents`: `sha2 = denied` transitively denies `sha256`, `hkdfSha256`, `es256`, and `slhDsaSha2_128f`.
- `aes_kill_switch_selects_camellia`: `aes = denied` fails over deterministically to `Camellia-256-GCM`.
- `cascade_survives_single_family_break`: `AES × Camellia` cascade retains at least one intact family under any single-family break.
- `es256_verify_only_fire_drill`: `ecdsaP256 = verify-only` blocks new ES256 minting, selects `ML-DSA-65`, and keeps `KeySuccessionCert` verification intact.
- `tagged_digest_alg_confusion_rejected`: Mismatched `TaggedDigest` algorithm tags are rejected even under byte equality.
- `audit_chain_epoch_transition_valid` / `audit_chain_epoch_transition_tamper_evident`: Cross-epoch audit transitions validate cleanly and detect tampering across algorithm boundaries.

---

## 8. ONCD / NSA / CISA PQC Readiness Alignment (Dec. 2026 / PP-26-4956 / EO 14412)

- **Post-Quantum Release Artifact Signing**: `.github/workflows/release.yml` produces CNSA 2.0 `SHA384SUMS.txt` and `SHA512SUMS.txt` alongside `SHA256SUMS.txt`, and `scripts/release-pqc-sign.mjs` signs and verifies detached PQC release bundles using `ML-DSA-87`, `SLH-DSA-SHA2-256f`, or `SLH-DSA-SHAKE-256f` when `RELEASE_PQC_SIGNING_KEY_JWK` is configured.
- **Live Traffic Inventory & Readiness API**: Both Worker/TS (`worker/delivery-relay.ts`) and Rust (`crates/send-relay-bin/src/router.rs`) record live manifest cryptographic usage and expose `GET /internal/admin/crypto-readiness` (Bearer admin auth), reporting `active_policy`, `telemetry`, `quantum_vulnerable_observations`, and `external_standard_dependencies` (WebAuthn Passkey P-256 and WebPKI transport certificates).
- **TLS 1.3 + Hybrid PQC Key Exchange**: `send-relay-bin` enables `rustls` `prefer-post-quantum` (`X25519MLKEM768` highest priority) and enforces TLS 1.3-only for Valkey TLS connections.
- **Non-Lattice Category 5 Backup**: Full TS/Rust support for `SLH-DSA-SHA2-256f` (`-65544`) and SHA-2-free `SLH-DSA-SHAKE-256f` (`-65545`) ensures a Category 5 hash-based fallback if structured-lattice assumptions ever weaken.
- **Go SDK CNSA 2.0 Parity**: `interop/go/send` supports Go 1.24 stdlib `ML-KEM-1024` (`-65542`), `hkdf-sha384` / `hkdf-sha512`, and `SHA-384` / `SHA-512` (`ComputeHash`).
