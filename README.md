# Send

**English** · [日本語](docs/README-ja.md)

**Sorane Send is a working prototype for cryptographic agility in distributed
document delivery.** It is not production-ready. Use synthetic data and test
keys when evaluating the public demo, clients, and relays.

The prototype exercises algorithm selection across signed endpoint manifests,
COSE envelopes, and relays. It uses X-Wing as the preferred key encapsulation
mechanism, includes a P-256 fallback for recipients with only classical keys,
and uses ES256 by default for signing. The TypeScript library exercises
SLH-DSA and FN-DSA as experimental signature options. Algorithm availability
varies by implementation. [Protocol design](docs/design/distributed-document-delivery.md)

The relay implements `/api/delivery/v1` for signed endpoint manifests, recipient
discovery, encrypted envelopes and blobs, and delivery threads.
[Project site and developer guides](https://send.sorane.dev) · [日本語サイト](https://send.sorane.dev/ja/)

## Validation status

- Lean 4 checks selected protocol invariants in explicit models, including
  algorithm selection, recipient binding, storage authorization, and byte
  accounting. Cross-language and adapter tests exercise the implementations.
- Local multipart tests verified 6 MiB transfers between TypeScript, Go, and
  Rust with a simulated S3 service. Android and Swift SDK tests, the Android
  debug build, the iOS Simulator build, and the Web bucket selection screen
  were checked.
- Production readiness still requires independent security review,
  physical-device transfer testing, 5 GB and 10 GB transfers against each
  intended S3 provider, and operational validation of concurrent load,
  failure recovery, and credential rotation.

## Local development

Use Node.js 22.

```sh
npm ci
npm test
npm run check:worker
```

Run a relay backed by SQLite and the local filesystem:

```sh
npm run build
npm start
```

The container listens at `http://localhost:8080` by default. Set `DB_PATH` and
`BLOB_DIR` for persistent storage. Build its image from the repository root
with `docker build -f deploy/container/Dockerfile .`. In a separate shell, run
`node examples/quickstart.mjs` to deliver and acknowledge a synthetic document.

Run the Cloudflare adapter with `npm run dev:worker` for local SQLite Durable
Object and R2 emulation. This repository's Wrangler configuration describes
a separate Worker and bucket. The legacy Docs and Spot hosts and their stored
data require a separate cutover.

Build the product and developer pages with `npm run build:site`. The build
renders the API reference from the checked-in OpenAPI and publishes both
schema files alongside it. The published OpenAPI points to the local relay.
To deploy the site to the configured Cloudflare account,
build the site and use `npx wrangler deploy` with the `send-relay-blobs` bucket
available.

The Firebase adapter in [deploy/firebase](deploy/firebase) provides the relay
and thread stores backed by Firestore. Firebase configuration is in
[firebase.json](firebase.json). Initialize Firebase for a target project
before deploying. This adapter stores blob metadata in Firestore and keeps direct-upload blob
bytes in memory. Configure S3-compatible storage for persistent blob bytes.

## Large files on S3-compatible storage

The TypeScript relay can issue presigned URLs for an existing private S3-compatible
bucket. Set `S3_ENDPOINT`, `S3_BUCKET`, `S3_ACCESS_KEY_ID`,
`S3_SECRET_ACCESS_KEY`, and `S3_REGION` (the default is `auto`, suitable for R2).
Path-style URLs are the default. Set `S3_FORCE_PATH_STYLE=false` for endpoints
that use virtual-hosted bucket names. When sending from a browser, configure CORS
for the application's origins and signed request headers, and expose `ETag` for
multipart PUT responses. Configure a bucket lifecycle rule to abort incomplete
multipart uploads left behind by interrupted clients.

| TypeScript relay environment variable | Default | Applies to |
| --- | ---: | --- |
| `BLOB_MAX_DIRECT_BYTES` | 25 MiB | One direct relay PUT, buffered on upload |
| `BLOB_MAX_PRESIGN_BYTES` | 5 GiB | One presigned PUT, capped at 5 GiB |
| `BLOB_MAX_MULTIPART_BYTES` | 5 TiB | Declared size of a multipart ciphertext object |
| `BLOB_MAX_BYTES_PER_KEY` | 200 MiB | Total recorded ciphertext bytes per sending key |
| `BLOB_MAX_TOTAL_BYTES` | 10 GiB | Total reservations and local blobs for the Node container |

Set limits in positive integer bytes. The multipart, per-key, and
deployment-wide reservations apply alongside the provider's object and part
limits. [Amazon S3 multipart limits](https://docs.aws.amazon.com/AmazonS3/latest/userguide/qfacts.html)
· [Cloudflare R2 limits](https://developers.cloudflare.com/r2/platform/limits/)

Enabling per-account buckets on Node or Cloudflare Workers sets the shared
plaintext file limit to 10 MB and the default custom-bucket limit to 5 GB.
Operators can enable 10 GB for buckets they have verified. These are configured
limits. The adapter limits in the table apply independently.

The TypeScript client `sealAndDeliverDocumentAuto` accepts a `Blob` or `File` as
`source`, or a `ReadableStream<Uint8Array>` or byte iterable with its exact
plaintext `size`. Multipart transfers from these inputs read and encrypt the
source once. The receiver can use `downloadBlobToWritable` with the opened
envelope's document ID and blob reference to incrementally validate and decrypt
the download into a writable destination. Use an output that commits on close
if partial data must stay unavailable. Use ciphertext chunks of at most 64 MiB
when interoperating across SDKs. Multipart document
delivery reserves a storage ID and puts the ciphertext digest in
`BlobRef.cipher_sha256`. The encrypted envelope carries `blob_ref` at the
top level and is submitted to the relay that issued the upload reservation.

Android, SendKit, Rust, and Go support the same multipart format and bucket
management API. Android, SwiftUI SendApp, and the web app can select and manage
buckets, send attachments, and save downloads after verification. The Rust
CLI exposes `send-file`, `save-file`, and `storage-*`. The TypeScript CLI
exposes `file send`, `file save`, and `storage`.

For per-account bucket registration, routing, and upload limits, see the
[custom storage specification](docs/design/custom-s3-storage.md).

## Relay security settings

The Worker persists its receipt-signing key in a Durable Object. Configure
clients to trust the relay issuer DID from an authenticated deployment
configuration, and pass it as the expected issuer when verifying a receipt.
The deployment's current DID is available at
`GET /api/delivery/v1/receipt-issuer`. Older receipts retain the issuer DID
they were signed with.

Outbound notifications require an explicit list of trusted HTTPS hostnames in
`DELIVERY_NOTIFICATION_HOSTS` (comma-separated, default HTTPS port, no
wildcards). Previously registered endpoints outside the list are skipped.
The Rust relay rejects reserved and verified aliases, and deliveries that
require OID4VP, until it has an issuer-backed credential verifier. The Rust
client bounds DEFLATE expansion at 64 MiB and applies a 200× ratio cap with
a 1 MiB allowance for small messages.

The release uses Workers Builds on `sorane-dev/send`'s `main` branch. The Worker
runs the Node.js 22 tests, type-check and site build before Wrangler deploys.
For pull requests, Workers Builds generates the site and runs a Wrangler
dry run so branch checks can validate packaging without provisioning preview
storage.
Set `DELIVERY_NOTIFICATION_HOSTS` as a Worker runtime variable when enabling
notifications. Enable Rust Webhooks with the same variable on the Rust relay.
S3 presign and issuer-backed OID4VP also require their deployment settings.

Clients should follow the inbox `next_cursor` using the same `since` value
and authenticate each page until the cursor is absent. Upgrade clients that
assumed the full inbox would be returned in one response.

## Protocol

- [Distributed delivery design](docs/design/distributed-document-delivery.md)
- [Full-stack cryptographic agility & Crypto-Break Fire Drill design](docs/design/crypto-agility-and-fire-drill.md)
- [DID and name resolution design](docs/design/did-name-resolution.md)
- [DID management, pairwise anti-spam, and social graph design](docs/design/did-management-and-social-graph.md)
- [AI agent delegation, CLI, MCP, and Skills design](docs/design/agent-delegation-and-mcp.md)
- [Relay OpenAPI](docs/schemas/delivery-relay-v1.openapi.json)
- [Delivery JSON Schema](docs/schemas/delivery-protocol-v2.schema.json)
- [Lean specification](docs/formal/delivery/README.md)

### Cryptographic agility & cross-SDK interoperability matrix

| Algorithm | COSE Alg | Standard Status | TS | Rust | Go | Cross-SDK Interop |
| --- | ---: | --- | :---: | :---: | :---: | --- |
| `X-Wing` (ML-KEM-768 + X25519) | `-65537` | IETF draft (hybrid KEM) | Yes | Yes | Yes | Byte-identical (TS / Rust / Go) |
| `ECDH-ES+HKDF-256` (P-256 fallback) | `-29` | RFC 9053 (Final) | Yes | Yes | Yes | Byte-identical (TS / Rust / Go) |
| `AES-256-GCM` (SPN) | `3` | FIPS 197 / SP 800-38D (Final) | Yes | Yes | Yes | Byte-identical (TS / Rust / Go) |
| `Camellia-256-GCM` (Feistel) | `-65540` | RFC 3713 / SP 800-38D (Final) | Yes | Yes | Yes | Byte-identical (TS / Rust / Go) |
| `ChaCha20-Poly1305` (ARX) | `24` | RFC 8439 (Final) | Yes | Yes | Yes | Byte-identical (TS / Rust / Go) |
| `AES256GCM+Camellia256GCM` (Cascade) | `-65541` | Experimental hybrid | Yes | Yes | Yes | Byte-identical (TS / Rust / Go) |
| `SHA-256` / `SHA3-256` / `KMAC256` | — | FIPS 180-4 / 202 / SP 800-185 | Yes | Yes | Yes | Byte-identical (TS / Rust / Go) |
| `ES256` (ECDSA P-256) | `-7` | RFC 9053 (Final) | Yes | Yes | Yes | Byte-identical (TS / Rust / Go); lifecycle-governed (`verify-only` / `denied` Fire Drill) |
| `SLH-DSA-SHA2-128f` | `-65538` | FIPS 205 (Final) | Yes | Yes | — | Byte-identical keygen/verify (TS ↔ Rust) |
| `SLH-DSA-SHAKE-128f` | — | FIPS 205 (Final) | — | Yes | — | Verified in Rust (SHA-2-free) |
| `FN-DSA-512` (Falcon-512) | `-65539` | **FIPS 206 (Draft)** | Yes *(Round 3)* | Yes *(FIPS 206 draft)* | — | **Broken cross-SDK interop** (TS 1281B sk / 653B compressed sig vs Rust `fn-dsa 0.4.0` 1345B sk / 666B padded sig & pk decode mismatch; retained intentionally as a draft-standard regression test — see [agility design](docs/design/crypto-agility-and-fire-drill.md#6-cross-sdk-regression--interoperability-matrix-ts--rust--go)) |

The interoperable client modules are in [protocol](protocol) (including
standalone discovery and Passkey WebAuthn PRF vault helpers in
[findability.ts](protocol/findability.ts)). A static Web PWA client is built
into `dist/app/` from [site/app](site/app/index.html). Docs-specific Vault,
form, editor and native integration lives in
[Sorane Docs](https://github.com/sorane-dev/docs).

## Rust Runtime & CLI (`crates/`)

Strict, single-binary Rust implementations live in the Cargo workspace:

- `crates/send-types`: validated Newtypes (`Digest32`, `KeyHash`, `EnvelopeId`, `BlobId`, `DidJwk`, `EndpointManifest`, Profile A/B/D/E types)
- `crates/send-crypto`: COSE_Sign1 / COSE_Encrypt (X-Wing + ECDH-ES+HKDF-256), chunked AES-GCM streaming, VC receipts, Profile E delegation/approval/audit-chain v2 crypto, SigV4 presigner
- `crates/send-relay-core`: `RelayStore` trait, `MemoryRelayStore`, notification URL validation, alias normalization, holder-key signature helper, `StreamHub`
- `crates/send-relay-bin`: Axum + bundled SQLite relay server (`PORT=8080`, `DB_PATH`, `S3_*`, `BLIND_READ_TOKEN`), container build at `deploy/rust/Dockerfile`
- `crates/send-client`: `rustls` client library & CLI (`keygen`, `manifest`, `send`, `inbox`, `ack`, `alias-*`, `delegate-grant`, `delegate-verify`, `audit-verify`, `oid4vp-dcql-check`, `oid4vp-session-create`, `oid4vp-verify`)
- `crates/send-crypto-ffi`: UniFFI bindings for Android (Kotlin) and iOS (Swift) exposing COSE/X-Wing, chunked AES-GCM, OID4VP/mdoc verification, and Profile E delegation & HITL approval (`AgentDelegationBridge`)

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo audit
cargo deny check
cargo llvm-cov --workspace --summary-only --fail-under-lines 75
cargo build --release -p send-relay-bin -p send-client
```

## AI Agent Delegation, CLI, MCP Server & Skills (Profile E × Profile D)

AI agents participate without sharing a Principal's root key by using an independent `agent_did`, a Principal-signed `AgentDelegationCredential` (W3C VC v2 + `CoseSign1Proof2024`), scoped relay sessions (`POST /api/delivery/v1/auth/session`), Passkey-protected Web PWA & Android/iOS mobile HITL approval (`ApprovalAttestation`), and a tamper-evident `OrgOpenAuditEntry` v2 hash chain. See [agent-delegation-and-mcp.md](docs/design/agent-delegation-and-mcp.md).

- **Protocol & Relays (TS + Rust)**: [`protocol/agent-delegation.ts`](protocol/agent-delegation.ts), [`protocol/agent-workflow.ts`](protocol/agent-workflow.ts), [`protocol/oid4vp-mdoc.ts`](protocol/oid4vp-mdoc.ts), [`worker/delivery-relay.ts`](worker/delivery-relay.ts), [`crates/send-crypto/src/delegation.rs`](crates/send-crypto/src/delegation.rs), [`crates/send-crypto/src/mdoc.rs`](crates/send-crypto/src/mdoc.rs), [`crates/send-relay-bin/src/router.rs`](crates/send-relay-bin/src/router.rs), and 10 Lean 4 proofs in [`docs/formal/delivery/DeliverySpec/Delegation.lean`](docs/formal/delivery/DeliverySpec/Delegation.lean).
- **OID4VP / ISO 18013-5 (mdoc) & My Number Statutory Guard**: `send_create_oid4vp_request` / `send_verify_oid4vp_response` MCP tools enforce DCQL data minimization, `x5chain` PKIX IACA pinning, 1-time session binding (`bound_nonce` + `expected_holder_did`), Japanese Individual Number statutory + HITL countersign guards, local `pii-vault` isolation from LLM context, and Holder-side mobile wallet escalation (`oid4vp_triage`).
- **Web PWA & Mobile HITL Delegation UI**: [`site/app/index.html`](site/app/index.html) / [`site/app/app.js`](site/app/app.js) (`🤖` modal) and Android/iOS [`AgentDelegationBridge`](sdk/android/send-core/src/main/kotlin/dev/sorane/send/AgentDelegationBridge.kt) / [`AgentDelegationBridge.swift`](sdk/ios/SendKit/Sources/SendKit/AgentDelegationBridge.swift).
- **CLI & Zero-Dependency MCP Server (`mcp/`)**:
  ```sh
  npm run build
  npm run send:cli -- principal init --name alice --relay https://send.sorane.dev/api/delivery/v1
  npm run send:cli -- agent init --profile triage-bot --relay https://send.sorane.dev/api/delivery/v1 --with-decrypt-key
  npm run send:cli -- delegate grant --principal alice --agent-profile triage-bot --label "Triage Bot" --scopes inbox:read,envelope:draft,envelope:send,oid4vp:request,oid4vp:verify --allow-oid4vp-claims org.iso.18013.5.1:age_over_20 --require-approval envelope:send --grant-decrypt --ttl-hours 24 --publish
  npm run send:mcp -- --profile triage-bot
  ```
- **Agent Skills (`skills/`)**: [`sorane-send-operator`](skills/sorane-send-operator/SKILL.md), [`sorane-send-intake-triage`](skills/sorane-send-intake-triage/SKILL.md), [`sorane-send-oid4vp-verifier`](skills/sorane-send-oid4vp-verifier/SKILL.md), [`sorane-send-evidence-auditor`](skills/sorane-send-evidence-auditor/SKILL.md), [`sorane-send-delegation-admin`](skills/sorane-send-delegation-admin/SKILL.md), [`sorane-send-a2a-bridge`](skills/sorane-send-a2a-bridge/SKILL.md), and [`sorane-send-bcp-ops`](skills/sorane-send-bcp-ops/SKILL.md).

## Supply Chain Security (SBOM / CBOM / SLSA L3)

- **SBOM & CBOM (CycloneDX 1.6)**: Generate deterministic SBOM (`sbom.cdx.json`), CBOM (`cbom.cdx.json`), and unified BOM (`bom.cdx.json`) across npm, Cargo, vendored PQC bundles, and digest-pinned container images with `npm run bom:generate`; validate schema, drift against [docs/security/cbom.cdx.json](docs/security/cbom.cdx.json), weak-crypto absence, and workflow/Dockerfile pinning with `npm run bom:check`.
- **SLSA Build Level 3 & Attestations**: Tagged releases (`v*.*.*`) run [`.github/workflows/release.yml`](.github/workflows/release.yml) with GitHub Artifact Attestations (`actions/attest-build-provenance`, `actions/attest`) and an isolated `slsa-framework/actions` SLSA L3 observer workflow.
- **Policies & Verification Guide**: See [SECURITY.md](SECURITY.md), [SLSA / SBOM / CBOM guide](docs/security/slsa-sbom-cbom.md), and [deny.toml](deny.toml).

## Origin and license

The initial sources were extracted from the
[Sorane Docs integration branch](https://github.com/sorane-dev/docs/tree/ddf4e80a2e6515aae03cc235b9f6ab1bece5a134).
Send's original code and specifications are available under your choice of
the [MIT License](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE).
The bundled cryptography in `protocol/vendor` carries its own
[MIT notice](protocol/vendor/noble-post-quantum-LICENSE.txt).
