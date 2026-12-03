# Send

Send is the Sorane distributed document delivery relay and client protocol.
The product overview and developer guides are available at
[send.sorane.dev](https://send.sorane.dev). The relay implements `/api/delivery/v1`
for signed endpoint manifests, recipient
discovery, encrypted envelopes and blobs, and delivery threads. The client
seals and opens encrypted documents.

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
before deploying. This adapter uses the relay's in-memory blob store unless
a persistent blob adapter is supplied.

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
- [DID and name resolution design](docs/design/did-name-resolution.md)
- [AI agent delegation, CLI, MCP, and Skills design](docs/design/agent-delegation-and-mcp.md)
- [Relay OpenAPI](docs/schemas/delivery-relay-v1.openapi.json)
- [Delivery JSON Schema](docs/schemas/delivery-protocol-v2.schema.json)
- [Lean specification](docs/formal/delivery/README.md)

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
