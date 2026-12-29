# soraneSend

**English** · [日本語](docs/README-ja.md)

**soraneSend is a working prototype for cryptographic agility and decentralized,
capability-based document delivery.** It is not production-ready. Use synthetic
data and test keys when evaluating the public demo, clients, and relays.

[Open the web app](https://send.sorane.dev/app/) · [Full prototype (Lab)](https://send.sorane.dev/lab/) · [Project site and developer guides](https://send.sorane.dev) · [日本語サイト](https://send.sorane.dev/ja/) · [Protocol design](docs/design/distributed-document-delivery.md) · [DID & Social Graph design](docs/design/did-management-and-social-graph.md)

---

## Architecture overview

soraneSend separates **identity**, **channel establishment**, **cryptographic
transport**, and **relay placement** into composable layers built on uniform
self-certifying `did:jwk` identifiers and signed `EndpointManifest` documents:

### 1. Cryptographic agility & 3-tier data plane (Core)

- **COSE Sign-then-Encrypt envelopes**: every payload is signed (`COSE_Sign1`)
  and encrypted (`COSE_Encrypt`) with external AAD binding the recipient DID,
  document ID, and metadata.
- **Post-quantum-first key selection & full-stack agility**: `X-Wing`
  (ML-KEM-768 + X25519) and `ML-KEM-1024` (FIPS 203 / CNSA 2.0 Cat. 5) are
  preferred KEMs (wrapped exclusively when available to preserve HNDL security,
  including soraneSpot `COSE_Encrypt0` envelopes and Write-Only compliance
  sealing), with `P-256` (`ECDH-ES+HKDF-256`) fallback for classical-only
  recipients. Signing defaults to `ES256`, with `ML-DSA-65` and `ML-DSA-87`
  (FIPS 204 / RFC 9964) supported in parity across TypeScript and Rust (COSE
  envelopes, receipts, relays, OID4VP JAR, SD-JWT holder key-binding, and agent
  DIDs), alongside `SLH-DSA`, draft `FN-DSA` (opt-in), agile AEAD/KDF/hash
  negotiation via `EndpointManifest.crypto_capabilities`, and one-click PQC /
  CNSA 2.0 migration and readiness auditing
  ([`protocol/pqc-migration.ts`](protocol/pqc-migration.ts)). Algorithm
  availability varies by SDK.
- **Three-tier payload transport (Push & Pull)**: inline COSE envelopes
  (`<= 512 KiB` binary), single presigned S3 PUT (`< 10 MiB`), and streaming
  chunked-AEAD multipart (`>= 10 MiB` or custom storage profiles), supporting
  both recipient-hosted Push and sender-hosted Pull (`blob_url` with quarantine
  and dual hash verification).

### 2. Three-tier `did:jwk` & generalized Social Graph (2 primitives × 3 axes)

Rather than introducing multiple DID methods or exposing permanent public
inboxes to spam, soraneSend classifies uniform `did:jwk` identities by role and
lifecycle and collapses channel onboarding into **2 wire primitives × 3 axes**
([full design](docs/design/did-management-and-social-graph.md)):

| Tier | Role | Public Directory | Lifecycle |
| :--- | :--- | :--- | :--- |
| **1. Public / Anchor DID** | Intake entry point & trust anchor (`corp:jp:*`, `web:*`, `github:*`, DNS TXT) | **Yes** | Long-lived (`KeySuccessionCert`) |
| **2. Pairwise Relationship DID** | Persistent 1-to-1 channel & secret anti-spam capability bucket | **No** | Local `revoked` per peer |
| **3. Thread / Ephemeral DID** | Scoped per-case / per-collection channel (e-applications, My Number collection, anonymous consultation) | **No** | `archived` / discarded on close |

- **Capability-based anti-spam & `ContactVault`**: unpublished 256-bit Pairwise
  buckets prevent directory-scraped spam and enable canary tracing with
  localized revocation. Local contacts and channels are stored in a Passkey
  PRF-encrypted `ContactVault` whose multi-device sync uses a **5-state
  Join-Semilattice** (`revoked > archived > active > pending_verification > invited`,
  so revocation always wins) plus orthogonal Last-Write-Wins (LWW) muting and
  privacy-tiered notifications (`standard` shared push vs. `high` strict
  per-bucket isolation).
- **2 primitives (`Invite` / `Knock`) × 3 axes**:
  1. **Establishment Primitive**: **`Invite`** (bounded capability
     `ChannelInvitation` with `max_uses` and expiry; `max_uses > 1` upgrades
     each responder onto a distinct Pairwise DID via `channel.invite-upgrade`)
     or **`Knock`** (public Anchor intake guarded by `submission_policy` →
     authenticated upgrade to a dedicated Pairwise/Thread DID).
  2. **Trust Bootstrap (orthogonal guards)**: OOB / None, Anchor Signature,
     Third-Party Endorsement (`EndorsementAttestation`, no trust escalation),
     **Delegation Proof** (unified Profile E `AgentDelegationCredential` with
     `channel:establish` and `allowed_target_anchors`), and OID4VP / Attribute VC.
  3. **Operational Parameters**: `kind` (`relationship` | `thread`),
     `key_scope` (`personal` | `org_duty` | `role_restricted`), and
     `privacy_tier` (`standard` | `high`).

This single model covers interpersonal messaging, shelter/event QRs,
citizen-initiated e-applications, organization-initiated sensitive collection
(such as Japanese My Number collection with `role_restricted: ["pii_officer"]`),
B2B exchanges, anonymous whistleblowing/consultation, and licensed/family/AI
proxy filing (with mandatory `role: "principal"` key binding and asymmetric
routing).

### 3. Core + Optional Profiles (A–E)

Clients and relays implement `/api/delivery/v1` starting from **Core** and adopt
optional profiles independently:

| Layer | Capabilities | Key endpoints / constructs |
| :--- | :--- | :--- |
| **Core** | `did:jwk`, signed `EndpointManifest`, COSE Sign-then-Encrypt, Inbox, Push/Pull S3 Presign & chunked-AEAD Multipart | `/challenge`, `/auth/session`, `/manifests/*`, `/submit`, `/inbox`, `/inbox/ack`, `/blobs/*` |
| **Social Graph** | 3-tier DIDs, `Invite` / `Knock` establishment, `ContactVault` 5-state sync lattice, Pairwise anti-spam, role-scoped keys | `ChannelInvitation`, `channel.knock`, `channel.accept`, `channel.invite-upgrade`, `EndorsementAttestation` |
| **Profile A: Directory** | Public & tenant-scoped blind alias resolution, OIDC/VC binding, TOFU vault | `/aliases/bind`, `/aliases/resolve` |
| **Profile B: Realtime & Signaling** | Binary COSE WebSocket (DO Hibernation), SSE fallback, Web Push / CloudEvents webhooks, ephemeral WebRTC signaling | `/inbox/stream`, `/inbox/ephemeral`, `/notifications/subscriptions`, `webrtc.*` |
| **Profile C: eDelivery & Workflow** | 3-layer delivery receipt VCs (submission, relay delivery, recipient verification) & formal review threads | `/receipts/:envelope_id`, `/threads*` |
| **Profile D: Identity Authz** | OID4VCI Wallet credential receipt (mdoc) and OID4VP (`SD-JWT VC` / `ISO 18013-5 mdoc`) authorization for Pull datasets & Push intake | `oid4vci.*`, `oid4vp.*`, `submission_policy.require_oid4vp`, `x-delivery-oid4vp` |
| **Profile E: Agent Delegation & Audit** | Scoped `AgentDelegationCredential` (including `channel:establish`), `seq++` instant revocation, Passkey HITL `ApprovalAttestation`, `OrgOpenAuditEntry` v2 hash chain | `/auth/session` (delegated), `agent.approval.*`, CLI / MCP / Skills |

### 4. Cross-stack implementations

| Stack | Path | Scope |
| :--- | :--- | :--- |
| **TypeScript protocol & relays** | [`protocol/`](protocol), [`worker/`](worker), [`deploy/container/`](deploy/container) | Reference COSE/X-Wing/ML-DSA-65/SLH-DSA/FN-DSA, PQC migration & audit, Social Graph, Roster/shelter ops, mdoc/SD-JWT VC issuance, declarative procedure template compiler ([`procedure-template.ts`](protocol/procedure-template.ts)), Profiles A–E, legal compliance & 5-cloud `ComplianceStore`, Node/SQLite, 5-cloud stateless KVS (`worker/firestore-kv.ts`, DynamoDB, Valkey, OCI NoSQL, Cosmos DB), Cloudflare Worker/DO/R2 |
| **Rust runtime, CLI & FFI** | [`crates/`](crates) | Strict single-binary Axum/SQLite & 5-cloud stateless KVS relay (full parity with TS/OpenAPI: server-side S3 multipart, custom `/storage/buckets` CRUD, SD-JWT OID4VP verification, `/accounts/*`, compliance/Write-Only ECIES audit, CORS, SHA-256 fallback blob verification, TEE foundation), `send-client` CLI (with client file safety), `send-crypto` (`social_graph`, `delegation`, `mdoc`, `x509`), offline identity matching ([`send-identity-match`](crates/send-identity-match/README.md)), UniFFI bindings |
| **Go interop SDK & CLI** | [`interop/go/`](interop/go) | Stdlib-only crypto (`crypto/mlkem`, `crypto/ecdh`, `crypto/sha3`), Core, Multipart/S3, OID4VP, Social Graph, Profile E delegation |
| **Android / Kotlin SDK & App** | [`sdk/android/`](sdk/android) | Kotlin/Coroutines SDK, Compose app, NFC physical ID/passport reader, Passkey PRF vault, OID4VP/DC API, Social Graph, Profile E HITL |
| **iOS / macOS Swift SDK & App** | [`sdk/ios/SendKit/`](sdk/ios/SendKit) | Swift `SendKit` + SwiftUI `SendApp` via UniFFI XCFramework, NFC physical card reader, OID4VP, Social Graph, Profile E HITL |
| **Web PWA** | [`site/app/`](site/app/index.html), [`site/spot/`](site/spot/index.html), [`site/lab/`](site/lab/index.html) | Focused civic light-mode app at `/app/` (3-screen, 3-tab encrypted intake forms & disaster evacuee ledger with A4/thermal print sheets, safe inline image/PDF preview, correction/resubmission linking, backup reminders & 3-step shift handoff), account-free respondent pages at `/app/form/` & `/spot/` (3-step guide, receipt card, offline `SPOT1:` QR), and full experimental prototype at `/lab/` (chat, wallet, AI/BYOAI, Profile E HITL, S3 buckets, PQC audit/migration, full multi-role roster UI, APPI/GDPR & abuse reports) sharing the same `sorane-send-vault` IndexedDB store |
| **AI Agent CLI, MCP & Skills** | [`mcp/`](mcp), [`skills/`](skills) | Zero-dependency MCP server (`send_*` 13 tools + `roster_*` 6 tools, OAuth-protected HTTP transport), principal/agent/delegation CLI, 7 operational Agent Skills |
| **Lean 4 formal models** | [`docs/formal/delivery/`](docs/formal/delivery/README.md) | 17 executable specification modules with zero-`sorry` / zero-`axiom` proofs |

---

## Validation status

- Lean 4 checks selected protocol invariants in explicit models across **17
  modules**, including algorithm selection and HNDL exclusivity, recipient
  binding, directory non-interference, BCP survivability, atomic-step
  interleaving & split-phase TOCTOU analysis, Dolev-Yao adversary bounds,
  timestamped thread status semilattice, generalized mid-stream chunked AEAD
  framing, OID4VP authorization, Profile E delegation (including MCP HTTP OAuth
  double-attenuation & A2A task/receipt binding) and audit chains, custom S3
  storage, **25 zero-`sorry` theorems** in
  [`DeliverySpec/SocialGraph.lean`](docs/formal/delivery/DeliverySpec/SocialGraph.lean),
  5-cloud stateless KVS / Claim Check / delimiter-aware TEE attestation binding
  in [`DeliverySpec/KvsStateless.lean`](docs/formal/delivery/DeliverySpec/KvsStateless.lean),
  CNSA 2.0 quantum-floor / Fire Drill / Vault rekey invariants in
  [`DeliverySpec/CryptoAgility.lean`](docs/formal/delivery/DeliverySpec/CryptoAgility.lean),
  **16 zero-`sorry` theorems** in
  [`DeliverySpec/Roster.lean`](docs/formal/delivery/DeliverySpec/Roster.lean),
  Legal Hold / Write-Only sealing / abuse-report invariants in
  [`DeliverySpec/Compliance.lean`](docs/formal/delivery/DeliverySpec/Compliance.lean),
  and procedure-template policy preservation / review-separation invariants in
  [`DeliverySpec/ProcedureTemplate.lean`](docs/formal/delivery/DeliverySpec/ProcedureTemplate.lean).
- Cross-language and adapter tests exercise the TypeScript, Rust, Go, Android,
  and Swift implementations, including the Social Graph state machine and
  delegation guards.
- In the local OIDF HAIP 1.0 suite, Send's OpenID4VCI mdoc Wallet passed
  all 23 modules in each wallet-initiated and issuer-initiated offer variant.
  OpenID4VP testing covered presentation of the same issued mdoc by Send
  Wallet and verification of mdoc and SD-JWT VC. Modules requiring visual
  evidence finished in `REVIEW` with screenshots attached.
  [Conformance results and scope](docs/conformance/openid4vc.md).
- Local multipart tests verified 6 MiB transfers between TypeScript, Go, and
  Rust with a simulated S3 service. Android and Swift SDK tests, the Android
  debug build, the iOS Simulator build, and the Web bucket selection screen
  were checked.
- Automated operational drills (`npm run ops:drill`) verify 32-way parallel
  PQC delivery/inbox/ACK load, `KeySuccessionCert` rotation with `seq` rollback
  rejection and Profile E `seq++` instant revocation, SQLite WAL crash/restart
  recovery, and constant-memory streaming chunked-AEAD multipart transfer (32
  MiB default on a file-backed S3 simulator, with `--s3-endpoint`/`--s3-bucket`
  flags for live 5 GB / 10 GB runs). Cross-stack version and release-artifact
  alignment is enforced by `npm run release:check` (see
  [`CHANGELOG.md`](CHANGELOG.md) and
  [Production Readiness & Operational Runbook](docs/operations/production-readiness.md)).
- Production readiness still requires independent security review,
  physical-device transfer testing, 5 GB and 10 GB transfers against each
  intended S3 provider, and sustained staging-cluster validation of concurrent
  load, failure recovery, and credential rotation.

## Project metrics

The charts track first-party implementation and test code size across stacks and multi-stack test coverage (Rust, TypeScript / Node.js, and Go). See the [measurement scope](metrics/README.md) and [dependency inventory](metrics/dependency-inventory.md) for details.

![Codebase growth: implementation and test source lines](metrics/code-size.svg)

![Multi-stack test coverage over time](metrics/coverage.svg)

## Local development

Use Node.js 26 LTS.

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

### soraneSpot roster intake

The [TypeScript intake SDK](protocol/spot-intake.ts) uses the Send delivery
relay for account-free form responses. The organizer signs a form with its
own intake key and publishes a signed recipient manifest. The respondent
uses the organizer DID obtained through a trusted channel to verify the
invitation. The first load fetches the manifest. Once the form is loaded,
the respondent can prepare an encrypted response offline and retain the same
ciphertext for QR handoff or online retry.

The collector can decrypt scanned responses offline or collect from both
paths. Response QR codes use Base45 in QR alphanumeric mode and carry the
same encrypted envelope as an online submission. Use the envelope ID as
the key when merging rows across batches.
Send the relay acknowledgment after saving the accepted rows. A response
authenticates its ephemeral key, so a name entered in the form is
self-reported. Use short text fields for the QR path. The SDK checks the
actual encoded size against the capacity of one byte-mode version 40-L QR.

The organizer PWA at `/app/` focuses on encrypted intake forms and disaster
evacuee ledgers (while `/lab/` preserves the full experimental prototype) and
both share the same encrypted IndexedDB vault (`sorane-send-vault`). The vault
migrates the previous localStorage format at unlock. A single IndexedDB
transaction commits the encrypted account and the encrypted COSE bytes of large
signed roster events. The app verifies the embedded event on read and reuses
the stored bytes across review updates. Portable backups still contain complete
events and inline files.

Run `npm run test:e2e` for the 5 zero-dependency headless Chromium E2E checks
covering `/lab/`, `/app/`, `/app/` ↔ `/spot/` `SPOT1:` QR round-trip, E2EE
image/PDF inline preview with correction/resubmission linking, and Passkey PRF
unlock / fresh-terminal backup restore / `/lab/` vault interoperability. Run
`node --test test/browser/local-passkey.mjs` (Playwright) to exercise Passkey
PRF and passphrase fallback on both `/lab/` and `/app/`.

To exercise storage limits locally, run the following with a Playwright
Chromium installation or set `SEND_TEST_CHROMIUM` to a Chrome executable.
The test uses separate applicant contexts, a local in-memory relay and
two collections of 50 responses with 256 KiB synthetic attachments.
It reopens the vault, restores a backup and compares each downloaded file.

```sh
npm run build:site
SEND_TEST_FORM_COUNT=100 node --test --test-name-pattern='capacity:' test/browser/procedure-intake.mjs
```

With the local relay running, the example writes synthetic invitation and
response QR payloads and a UTF-8 roster CSV for opening in soraneDocs.

```sh
mkdir spot-example-output
node examples/spot-roster.mjs spot-example-output
```

The evaluation page at `/spot/` accepts a pasted invitation or a QR image.
Open the form while online and wait for the offline-ready message. The
browser keeps the verified form and any unsent ciphertext in IndexedDB.
It retries a pending response when connectivity returns while the page
is open, or when the page is next opened online. While the response is
queued, the respondent can display its QR or download the encrypted file.
Acceptance on the page means relay acceptance. The organizer runs the
collector and imports the resulting CSV into soraneDocs.

For an interactive local test, start `npm run dev:worker` and use a fresh
output directory. The example writes the invitation and trusted recipient
DID, waits for one response, then writes `roster.csv` and acknowledges it.

```sh
mkdir spot-browser-output
node examples/spot-roster.mjs spot-browser-output http://127.0.0.1:8787 --browser
```

Run the Cloudflare adapter with `npm run dev:worker` for local SQLite Durable
Object and R2 emulation. This repository's Wrangler configuration describes
a separate Worker and bucket. The legacy Docs and Spot hosts and their stored
data require a separate cutover.

Build the product and developer pages with `npm run build:site`. The build
renders the API reference from the checked-in OpenAPI and publishes both
schema files alongside it. The [API catalog](https://send.sorane.dev/.well-known/api-catalog)
links to the OpenAPI (public evaluation and local endpoints), protocol schema,
and developer guides.
To deploy the site to the configured Cloudflare account,
build the site and use `npx wrangler deploy` with the `send-relay-blobs` bucket
available.

Google Cloud / Firestore deployments are consolidated onto the stateless KVS
container architecture ([`worker/firestore-kv.ts`](worker/firestore-kv.ts) for
Node.js and [`crates/send-relay-bin/src/firestore_kv.rs`](crates/send-relay-bin/src/firestore_kv.rs)
for Rust) paired with GCS S3-compatible storage on Cloud Run. The legacy
Firebase Functions adapter (`deploy/firebase/`, `firebase.json`) has been
removed; use [`deploy/gcp/deploy-cloud-run.sh`](deploy/gcp/deploy-cloud-run.sh)
and see [`deploy/gcp/README.md`](deploy/gcp/README.md).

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
The Rust relay verifies SD-JWT OID4VP presentations (holder key-binding, nonce,
audience, and issuer JWKS/trust policy), enforces `SHA-256` content addressing
on fallback `PUT /blobs/:blob_id`, provides CORS headers, `/accounts/*`,
server-side S3 multipart orchestration, and custom `/storage/buckets` CRUD in
parity with the TypeScript relay and OpenAPI specification. The Rust client
bounds DEFLATE expansion at 64 MiB and applies a 200× ratio cap with a 1 MiB
allowance for small messages.

The release uses Workers Builds on `sorane-dev/send`'s `main` branch. The Worker
runs the Node.js 26 LTS tests, type-check and site build before Wrangler deploys.
For pull requests, Workers Builds generates the site and runs a Wrangler
dry run so branch checks can validate packaging without provisioning preview
storage.
Set `DELIVERY_NOTIFICATION_HOSTS` as a Worker runtime variable when enabling
notifications. Enable Rust Webhooks with the same variable on the Rust relay.
Set `DELIVERY_AGILITY_POLICY` to a preset name (`default` or `cnsa-2.0`) or a
JSON policy object to enforce cryptographic agility rules at runtime (including
manifest signature verification, webhook HMAC selection, and algorithm-usage
telemetry). S3 presign and issuer-backed OID4VP also require their deployment
settings.

The PWA Wallet can publish a verified alias using an OIDC authorization code
flow on the TypeScript relay. See [OIDC registration setup and tests](docs/conformance/oidc-registration.md).

For direct ID Token binding, configure `OIDC_AUDIENCE` (the TypeScript relay also accepts
`GOOGLE_OAUTH_CLIENT_ID`). Non-Google providers require
`OIDC_TRUSTED_ISSUERS`, a JSON object mapping provider names to issuer URL
lists, and the corresponding public keys in `VC_TRUSTED_ISSUER_JWKS`. The Rust
relay also requires the configured Google issuer key. Before requesting an
ID token, call `GET /challenge?purpose=oidc&recipient_bucket=<subject key hash>`
and pass the returned nonce to both the provider's authorization request and
the relay's `expected_nonce`. A token can only bind that DID once. Changing the
DID of an already-bound alias requires the signed key-succession flow.
Bindings created before the hardened verification rules retain their DID
association. To restore a verified trust level or use legacy account lookup,
repeat the verification with the original DID.

For an intake policy with `min_trust_level`, authenticate the sender and
include its verified relay alias in `x-delivery-sender-alias` for an IdP/VC
threshold. For `pow_difficulty`, obtain a challenge with `purpose=pow` for
the recipient. Send `<nonce>:<hex solution>` in `x-delivery-pow`. The
SHA-256 digest of the UTF-8 string
`sorane.delivery.pow.v1:<recipient key hash>:<HTTP method>:<HTTP pathname>:<nonce>:<hex solution>`
must start with the specified number of zero bits. Proofs are single-use.
Provide fresh proofs for each recipient or operation. Use HTTP for a
restricted recipient; binary WebSocket frames carry no intake proofs.
Reconnect streams with fresh authentication at least every five minutes.
All relay stores (Cloudflare DO, Memory, 5-cloud KVS, and SQLite) enforce a
64/256 unverified-sender inbox stuffing cap (reserving 192 of 256 slots for
senders with a verified binding who present their alias). Binding an alias via
`/aliases/bind` or `/accounts/bind*` requires root challenge/session PoP, and
self-asserted bindings on reserved `web:` and `matrix:` namespaces are rejected.

Receipt identity includes the recipient bucket. When the same ciphertext
was sent to multiple recipients, supply `recipient_bucket` in receipt
lookup. Repeating an ACK returns the original signed receipt if one exists.

Clients should follow the inbox `next_cursor` using the same `since` value
and authenticate each page until the cursor is absent. Upgrade clients that
assumed the full inbox would be returned in one response.

## Protocol

- [Comprehensive architecture & technical guide (Japanese, soraneDocs-ready)](docs/architecture/soranesend-comprehensive-guide-ja.md) · [Overview slides (Marp / PPTX, Japanese)](docs/architecture/soranesend-overview-slides-ja.marp.md) · [Documentation Live Base index (`soraneDocs`)](docs/soranesend-docs.base.md)
- [Distributed delivery design](docs/design/distributed-document-delivery.md)
- [Full-stack cryptographic agility & Crypto-Break Fire Drill design](docs/design/crypto-agility-and-fire-drill.md)
- [DID management, pairwise anti-spam, and social graph design](docs/design/did-management-and-social-graph.md)
- [DID and name resolution design](docs/design/did-name-resolution.md)
- [KVS backend, immutable containers, and Confidential Computing design](docs/design/kvs-stateless-containers.md)
- [Custom S3 storage and streaming transfers](docs/design/custom-s3-storage.md)
- [OID4VP / ISO 18013-5 mdoc & Digital Credentials API](docs/design/oid4vp-mdoc-dc-api.md)
- [In-app guidance and AI assistant design](docs/design/ai-assistant-and-byoai.md)
- [AI agent delegation, CLI, MCP, and Skills design](docs/design/agent-delegation-and-mcp.md)
- [A2A extension (`send-cose-a2a-v1`)](docs/design/send-cose-a2a-v1.md) · [OAuth-protected MCP HTTP transport](docs/design/mcp-http.md)
- [Roster management, QR intake, VC issuance, and AI assistance design](docs/design/roster-management.md) · [Declarative procedure template example (`risai-shomei.procedure.md`)](docs/templates/risai-shomei.procedure.md)
- [Legal compliance, E2EE abuse reporting, and client file safety design](docs/design/legal-compliance-and-safety.md) · [Compliance operations runbook](docs/operations/compliance-runbook.md)
- [Relay OpenAPI](docs/schemas/delivery-relay-v1.openapi.json)
- [Delivery JSON Schema](docs/schemas/delivery-protocol-v2.schema.json)
- [Lean 4 formal specification](docs/formal/delivery/README.md)

### Cryptographic agility & cross-SDK interoperability matrix

| Algorithm | COSE Alg | Standard Status | TS | Rust | Go | Cross-SDK Interop |
| --- | ---: | --- | :---: | :---: | :---: | --- |
| `ML-KEM-1024` (CNSA 2.0 Cat. 5) | `-65542` | FIPS 203 (Final) | Yes | Yes | — | Byte-identical (TS ↔ Rust, 64B seed keygen & seal/open) |
| `X-Wing` (ML-KEM-768 + X25519) | `-65537` | IETF draft (hybrid KEM) | Yes | Yes | Yes | Byte-identical (TS / Rust / Go) |
| `ECDH-ES+HKDF-256` (P-256 fallback) | `-29` | RFC 9053 (Final) | Yes | Yes | Yes | Byte-identical (TS / Rust / Go) |
| `AES-256-GCM` (SPN) | `3` | FIPS 197 / SP 800-38D / CNSA 2.0 | Yes | Yes | Yes | Byte-identical (TS / Rust / Go) |
| `ChaCha20-Poly1305` (ARX) | `24` | RFC 8439 (Final) | Yes | Yes | Yes | Byte-identical (TS / Rust / Go) |
| `Camellia-256-GCM` (Feistel) | `-65540` | RFC 3713 / SP 800-38D (opt-in PoC) | Yes | Yes | Yes | Byte-identical (TS / Rust / Go; `denied` by default, opt-in for Fire Drill) |
| `AES256GCM+Camellia256GCM` (Cascade) | `-65541` | Experimental hybrid (opt-in PoC) | Yes | Yes | Yes | Byte-identical (TS / Rust / Go; `denied` by default, opt-in for Fire Drill) |
| `SHA-384` / `SHA-512` / `HKDF-SHA384/512` | — | FIPS 180-4 / RFC 5869 / CNSA 2.0 | Yes | Yes | — | Byte-identical (TS ↔ Rust) |
| `SHA-256` / `SHA3-256` / `KMAC256` | — | FIPS 180-4 / 202 / SP 800-185 | Yes | Yes | Yes | Byte-identical (TS / Rust / Go) |
| `ES256` (ECDSA P-256) | `-7` | RFC 9053 (Final) | Yes | Yes | Yes | Byte-identical (TS / Rust / Go); lifecycle-governed (`verify-only` / `denied` Fire Drill) |
| `ML-DSA-65` | `-49` | FIPS 204 / RFC 9964 (Final, Cat. 3) | Yes | Yes | — | Byte-identical (TS ↔ Rust; COSE, receipts, relays, OID4VP JAR, SD-JWT KB-JWT, agent DIDs) |
| `ML-DSA-87` (CNSA 2.0 Cat. 5) | `-50` | FIPS 204 / RFC 9964 (Final, Cat. 5) | Yes | Yes | — | Byte-identical (TS ↔ Rust; COSE, receipts, relays) |
| `SLH-DSA-SHA2-128f` | `-65538` | FIPS 205 (Final) | Yes | Yes | — | Byte-identical keygen/verify (TS ↔ Rust) |
| `SLH-DSA-SHAKE-128f` | — | FIPS 205 (Final) | — | Yes | — | Verified in Rust (SHA-2-free) |
| `FN-DSA-512` (Falcon-512) | `-65539` | **FIPS 206 (Draft, opt-in)** | Yes *(Round 3)* | Yes *(FIPS 206 draft)* | — | **Broken cross-SDK interop** (`denied` by default; TS 1281B sk / 653B compressed sig vs Rust `fn-dsa 0.4.0` 1345B sk / 666B padded sig & pk decode mismatch; retained intentionally as a draft-standard regression test — see [agility design](docs/design/crypto-agility-and-fire-drill.md#6-cross-sdk-regression--interoperability-matrix-ts--rust--go)) |

The interoperable client modules are in [protocol](protocol) (including
[`crypto-agility.ts`](protocol/crypto-agility.ts),
[`crypto-primitives-pure.ts`](protocol/crypto-primitives-pure.ts),
[`social-graph.ts`](protocol/social-graph.ts), and standalone discovery / Passkey
WebAuthn PRF vault helpers in [`findability.ts`](protocol/findability.ts)). A
static Web PWA client is built into `dist/app/` from
[site/app](site/app/index.html). Docs-specific Vault, form, editor and native
integration lives in [Sorane Docs](https://github.com/sorane-dev/docs).

## Rust Runtime & CLI (`crates/`)

Strict, single-binary Rust implementations live in the Cargo workspace:

- `crates/send-types`: validated Newtypes (`Digest32`, `KeyHash`, `EnvelopeId`, `BlobId`, `DidJwk`, `EndpointManifest` with `CryptoCapabilities`, Profile A/B/D/E types)
- `crates/send-crypto`: COSE_Sign1 / COSE_Encrypt (`X-Wing`, `ML-KEM-1024`, `ECDH-ES+HKDF-256`; `ES256`, `ML-DSA-65/87`, `SLH-DSA`, draft `FN-DSA`), full-stack `AgilityPolicy` (including `cnsa2_strict()` and `AgilityPolicy::parse`), agile AEAD/KDF/hash negotiation, agile local Vault & `rekey_vault_bytes`, chunked AES-GCM streaming, VC receipts, Social Graph (`Invite`/`Knock`, `ContactVault`, endorsement & proxy channel verification), Profile E delegation/approval/audit-chain v2 crypto, OID4VP/mdoc (`mdoc`, `x509`), SigV4 presigner
- `crates/send-relay-core`: `RelayStore` trait, `KvBackend` / `KvsRelayStore`, `MemoryRelayStore`, notification URL validation, alias normalization, holder-key signature helper, `StreamHub`, TEE attestation primitives
- `crates/send-relay-bin`: Axum + bundled SQLite & 5-cloud stateless KVS relay server (`PORT=8080`, `DB_PATH`, `STORAGE_BACKEND`, `S3_*`, `DELIVERY_BLIND_READ_TOKEN`), full TS/OpenAPI parity (server-side S3 multipart, custom `/storage/buckets` CRUD, SD-JWT OID4VP verification, `/accounts/*`, CORS, SHA-256 fallback blob verification), container build at `deploy/rust/Dockerfile`
- `crates/send-client`: `rustls` client library & CLI (`keygen`, `manifest`, `send`, `send-file`, `save-file`, `storage-*`, `inbox`, `ack`, `alias-*`, `delegate-grant`, `delegate-verify`, `audit-verify`, `oid4vp-dcql-check`, `oid4vp-session-create`, `oid4vp-verify`)
- `crates/send-crypto-ffi`: UniFFI bindings for Android (Kotlin) and iOS (Swift) exposing COSE/X-Wing, chunked AES-GCM, OID4VP/mdoc verification, and Profile E delegation & HITL approval (`AgentDelegationBridge`)
- [`send-identity-match`](crates/send-identity-match/README.md) compares identity attributes offline and finds roster candidates for review.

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

AI agents and human proxies participate without sharing a Principal's root key
by using an independent `agent_did`, a Principal-signed
`AgentDelegationCredential` (W3C VC v2 + `CoseSign1Proof2024`), scoped relay
sessions (`POST /api/delivery/v1/auth/session`), Passkey-protected Web PWA &
Android/iOS mobile HITL approval (`ApprovalAttestation`), and a tamper-evident
`OrgOpenAuditEntry` v2 hash chain. When combined with the Social Graph model,
the same credential authorizes proxy channel establishment (`channel:establish`
+ `allowed_target_anchors`) while binding an active `role: "principal"` key for
asymmetric routing. See [agent-delegation-and-mcp.md](docs/design/agent-delegation-and-mcp.md)
and [did-management-and-social-graph.md](docs/design/did-management-and-social-graph.md).

- **Protocol & Relays (TS + Rust)**: [`protocol/agent-delegation.ts`](protocol/agent-delegation.ts), [`protocol/agent-workflow.ts`](protocol/agent-workflow.ts), [`protocol/social-graph.ts`](protocol/social-graph.ts), [`protocol/oid4vp-mdoc.ts`](protocol/oid4vp-mdoc.ts), [`worker/delivery-relay.ts`](worker/delivery-relay.ts), [`crates/send-crypto/src/delegation.rs`](crates/send-crypto/src/delegation.rs), [`crates/send-crypto/src/social_graph.rs`](crates/send-crypto/src/social_graph.rs), [`crates/send-crypto/src/mdoc.rs`](crates/send-crypto/src/mdoc.rs), [`crates/send-relay-bin/src/router.rs`](crates/send-relay-bin/src/router.rs), and Lean 4 proofs in [`DeliverySpec/Delegation.lean`](docs/formal/delivery/DeliverySpec/Delegation.lean) & [`DeliverySpec/SocialGraph.lean`](docs/formal/delivery/DeliverySpec/SocialGraph.lean).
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

## Evaluate agent-to-agent messaging

- Discover the relay and developer guides through the [API catalog](https://send.sorane.dev/.well-known/api-catalog).
- Use `send_resolve_recipient` with `payload_kind` and `require_pqc: true` to check
  the selected KEM, delegation limits, and approval requirements. Carry the
  PQC requirement to `send_create_draft`. Reusing the draft ID retries the same
  ciphertext. Recipient operators can publish a signed PQC-required policy
  with `principal init --require-pqc`.
- Run the synthetic employment exchange over an actual loopback A2A endpoint
  with `npm run build && node --test test/employment-a2a.test.mjs`.
  The [A2A extension and operator setup](docs/design/send-cose-a2a-v1.md)
  cover the standalone listener, task lifecycle, and encrypted receipts.
- Build the installable stdio MCP package with `npm run pack:mcp`. Install its
  tarball from `artifacts/` and configure the client to invoke
  `send-mcp --profile <name>`. For the OAuth-protected HTTP transport, see
  the [HTTP setup](docs/design/mcp-http.md).
- TypeScript supports `--signing-alg ML-DSA-65` for test principal/agent
  profiles, including RFC 9964 COSE signing and verification. Use compatible
  clients and relays for these profiles.

## Supply Chain Security (SBOM / CBOM / VEX / SLSA L3)

- **SBOM, CBOM & EU CRA VEX (CycloneDX 1.6)**: Generate deterministic SBOM (`sbom.cdx.json`), CBOM (`cbom.cdx.json`), EU CRA VEX (`vex.cdx.json`), and unified BOM (`bom.cdx.json`) across npm, Cargo, vendored PQC bundles, and digest-pinned container images with `npm run bom:generate`; validate schema, drift against [docs/security/cbom.cdx.json](docs/security/cbom.cdx.json), weak-crypto absence, and workflow/Dockerfile pinning with `npm run bom:check`.
- **SLSA Build Level 3 & Attestations**: Tagged releases (`v*.*.*`) run [`.github/workflows/release.yml`](.github/workflows/release.yml) with GitHub Artifact Attestations (`actions/attest-build-provenance`, `actions/attest`) and an isolated `slsa-framework/actions` SLSA L3 observer workflow.
- **Policies, Compliance & Verification Guide**: See [SECURITY.md](SECURITY.md), [SLSA / SBOM / CBOM guide](docs/security/slsa-sbom-cbom.md), [deny.toml](deny.toml), [legal compliance design](docs/design/legal-compliance-and-safety.md), [compliance runbook](docs/operations/compliance-runbook.md), and the offline compliance CLI [`scripts/compliance-ops.mjs`](scripts/compliance-ops.mjs).

## Origin and license

The initial sources were extracted from the
[Sorane Docs integration branch](https://github.com/sorane-dev/docs/tree/ddf4e80a2e6515aae03cc235b9f6ab1bece5a134).
Send's original code and specifications are available under your choice of
the [MIT License](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE).
The bundled cryptography in `protocol/vendor` carries its own
[MIT notice](protocol/vendor/noble-post-quantum-LICENSE.txt).
