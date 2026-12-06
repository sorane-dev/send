# KVS Backend, Immutable Containers, and Confidential Computing Design

**English** · [日本語](kvs-stateless-containers-ja.md)

> **Status**: Implemented (PRs #23, #25, #26, plus native Rust Valkey TLS and OCI RSA-SHA256 signing). Keeps Cloudflare Workers + Durable Objects SQLite unchanged while providing stateless, RDB-free KVS + object-storage Node and Rust container deployments across all five clouds (Google Cloud, AWS, Sakura Cloud, OCI, and Azure).
> **Related documents**: [Distributed Document Delivery Design](distributed-document-delivery.md) / [Per-account S3 Storage and Large Transfers](custom-s3-storage.md) / [DID Name Resolution Design](did-name-resolution.md) / [Agent Delegation and MCP Design](agent-delegation-and-mcp.md) / [SLSA, SBOM, and CBOM Guide](../security/slsa-sbom-cbom.md) / [Google Cloud Zero-Cost Deploy Guide](../../deploy/gcp/README.md)

---

## 1. Background and Goals

### 1.1 Why Migrate from RDB to KVS
Cloudflare deployments achieve serverless persistence without a standing RDB via SQLite-backed Durable Objects. On other clouds (including the five Japanese Government Cloud providers), running containers (Cloud Run, ECS Fargate, Container Apps, etc.) faces three issues:

1. **Standing RDB costs**: Managed RDBs (Cloud SQL, RDS, Aurora Serverless, etc.) incur minimum instance or minimum ACU charges even while idle, dominating costs for small-to-medium deployments and BCP standby nodes.
2. **Single-node constraints in current containers**: Both the Node container ([`deploy/container/server.mjs`](../../deploy/container/server.mjs)) and the Rust container ([`crates/send-relay-bin/`](../../crates/send-relay-bin/src/main.rs)) assume local SQLite and a local filesystem, preventing horizontal scaling and scale-to-zero.
3. **Domain fit**: soraneSend relays require no relational JOINs or ad-hoc queries. Every access pattern reduces to point key lookups, partition-scoped range scans, compare-and-swap (CAS) conditional updates, and TTL expiration.

### 1.2 Design Principles
1. **Immutable and stateless from day one**: Rather than leaving in-memory state behind and documenting single-replica caveats across 5 clouds × 2 runtimes (Node / Rust), design containers to be fully stateless with a read-only root filesystem from the outset.
2. **Lowest common denominator across 5 clouds (Single-Table Ordered Conditional KVS)**: Build the reference implementation first on **Google Cloud (Cloud Run + Firestore + GCS)**, while strictly avoiding Firestore-specific query primitives (`array-contains`, arbitrary field aggregations) so subsequent AWS, Sakura, OCI, and Azure deployments only require thin backend drivers.
3. **Byte-compatible KVS schema between Node and Rust**: Share the exact same KVS key layout, serialization, and TTL semantics across Node and Rust relays so both runtimes can interoperate or perform zero-downtime cutovers over the same backend.
4. **Confidential Computing (TEE) readiness for Rust**: Use a minimal immutable static Rust binary as the standard image so it runs unchanged on standard containers and Confidential Computing (AMD SEV-SNP / Intel TDX) environments, enabling optional hardware-backed key release and remote attestation.
5. **Non-goal**: Inter-relay database synchronization remains explicitly out of scope (the Shared-Nothing / DTN model is preserved).

---

## 2. Audit of Current Container Implementations

### 2.1 In-Memory State Blocking Statelessness (TS & Rust)

| State | Current location | Issue | Target in immutable design |
| :--- | :--- | :--- | :--- |
| **Receipt signing key (`relaySigningKey`)** | [`deploy/container/server.mjs`](../../deploy/container/server.mjs#L654-L672) (omitted → ephemeral key per boot)<br>[`crates/send-relay-bin/src/main.rs`](../../crates/send-relay-bin/src/main.rs#L44) | `GET /receipt-issuer` DID rotates on every restart/replica, breaking pinned client verification | Secret Manager / KMS / env injection (or KVS `put_if_absent`) |
| **Short-lived sessions (`sdd_sess_*`)** | TS: [`storeAuthSessions`](../../worker/delivery-relay.ts#L483-L492) (`WeakMap`)<br>Rust: [`DelegatedSessionStore`](../../crates/send-relay-bin/src/router.rs#L70-L98) (delegated sessions in memory) | Requests landing on another replica fail with `401` | KVS (unified normal + Profile E delegated sessions, 5-min TTL) |
| **PoP JWT `jti` / OID4VP nonces** | TS: [`worker/vc-verifier.ts`](../../worker/vc-verifier.ts#L738-L750) (in-memory `Map`)<br>Rust: `oid4vp_nonces` table (no TTL, unbounded growth) | Cross-replica replay blind spot / unbounded table growth | KVS `put_if_absent` (5-min TTL) |
| **Rate limiter** | Node: missing<br>Rust: [`RateLimiter`](../../crates/send-relay-bin/src/router.rs#L276-L309) (in-memory) | Unprotected on Node; multiplied by replica count on Rust | KVS atomic window counter + TTL, or cloud edge (Cloud Armor / WAF) |
| **Fallback blob bytes** | Node: local FS (`createFileBlobStore`)<br>Rust: SQLite `blob_data` table | Not shared across replicas; WAL bloat; exceeds KVS item limits | Object storage (GCS / S3 / etc.) exclusively |

### 2.2 Implementation Bugs and Operational Gaps to Fix
- **Node container ([`deploy/container/server.mjs`](../../deploy/container/server.mjs), [`Dockerfile`](../../deploy/container/Dockerfile))**:
  - Opens 5 separate `DatabaseSync` handles to the same `dbPath`, and `createSqliteDeliveryRelayStore` omits `PRAGMA busy_timeout`.
  - No GC loop for expired `challenges`, `envelopes`, or local blobs (`pruneExpired` is never invoked).
  - Missing inbox cap (256 envelopes, enforced in DO) and thread message cap (200 messages, enforced in DO).
  - `listThreadsForParticipant` performs a full table scan filtered in JS; `createFileBlobStore.sums()` scans all `.owner` files in $O(N)$ on every upload/reservation; `ackRecipient` has an unlocked read-modify-write race.
  - `delivery_envelopes` uses `envelope_id` alone as primary key, risking collisions if a CC envelope is submitted to multiple recipient buckets on the same relay (DO shards per bucket so it does not collide).
  - Hardcodes `http://${host}` and ignores `X-Forwarded-Proto: https`, breaking default `vcAudience` (`url.origin`) behind TLS-terminating proxies.
  - Missing `SIGTERM`/`SIGINT` graceful shutdown.
- **Rust container ([`crates/send-relay-bin/`](../../crates/send-relay-bin/src/main.rs), [`Dockerfile`](../../deploy/rust/Dockerfile))**:
  - `ack_blob_recipient` and `delete_blob` delete `blob_meta` without deleting the corresponding `blob_data` row.
  - `oid4vp_nonces` is never purged in `purge_expired`.
  - Synchronous `Mutex<Connection>` blocks Tokio worker threads; `axum::serve` lacks graceful shutdown.
  - Feature parity gaps vs. TS: Threads API missing, `/storage/buckets` is a `501` stub, `DELETE /blobs/{blob_id}` missing, issuer-backed OID4VP verification missing.
- **Legacy Firebase Functions adapter (removed)**:
  - The legacy `deploy/firebase/firestore-delivery-store.ts` / `firebase.json` adapter lacked transactional `runTransaction` guards (TOCTOU races), stored fallback blobs in an in-memory `Map`, and relied on `array-contains`. It has been removed and consolidated onto the stateless KVS Firestore drivers (`worker/firestore-kv.ts` and `crates/send-relay-bin/src/firestore_kv.rs`) deployed on Cloud Run (`deploy/gcp/`).

---

## 3. Immutable Container Contract

Every cloud container deployment (Node and Rust) conforms to this contract. Local SQLite/memory backends remain available only for local development and unit tests via explicit opt-in (`STORAGE_BACKEND=sqlite|memory`); cloud deployments default to `kvs`.

1. **Read-Only Root Filesystem**: Containers write no persistent state to local disk (`--read-only`, no attached volumes).
2. **Proxy & Origin Resolution**: Production deployments must set an HTTPS `RELAY_PUBLIC_URL`. Signed receipts, OID4VP audiences, storage grants, and notification payloads never derive their origin from `Host`, `X-Forwarded-Host`, or `X-Forwarded-Proto`; an unconfigured local process uses its loopback listener only. Rate-limit identity uses the validated rightmost IP in `X-Forwarded-For` only when `TRUST_PROXY=true` and otherwise uses the TCP peer address; unrelated client-supplied IP headers are ignored. Enable proxy trust only when the relay is reachable exclusively through a proxy that appends or replaces `X-Forwarded-For`.
3. **Graceful Shutdown**: On `SIGTERM` / `SIGINT`, stop accepting new connections, drain in-flight requests within the platform grace window, and close backend clients cleanly.
4. **No Background GC Timers; Protected Maintenance Endpoint**:
   - Expiration of `challenges`, `sessions`, `nonces`, `envelopes`, and `rate_limits` is delegated to **KVS native TTL** (eliminating in-process `setInterval` / `tokio::spawn` sweepers that misbehave under scale-to-zero CPU throttling).
   - External S3 cleanup retries (`maintainCustomUpload` for `AbortMultipartUpload` / `DeleteObject`) are exposed via **`POST /internal/maintenance/storage`**, protected by `MAINTENANCE_AUTH_TOKEN` or cloud IAM OIDC authentication (not exposed on public ingress) and triggered periodically by Cloud Scheduler / EventBridge. Bucket lifecycle rules (abort incomplete multipart after 7 days; expire `envelopes/` after 30 days) serve as the safety net.
5. **Realtime Delivery Boundary (Profile B)**:
   - Cluster-wide notifications rely on **Web Push / CloudEvents Webhook + `GET /inbox` polling**.
   - `GET /inbox/stream` (SSE / WebSocket) and `POST /inbox/ephemeral` default to best-effort intra-instance fanout; cross-instance live streaming and WebRTC signaling are enabled only when an optional Pub/Sub backend (e.g., Valkey / Redis) is configured.
6. **Minimal Digest-Pinned Container Images**:
   - Node container ([`deploy/container/Dockerfile`](../../deploy/container/Dockerfile)): digest-pinned `node:26-alpine` (`USER node`, zero runtime npm dependencies; aligned with the `package.json` Node 26 LTS baseline).
   - Rust container ([`deploy/rust/Dockerfile`](../../deploy/rust/Dockerfile)): digest-pinned `debian:bookworm-slim` (`USER send`, `rustls`, `ca-certificates`); distroless/scratch static builds remain an optional hardening profile for TEE deployments.

---

## 4. Common KVS Abstraction (`KvBackend`) and Object Storage Abstraction

To avoid maintaining 5 × 2 separate full store implementations, storage is split into thin cloud-specific **`KvBackend` / `ObjectStore`** drivers and one shared **`KvRelayStore`** per runtime (TS and Rust).

```mermaid
flowchart TB
    Core["Relay HTTP Core (worker/delivery-relay.ts | crates/send-relay-bin)"]
    Store["Shared KvRelayStore (1 TS + 1 Rust impl; shared schema, Claim Check, caps)"]
    KvIf["KvBackend (Point CAS / GetAndDelete / Partition Range / Bounded Counter)"]
    ObjIf["ObjectStore (Put / Get / Delete / Presign PUT, GET, Multipart)"]

    Core --> Store
    Store --> KvIf
    Store --> ObjIf

    KvIf --> FS["1. Google: Firestore (Single Collection)"]
    KvIf --> DDB["2. AWS: DynamoDB On-Demand (Zero-Dep SigV4)"]
    KvIf --> VK["3. Sakura / Generic: Valkey / Redis (Lua CAS)"]
    KvIf --> OCI["4. OCI: OCI NoSQL On-Demand"]
    KvIf --> AZ["5. Azure: Cosmos DB Serverless"]

    ObjIf --> S3["GCS (HMAC) / S3 / Sakura / OCI (Shared SigV4)"]
    ObjIf --> AZB["Azure Blob Storage (SAS Adapter)"]
```

### 4.1 `KvBackend` Minimal Primitives

| Operation | Conceptual signature | Semantics & requirements |
| :--- | :--- | :--- |
| **Get** | `get(pk, sk) -> Option<KvItem { rev, value, expires_at_ms? }>` | Items with `expires_at_ms <= now` MUST be treated as absent regardless of backend TTL lag (**mandatory read-time TTL filter**) |
| **PutIfAbsent** | `put_if_absent(pk, sk, value, expires_at_ms?) -> bool` | Exclusive create with `rev = 1`; logically expired existing items may be overwritten |
| **CompareAndSwap** | `compare_and_swap(pk, sk, expected_rev, value, expires_at_ms?) -> bool` | Succeeds only if current `rev == expected_rev` (incrementing to `expected_rev + 1`); `expected_rev == 0` aliases `put_if_absent` |
| **GetAndDelete** | `get_and_delete(pk, sk) -> Option<KvItem>` | **Atomic fetch-and-remove**; required for strict single-use `consumeChallenge` |
| **Delete** | `delete(pk, sk) -> bool` / `delete_if_rev(pk, sk, expected_rev) -> bool` | Envelope ACK, alias removal, final CC blob cleanup |
| **QueryRange** | `query_range(pk, { gte_sk?, gt_sk?, lte_sk?, ascending, limit }) -> Vec<KvItem>` | Single-partition `sk` UTF-8 lexicographic range scan (excluding expired items) |
| **AtomicAddBounded** | `atomic_add_bounded(pk, sk, delta, min, max, expires_at_ms?) -> Result<i64, OutOfBounds>` | $O(1)$ atomic bounded counters for `owner_bytes`, `inbox_count`, and `rate_limit` |

### 4.2 Atomicity vs. Eventual Consistency Boundaries (Lean 4 Alignment)

- **Strictly atomic (single-key CAS / `get_and_delete` / `put_if_absent`)**: `Manifest.seq` strict monotonicity, single-use `consumeChallenge`, `Alias` non-hijacking and owner-only deletion, `Receipt` recipient immutability and single `submission_receipt`, exclusive `Blob` ownership and CC reference-count decrement, `StorageRecordStore` state transitions, `jti` / OID4VP nonce replay defense, and `Thread` creation dedup / participant (≤ 16) and message (≤ 200) caps.
- **Atomic reservation with idempotent compensation**: `owner_bytes` quota is reserved via `atomic_add_bounded` before creating `blob#<id>` and rolled back immediately on conflict; quota is released once upon successful deletion of `blob#<id>`.
- **Eventually consistent with repair**: `participant_threads` (`pthr#<bucket>`) is updated after the authoritative `thr#<thread_id>` CAS succeeds and can be reconciled on read.

---

## 5. Shared Node / Rust KVS Key Schema

To ensure byte-level interoperability between Node and Rust relays sharing a KVS instance:

- **Timestamp padding**: 64-bit epoch millisecond timestamps are formatted as **16-character lowercase zero-padded hex** (`0000019b8a12c340`), aligning UTF-8 lexicographic order with numeric ascending order.
- **Key encoding**: Variable identifiers that may contain `#` (`subject`, `alias_key`, `scope`) use unpadded RFC 4648 base64url or SHA-256 hex. Fixed 64-char hex hashes (`key_hash`, `recipient_bucket`, `envelope_id`, `blob_id`) are used verbatim.

| Entity | `pk` | `sk` | `value` (UTF-8 JSON) | `expires_at_ms` (TTL) |
| :--- | :--- | :--- | :--- | :--- |
| **Manifest** | `manifest#<key_hash>` | `_` | `{ "seq": number, "manifest": EndpointManifest }` | None |
| **Account (legacy)** | `account#<b64u(subject)>` | `_` | `AccountBindingRecord` | None |
| **Alias** | `alias#<b64u(alias_key)>` | `_` | `AliasBindingRecord` | None |
| **Challenge** | `chal#<nonce>` | `_` | `{ "bucket": "<hex64>", "expires_at": number }` | `expires_at` (5 min) |
| **Session (normal + delegated)** | `sess#<token>` | `_` | `{ "did", "bucket", "expires_at", "delegated"?, "actor_did"?, "actor_bucket"?, "signing_key_id"?, "delegation_digest"?, "scopes"?: string[] }` | `expires_at` (≤ 5 min) |
| **Replay Nonce / `jti`** | `nonce#<scope>#<sha256_hex>` | `_` | `{ "used": true }` | Issued + 5 min (`exp + skew`) |
| **Inbox Dedup** | `envid#<bucket>#<envelope_id>` | `_` | `{ "received_at": number, "sk": "<ts16>#<envelope_id>" }` | `received_at + 30d` |
| **Inbox Timeline** | `inbox#<bucket>` | `<ts16>#<envelope_id>` | `{ "envelope_id", "recipient_bucket", "received_at", "format": "sdd1"\|"cose_b64u", "inline"?: string, "storage_key"?: string, "byte_length": number }` | `received_at + 30d` |
| **Inbox Count** | `inbox_cnt#<bucket>` | `_` | `{ "count": number }` (cap 256 / 1000; 64/256 unverified-sender stuffing cap enforced across Memory, KVS, SQLite, and DO, PR #97) | Last update + 30d |
| **Receipt** | `rcpt#<envelope_id>` | `_` | `DeliveryReceiptRecord` | Optional (retention policy) |
| **Notification Sub** | `notif#<bucket>` | `<subscription_id>` | `NotificationSubscriptionRecord` (max 8) | None |
| **Blob Metadata** | `blob#<blob_id>` | `_` | `{ "owner", "recipients": string[], "size_bytes", "storage_id"?, "multipart_part_bytes"?, "expires_at"?, "object_key" }` | `expires_at` (paired with object cleanup) |
| **Blob Owner Quota** | `quota#<owner_bucket>` | `_` | `{ "used_bytes": number }` | None |
| **Custom Storage Record** | `srec#<scope>` | `_` | `ProfileSet` (`profile:<owner>`) or `CustomUpload` (`blob:<blob_id>`) | None (optional TTL after `released`) |
| **Storage Maint Queue** | `smaint#<shard_0_15>` | `<due_ts16>#<blob_id>` | `{ "scope": "blob:<blob_id>", "expected_rev": number }` | None (deleted on release) |
| **Thread** | `thr#<thread_id>` | `_` | `DeliveryThreadRecord & { "message_count": number }` | None |
| **Thread Message** | `tmsg#<thread_id>` | `<ts16>#<message_id>` | `DeliveryThreadMessage` | None |
| **Thread Msg Dedup** | `tmsgid#<thread_id>#<message_id>` | `_` | `{ "created_at": number }` | None |
| **Participant Threads** | `pthr#<bucket>` | `<thread_id>` | `DeliveryThreadRecord` (sorted by `updated_at DESC` on read) | None |
| **Rate Limit** | `rl#<client_hash>#<window_min>` | `_` | `{ "count": number }` | Window end + 60 s |
| **Compliance Store (PR #92)** | `comp_susp#all`, `comp_strike#<key_hash>`, `comp_hold#all`, `comp_pres#<kind>#<id>`, `comp_audit_t#<target>`, `comp_audit_a#<actor>`, `comp_admin#head`/`chain`, `comp_abuse#all` | `<kind>#<id>` / `<ts16>#...` / `<seq>` | Suspensions, takedowns, legal holds, preserved evidence, encrypted access audit, CAS-chained admin audit log, verified E2EE abuse reports | Per-record retention / TTL (default 90d for access audit) |
| **Relay Signing Key (opt)** | `sys#receipt_signing_key` | `_` | `RelaySigningKeyPair` (prefer Secret Manager / KMS) | None |

> **Per-bucket envelope dedup**: Scoping dedup to `envid#<bucket>#<envelope_id>` allows the same CC `COSE_Encrypt` envelope to be delivered to multiple recipient buckets on the same relay without colliding.

### 5.1 Claim Check Pattern (Large Inline Envelope Offload)

To keep the protocol's one-shot COSE ceiling (`512 KiB` binary / `700 KiB` `sdd1:` text) intact even on DynamoDB (400 KB item limit) and OCI NoSQL (512 KB limit):

- Configure `KVS_INLINE_ENVELOPE_MAX_BYTES` (default **200 KiB**).
- **`POST /submit`**: Payloads `<= 200 KiB` are stored inline in `inbox#<bucket>`. Larger payloads are written first to `ObjectStore` at `envelopes/<bucket>/<envelope_id>`, and only `storage_key` + `byte_length` are persisted in KVS.
- **`GET /inbox`**: Items carrying `storage_key` are fetched concurrently from `ObjectStore` (at most 8 items per page).
- **`POST /inbox/ack`**: Deletes both KVS entries (`inbox#` and `envid#`) and removes `storage_key` from `ObjectStore` (with a 30-day bucket lifecycle rule as fallback).
- **Fallback Blobs (`PUT / GET / DELETE /blobs/:id`)**: Always stored in `ObjectStore` under `blobs/<blob_id>`, never on local disk or inside KVS.

---

## 6. Five-Cloud Rollout Plan (In Priority Order)

### 6.1 Phase 1 (Reference Implementation): Google Cloud
- **Compute**: Cloud Run (`min-instances=0`, `--read-only`, both Node `node:26-alpine` and Rust `debian:bookworm-slim` verified, deployed by immutable `@sha256:` image digest).
- **KVS**: **Cloud Firestore (Native Mode)** using a single collection `sdd_kv`.
  - Document ID: `${encodeKey(pk)}__${encodeKey(sk)}`.
  - Fields: `{ pk, sk, rev, val, expireAt? }`.
  - **Two composite indexes** ([`deploy/gcp/firestore.indexes.json`](../../deploy/gcp/firestore.indexes.json)): `(pk ASC, sk ASC)` and `(pk ASC, sk DESC)`, plus **one TTL policy** on `expireAt`.
  - All conditional ops (`put_if_absent`, `compare_and_swap`, `get_and_delete`, `atomic_add_bounded`) run inside Firestore transactions (`runTransaction` / REST `beginTransaction` + `commit`).
  - Rust connects via lightweight Firestore REST API v1 + GCP metadata server OAuth2 tokens (avoiding heavy gRPC stacks).
- **Object Storage**: **GCS** via S3-compatible XML API + HMAC credentials, reusing existing SigV4 presign/multipart code.
- **Secrets & Maintenance**: Secret Manager + Cloud Scheduler calling `POST /internal/maintenance/storage` with Cloud Run OIDC IAM authentication (`--oidc-service-account-email`).

### 6.2 Phase 2: AWS
- **Compute**: ECS Fargate / App Runner / Lambda Web Adapter.
- **KVS**: **Amazon DynamoDB (On-Demand)** — single table `sdd_kv` (`pk (S)`, `sk (S)`, `rev (N)`, `val (S)`, `ttl (N)`).
  - **Zero-dependency driver**: Reuses existing SigV4 signers ([`worker/s3-presign.ts`](../../worker/s3-presign.ts), [`crates/send-crypto/src/sigv4.rs`](../../crates/send-crypto/src/sigv4.rs)) against the DynamoDB JSON 1.0 HTTP API (`GetItem`, `PutItem`, `UpdateItem`, `DeleteItem`, `Query`) with no external AWS SDK.
  - `get_and_delete` maps to a single `DeleteItem` with `ReturnValues: ALL_OLD`; `compare_and_swap` and `atomic_add_bounded` map to single conditional `UpdateItem` calls.
- **Object Storage**: **Amazon S3** (native SigV4).
- **Secrets & Maintenance**: AWS Secrets Manager + EventBridge Scheduler.

### 6.3 Phase 3: Sakura Cloud (and Generic On-Prem / VPS)
- **KVS**: **Valkey (Redis-compatible)** — reusable across Sakura Cloud, VPS, and on-prem deployments.
  - Uses Strings/Hashes + `PXAT` TTL for point keys and Sorted Sets (`ZRANGEBYLEX`) for partition range queries.
  - All conditional primitives execute atomically via **Lua scripts (`EVALSHA`)**.
  - Requires `maxmemory-policy noeviction` and AOF persistence so durable records (Manifests, Aliases, Receipts, Custom Storage) are never evicted.
  - Optional Valkey Pub/Sub enables cross-replica SSE / WebSocket / WebRTC signaling without extra infrastructure.
- **Object Storage**: **Sakura Object Storage** (S3-compatible SigV4).

### 6.4 Phase 4: OCI (Oracle Cloud Infrastructure)
- **Compute**: OCI Container Instances / OKE.
- **KVS**: **OCI NoSQL Database Cloud Service (On-Demand)** — single table `(pk, sk, rev, val, expires_at_ms)` with native TTL, `match_version` / IfAbsent conditional writes, and partition range queries.
- **Object Storage**: **OCI Object Storage** (S3-compatible API + Customer Secret Keys).

### 6.5 Phase 5: Azure
- **Compute**: Azure Container Apps (scale-to-zero, read-only FS) or AKS.
- **KVS**: **Azure Cosmos DB for NoSQL (Serverless)** — container `sdd_kv` partitioned by `/pk` (`id = sk`, optimistic concurrency via `_etag`/`rev`, native `ttl`). Preferred over Azure Table Storage due to native TTL and lack of 64 KB property caps.
- **Object Storage**: **Azure Blob Storage** — adds an `ObjectStore` adapter using SAS signing and Block Blob (`Put Block` / `Put Block List`), since Azure Blob does not natively expose an S3 API.

---

## 7. Confidential Computing (TEE) Design for Rust (`send-relay-bin`)

### 7.1 Threat Model and Value Proposition
While COSE E2EE already hides document contents and blob ciphertexts from cloud operators, three sensitive trust boundaries still reside in relay memory at runtime:

| In-memory asset | Threat without TEE | Protection with TEE (AMD SEV-SNP / Intel TDX) |
| :--- | :--- | :--- |
| **1. Per-account S3 credentials**<br>(`S3_CUSTOM_STORAGE_KEY` & decrypted keys) | Host/hypervisor memory dump leaks private S3 keys of all accounts | Attestation-gated KMS key release ensures decryption happens only inside verified TEE builds; memory is hardware-encrypted against the host |
| **2. Receipt signing key (`relaySigningKey`)** | Compromised operator can copy the key and backdate forged delivery receipts | Key stays sealed inside the TEE; Remote Attestation binds `relay_issuer_did` to the measured binary (Verifiable Relay) |
| **3. Blind Directory & OID4VP verifier** | Host-side authz bypass or scraping of `vp_token` identity claims from memory/logs | Hardware measurement attests verifier integrity and isolates PII verification from cloud infrastructure (Sovereign Cloud requirements) |

### 7.2 Why Rust (`send-relay-bin`)
- **Minimal TCB**: A compiled Rust binary + `rustls` on minimal non-root images (`debian:bookworm-slim` default; optional distroless/scratch for TEE) minimizes attack surface and image measurement compared to a Node.js/V8 runtime.
- **Deterministic zeroization**: `zeroize` / `ZeroizeOnDrop` deterministically wipes decrypted S3 credentials, signing keys, and OID4VP claims upon drop (impossible to guarantee in garbage-collected runtimes).
- **End-to-end verifiable stack**: Connects existing **Lean 4 proofs → SLSA Build Level 3 → CycloneDX SBOM/CBOM → PQC (X-Wing) COSE** directly to **TEE Remote Attestation**.

### 7.3 Architecture Integration (Same Binary for Standard & TEE)
1. **Baseline hardening (always on)**: `ZeroizeOnDrop` for secrets, digest-pinned non-root image, strict no-secret/no-PII logging.
2. **Attestation-gated key release (`TEE_KEY_PROVIDER`)**: Targeting **Google Confidential Space / Confidential GKE** first, the Rust binary presents its TEE OIDC attestation token to Workload Identity Federation, which releases Cloud KMS decryption access for `S3_CUSTOM_STORAGE_KEY` and wrapped `relaySigningKey` only when the image digest matches a signed SLSA L3 release and debug mode is disabled.
3. **Remote Attestation endpoint (optional extension)**: When TEE mode is enabled, `GET /api/delivery/v1/attestation?nonce=<hex>` returns the hardware Quote (SEV-SNP / TDX) binding `report_data = SHA-256("sorane.relay.attestation.v1:" || relay_issuer_did || ":" || nonce)` (delimiter-free nonce, matching [`crates/send-relay-core/src/tee.rs`](../../crates/send-relay-core/src/tee.rs) and [`DeliverySpec/KvsStateless.lean`](../formal/delivery/DeliverySpec/KvsStateless.lean)), allowing clients to verify both hardware authenticity and binary provenance before trusting receipts or registering custom S3 buckets.
4. **TLS termination scope**: Behind managed LBs (such as Cloud Run), TLS terminates at the LB so TEE protects keys, verifier logic, and in-memory claims while HTTP metadata transits the LB. Tenants requiring TEE-terminated TLS to protect traffic metadata can deploy the same binary on Confidential VM / Confidential GKE (or AWS Nitro Enclaves) with direct `rustls` TLS termination.

---

## 8. Implementation Status and Verification

All phases (Phases 0–3, full Rust ↔ TS relay parity, Lean 4 formal proofs, and the zero-cost Google Cloud Run deployment kit) are implemented:

1. **Phase 0 — Core statelessness & Rust/TS parity — Completed**: Externalized sessions, `jti`, and rate limiting from TS/Rust cores; brought Rust (`crates/send-relay-bin`) to full parity with the TS relay & OpenAPI (Threads, server-side S3 multipart, custom `/storage/buckets` CRUD, real SD-JWT OID4VP verification, `/accounts/*`, CORS, `SHA-256` fallback blob verification, `DELETE /blobs/{blob_id}`, delegated session persistence, `zeroize`, graceful shutdown) and fixed SQLite/Node bugs (`busy_timeout`, `blob_data` leak, `oid4vp_nonces` TTL, `X-Forwarded-Proto`, inbox/thread caps).
2. **Phase 1 — Google Cloud reference implementation (Node + Rust + Firestore + GCS) — Completed (PR #23, #26)**: Implemented `KvBackend`, shared `KvRelayStore` ([`worker/kvs-store.ts`](../../worker/kvs-store.ts), [`crates/send-relay-core/src/kvs.rs`](../../crates/send-relay-core/src/kvs.rs)), Firestore REST transactional driver ([`worker/firestore-kv.ts`](../../worker/firestore-kv.ts), [`crates/send-relay-bin/src/firestore_kv.rs`](../../crates/send-relay-bin/src/firestore_kv.rs)), S3-compatible `ObjectStore`, `POST /internal/maintenance/storage`, and the free-tier Cloud Run deployment script with OIDC Scheduler auth and digest-pinned deployment ([`deploy/gcp/deploy-cloud-run.sh`](../../deploy/gcp/deploy-cloud-run.sh), [`deploy/gcp/README.md`](../../deploy/gcp/README.md)). Removed the legacy `deploy/firebase/` adapter.
3. **Phase 2 — Rust Confidential Computing (Google first) — Completed (PR #23, #25)**: Implemented Google Confidential Space Unix-socket OIDC attestation, Cloud KMS + STS WIF secret unwrap (`ZeroizedSecret`), and `GET /api/delivery/v1/attestation` in [`crates/send-relay-core/src/tee.rs`](../../crates/send-relay-core/src/tee.rs) and [`crates/send-relay-bin/src/tee_gcp.rs`](../../crates/send-relay-bin/src/tee_gcp.rs).
4. **Phase 3 — Rollout to remaining 4 clouds (Node + Rust) — Completed (PR #25 + native Rust TLS/RSA parity)**:
   - **AWS**: SigV4 DynamoDB driver ([`worker/dynamodb-kv.ts`](../../worker/dynamodb-kv.ts), [`crates/send-relay-bin/src/dynamodb_kv.rs`](../../crates/send-relay-bin/src/dynamodb_kv.rs)) + [`deploy/aws/dynamodb-table.json`](../../deploy/aws/dynamodb-table.json).
   - **Sakura / generic**: Valkey Lua driver ([`worker/valkey-kv.ts`](../../worker/valkey-kv.ts), [`crates/send-relay-bin/src/valkey_kv.rs`](../../crates/send-relay-bin/src/valkey_kv.rs) — both Node and Rust support plain TCP and native `valkeys://` TLS) + [`deploy/sakura/valkey.conf`](../../deploy/sakura/valkey.conf).
   - **OCI**: OCI NoSQL driver ([`worker/oci-nosql-kv.ts`](../../worker/oci-nosql-kv.ts), [`crates/send-relay-bin/src/oci_nosql_kv.rs`](../../crates/send-relay-bin/src/oci_nosql_kv.rs) — both Node and Rust support native RSA-SHA256 HTTP Signatures and Bearer/sidecar auth) + [`deploy/oci/nosql-table.ddl`](../../deploy/oci/nosql-table.ddl).
   - **Azure**: Cosmos DB Serverless driver ([`worker/cosmos-kv.ts`](../../worker/cosmos-kv.ts), [`crates/send-relay-bin/src/cosmos_kv.rs`](../../crates/send-relay-bin/src/cosmos_kv.rs)) + Azure Blob Storage adapter ([`worker/azure-blob-store.ts`](../../worker/azure-blob-store.ts), [`crates/send-relay-bin/src/azure_blob_store.rs`](../../crates/send-relay-bin/src/azure_blob_store.rs)) + [`deploy/azure/cosmos-container.json`](../../deploy/azure/cosmos-container.json).
5. **Verification — Completed**: Conformance and Node ↔ Rust cross-runtime interoperability tests cover all five clouds ([`test/kvs-stateless-containers.test.mjs`](../../test/kvs-stateless-containers.test.mjs), [`test/kvs-aws-dynamodb-and-tee.test.mjs`](../../test/kvs-aws-dynamodb-and-tee.test.mjs), [`test/kvs-multicloud-sakura-oci-azure.test.mjs`](../../test/kvs-multicloud-sakura-oci-azure.test.mjs), plus Rust in-process mock server tests). [`DeliverySpec/KvsStateless.lean`](../formal/delivery/DeliverySpec/KvsStateless.lean) machine-checks 12 theorems (including concrete `Digest32` and delimiter-aware key/TEE `report_data` proofs) with zero `sorry`/`axiom` in CI (`delivery-formal.yml`).

