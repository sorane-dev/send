# soraneSend Production Readiness & Operational Runbook

**English** · [日本語](production-readiness-ja.md)

> **Status notice**: soraneSend is currently a `0.1.0` working prototype. This runbook defines the automated verification gates already built into the repository and the remaining external/live operational validations required before any production rollout.

## 1. Automated Pre-Release Verification Gates

Run the following checks locally (or verify them in CI) before cutting a release tag or promoting a deployment:

| Gate | Command | What it verifies |
| :--- | :--- | :--- |
| Cross-stack version & artifact gate | `npm run release:check` | Aligns `package.json`, `Cargo.toml` (`workspace.package` + internal crate deps), `mcp/catalog.ts`, `mcp/server.json`, Android `versionName` core SemVer, `CHANGELOG.md`, CBOM, metrics, and runbooks |
| Operational readiness drill & benchmark | `npm run ops:drill` | Runs 4 live protocol drills: (1) 32-way parallel PQC delivery/inbox/ACK load, (2) `KeySuccessionCert` rotation + `seq` rollback rejection + HNDL `X-Wing` exclusivity + Profile E `seq++` instant revocation, (3) SQLite WAL crash/restart recovery + idempotent ACK, (4) constant-memory streaming chunked-AEAD multipart transfer (32 MiB default, file-backed S3 simulator) |
| Web PWA static type check | `npm run check:site` | TypeScript `checkJs` across `site/app/`, `site/lab/`, `site/spot/`, and `site/legal-intake.js` against emitted `protocol/*.d.ts` plus syntax checks on Service Workers |
| Cloudflare Worker type check | `npm run check:worker` | Type-checks `worker/` against Cloudflare Workers runtime types |
| Full Node.js unit & protocol test suite | `npm test` | Protocol, crypto agility, OID4VP/OID4VCI, Social Graph, Profile E delegation, MCP, A2A, compliance, roster merge, and release/ops drills |
| Real-browser PWA & WCAG 2.1 AA E2E | `npm run test:e2e` | Chromium headless E2E covering `/app/` and `/spot/` delivery flows, multi-device lossless roster merge, offline/online recovery, and WCAG 2.1 AA automated audit |
| Supply-chain SBOM & CBOM gates | `npm run bom:check && npm run cbom:accept` | Deterministic CycloneDX 1.6 SBOM/CBOM parity and cryptographic inventory hygiene |
| Rust & Go cross-stack verification | `cargo test --workspace` / `cd interop/go && go test ./...` | Cross-language COSE, X-Wing, ML-DSA, relay parity, and multipart interop |

To collect machine-readable drill output for release evidence logs:

```sh
npm run ops:drill -- --json > ops-drill-evidence.json
npm run release:check -- --json > release-check-evidence.json
```

---

## 2. Live 5 GB / 10 GB S3 & R2 Transfer Verification

Local CI exercises constant-memory streaming multipart transfers with a file-backed S3 simulator (`npm run ops:drill`, default 32 MiB). Before certifying a real object storage provider for production, execute **5 GB (`5120` MiB)** and **10 GB (`10240` MiB)** streaming runs against each target provider.

### Execution Command

```sh
npm run build

# 5 GiB live verification (16 MiB chunks, O(chunkSize) heap)
AWS_ACCESS_KEY_ID="<key>" \
AWS_SECRET_ACCESS_KEY="<secret>" \
node scripts/ops-readiness-drill.mjs \
  --blob-mb 5120 \
  --chunk-mb 16 \
  --s3-endpoint "https://<account-id>.r2.cloudflarestorage.com" \
  --s3-bucket "<staging-bucket>" \
  --s3-region "auto" \
  --json

# 10 GiB live verification
AWS_ACCESS_KEY_ID="<key>" \
AWS_SECRET_ACCESS_KEY="<secret>" \
node scripts/ops-readiness-drill.mjs \
  --blob-mb 10240 \
  --chunk-mb 16 \
  --s3-endpoint "https://<account-id>.r2.cloudflarestorage.com" \
  --s3-bucket "<staging-bucket>" \
  --s3-region "auto" \
  --json
```

### Pass Criteria & Provider Matrix

| Criterion | Expected Threshold |
| :--- | :--- |
| Plaintext integrity | `sha256Verified: true` (exact end-to-end SHA-256 match across all chunks) |
| Memory ceiling | `heapDeltaMiB` remains bounded (`< 128 MiB`, independent of total blob size) |
| Chunk framing | `chunkSize + 16 <= 64 MiB` interoperable ciphertext ceiling; zero truncated/reordered chunk acceptance |
| Cleanup | Abort/lifecycle rules remove incomplete multipart uploads within 24 hours |

Target provider checklist (record results in your deployment ticket):

- [ ] Cloudflare R2 (presigned multipart PUT + Range GET)
- [ ] AWS S3 (virtual-hosted / path-style endpoint + KMS/SSE-S3 compatibility)
- [ ] Self-hosted MinIO / S3-compatible on-premises object store
- [ ] GCS S3-compatible interoperability endpoint (if used)

---

## 3. Operational Runbooks

### 3.1 Root Key Rotation (`KeySuccessionCert`)

1. Generate the new root signing key pair (`K2`) and PQC encryption key (`X-Wing` or `ML-KEM-1024`).
2. Issue a bidirectional `KeySuccessionCert` signed by both `K1` and `K2` via `createKeySuccessionCert()`.
3. Publish a new `EndpointManifest` signed by `K2` with `seq = previous_seq + 1`, `successor: cert`, and PQC encryption keys listed.
4. Verify the relay accepts the new manifest (`HTTP 200`) and rejects any stale/replayed manifest with `seq <= current_seq` (`HTTP 409`).
5. Confirm HNDL exclusivity: when `X-Wing` or `ML-KEM-1024` is present alongside classical `P-256`, senders wrap the CEK exclusively to PQC keys.
6. Retain `K1` decryption keys read-only for the inbox TTL window so in-flight envelopes can still be opened, then zeroize `K1`.

### 3.2 Emergency Profile E Agent Revocation (Fire Drill)

If an AI agent or delegated device key is suspected compromised:

1. Remove the delegated `signing_key_id` (and any bound agent encryption key) from the principal's `EndpointManifest` via `revokeAgentDelegationInManifest()`.
2. Increment `seq` (`seq++`) and publish the updated manifest to **all** relays listed in the manifest.
3. Verify that `POST /auth/session` with the revoked `signing_key_id` and previously issued `delegation_vc` fails immediately (`HTTP 401`/`403`).
4. Inspect the tamper-evident audit chain (Profile E v2) and rotate any shared operational secrets exposed to that agent.

### 3.3 Relay Crash, Restart & Failover Recovery

- **SQLite single-node relay (`deploy/container/server.mjs` / `send-relay-bin`)**:
  - SQLite runs in WAL mode (`journal_mode = WAL`). Take online consistent backups using SQLite backup API / `sqlite3 .backup` (never raw `cp` of a hot WAL file without checkpointing).
  - After restart, confirm `GET /api/delivery/v1/manifests/:key_hash` returns the persisted manifest and `GET /api/delivery/v1/inbox` returns all unacknowledged envelopes.
  - Duplicate client `POST /api/delivery/v1/inbox/ack` retries are idempotent and safe after network partitions.
- **Multi-relay / 5-Cloud stateless KVS deployment**:
  - Clients submit via `fallback` or `fanout` across priority-ordered relays and deduplicate by `envelope_id` on collection.
  - Recovered relays re-surfacing already-processed envelopes are cleaned up automatically via the client's `ProcessedEnvelopeStore` opportunistic re-ACK tombstones.
  - See [Compliance Runbook](compliance-runbook.md) for Legal Hold, Write-Only audit sealing, and abuse-report preservation procedures.

---

## 4. Pre-Production Release Gate Checklist

Track completion of every gate before promoting beyond prototype / pilot use:

### Automated (Verified in Repository CI)
- [x] Cross-stack version & release artifact check (`npm run release:check`)
- [x] Automated operational drill: 32-way concurrent PQC load, key rotation/revocation Fire Drill, SQLite restart recovery, 32 MiB streaming multipart (`npm run ops:drill`)
- [x] Static type checking across `protocol/`, `worker/`, `mcp/`, and `site/` (`npm run check:site`, `npm run check:worker`, `npm run build`)
- [x] Real-browser `/app/` & `/spot/` E2E + WCAG 2.1 AA audit (`npm run test:e2e`)
- [x] Deterministic CycloneDX 1.6 SBOM / CBOM & SLSA provenance pipeline (`npm run bom:check`, `npm run cbom:accept`)
- [x] Lean 4 formal verification across 17 protocol modules (zero `sorry` / zero `axiom`)

### External & Live Environment Gates (Required Before Production)
- [ ] **Independent security & cryptography audit**: External review of COSE/X-Wing/ML-DSA implementations, chunked-AEAD framing, OID4VP verifier boundaries, Profile E delegation, and relay authorization logic.
- [ ] **Live 5 GB & 10 GB S3/R2 transfer sign-off**: Run `scripts/ops-readiness-drill.mjs` with `--blob-mb 5120` and `--blob-mb 10240` against every target S3 provider and archive the JSON evidence.
- [ ] **Physical mobile device testing**: End-to-end verification on physical Android and iOS hardware covering NFC IC/passport reading, Passkey WebAuthn PRF vault sync, background upload/download, and spot QR scanning.
- [ ] **Sustained production-scale load & chaos testing**: Multi-minute soak tests against deployed Workers/DO/R2 or Rust/KVS staging clusters with simulated region failover and rate-limit saturation.
- [ ] **Release tagging & attestation**: Update `CHANGELOG.md` release date, verify `npm run release:check`, sign the annotated Git tag, and verify SLSA Level 3 provenance and PQC release signatures ([SLSA / SBOM / CBOM guide](../security/slsa-sbom-cbom.md)).
