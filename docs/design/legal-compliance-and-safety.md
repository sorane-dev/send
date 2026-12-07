# soraneSend Legal Compliance and Safety Design (Information Distribution Platform Act, Telecommunications Business Act, APPI, US/EU, and E2EE Malware Defense)

**English** · [日本語](legal-compliance-and-safety-ja.md)

## 1. Purpose and Applicable Legal Framework

Because soraneSend uses end-to-end encryption (E2EE) and self-certifying `did:jwk` identities, relay operators cannot decrypt message bodies or attachments. At the same time, public directories and message relay infrastructure remain subject to Japanese and international legal obligations. soraneSend implements a code-level **compliance architecture compatible with both E2EE non-decryption and Article 4 of Japan's Telecommunications Business Act (secrecy of communications)**.

| Legal Regime | Primary Scope | Implemented Technical Controls |
| :--- | :--- | :--- |
| **Information Distribution Platform Act (Japan)**<br>(formerly Provider Liability Limitation Act; effective April 2025) | Public manifests (`/manifests/*`), public aliases (`/aliases/*`), account bindings, semi-public intake (`soraneSpot` / multi-use `Invite`) | • **Purpose-limited encrypted access audit** (client IP + **TCP source port** + UTC millisecond timestamp encrypted at rest via Write-Only ECIES or AES-256-GCM)<br>• **Legal Hold (preservation orders)**: shields target records from ACK and TTL auto-purge<br>• **Takedown (transmission prevention)**: removes/blocks target and returns `451 Unavailable For Legal Reasons` with `reason_code` and `appeal_url`<br>• **Tamper-evident admin audit chain** (SHA-256 hash chain) |
| **Telecommunications Business Act (Japan)** | Relay transport & Web PWA | • **Secrecy of communications (Art. 4)**: prohibits plaintext IP logging; irreversible hash fallback when no encryption key is configured; 90-day default auto-purge<br>• **Closed / tenant-restricted mode**: `RELAY_ALLOW_PUBLIC_SUBMIT=false` / `ALLOWED_RECIPIENT_BUCKETS`<br>• **External transmission rules (Art. 27-12)**: explicit disclosure of external transmissions on `/legal/privacy/` |
| **APPI (Japan) / GDPR / My Number Act** | Data-subject rights & high-sensitivity documents | • Root-key-authenticated self-export (`GET /api/delivery/v1/self/export`) and full erasure (`DELETE /api/delivery/v1/self`, returning `423 Locked` while under Legal Hold)<br>• Short-lived TTL enforcement via `MAX_ENVELOPE_TTL_MS` |
| **US / EU Compliance (DMCA §512, 18 U.S.C. §2258A, EU DSA / CRA)** | Takedowns, CSAM preservation, supply chain | • DMCA `dispute_hold` / 3-strike repeat-infringer policy / Counter-Notice restore (`dispute-restore`)<br>• Auto 90-day Legal Hold on `csam` reports (NCMEC CyberTipline workflow)<br>• EU DSA Art. 17 Statement of Reasons, Trusted Flagger DIDs, transparency reports<br>• EU CRA CycloneDX 1.6 VEX (`vex.cdx.json`) |
| **E2EE Malware & Abuse Defense** | Received attachments & abusive senders | • **Client-side defense-in-depth** (BiDi RLO stripping, dangerous/double-extension alerts, Magic Bytes MIME mismatch checks, `onBeforeSaveScan` AV hook, Windows MOTW `Zone.Identifier`)<br>• **Cryptographic abuse reporting (Message Franking)**: `sorane.delivery.abuse_report.v1` |

---

## 2. Relay-Side Compliance APIs (TypeScript & Rust Parity)

### 2.1 Admin API (`/internal/admin/*`, `Authorization: Bearer <ADMIN_AUTH_TOKEN>` Required)

Every administrative action is automatically appended to an agile hash chain (default `sha-256`, with cross-epoch `hash_alg` transitions supporting `sha-384`, `sha-512`, and `sha3-256`) whose integrity (`chain_valid`) can be verified via `GET /internal/admin/audit-log`.

| Endpoint | Purpose | Behavior |
| :--- | :--- | :--- |
| `POST /internal/admin/takedown` | Takedown / transmission prevention | Removes or blocks `alias_key` / `key_hash` / `blob_id` / `envelope_id`; subsequent requests receive `451 Unavailable For Legal Reasons` with `reason_code`, `appeal_url`, and optional EU DSA `statement_of_reasons` (supports `status: "dispute_hold"` and `record_strike: true` for DMCA) |
| `POST /internal/admin/dispute-restore` | DMCA Counter-Notice restoration | Restores a `dispute_hold` target after statutory waiting period |
| `POST / DELETE /internal/admin/suspend` | Account / alias suspension & lift | Returns `403 target_suspended` (or `451` when `takedown: true`) |
| `POST / DELETE /internal/admin/legal-hold` | Legal Hold / preservation order (IDPA Art. 16) | Blocks deletion via `POST /inbox/ack`, TTL auto-purge, and `DELETE /self`, preserving encrypted evidence in `compliance_preserved_evidence` |
| `POST /internal/admin/disclosure-export` | Sender identification disclosure export (IDPA Art. 5, 8+) | Requires `case_ref`; exports encrypted access audit records and preserved evidence |
| `GET /internal/admin/audit-log` | Admin audit log retrieval & chain check | Returns entries along with full hash-chain verification (`chain_valid`) |
| `GET /internal/admin/abuse-reports` | Verified E2EE abuse reports | Lists submitted `sorane.delivery.abuse_report.v1` bundles |

### 2.2 Encrypted Access Audit (CGNAT / MAP-E / DS-Lite & Write-Only Public-Key Sealing)

- **Audited Events**: `manifest_put`, `alias_bind`, `account_bind`, `auth_session`, `submit`, `blob_upload`, `abuse_report`.
- **Captured Fields**: Client IP address, **TCP source port** (`ConnectInfo<SocketAddr>::port()`, `X-Forwarded-Port`, `CF-Connecting-Port`, RFC 7239 `Forwarded`), and UTC millisecond timestamp.
- **Protection Modes**:
  - **Write-Only Public-Key Sealing (Recommended — PR #88, PQC added in PR #124)**: Only the legal/audit **public key** (`DELIVERY_AUDIT_PUBLIC_KEY_JWK`) is deployed to the relay. Records are sealed append-only using `P-256` ECIES (`p256v1:...`), `X-Wing` hybrid PQC (`xwing1:...`), or `ML-KEM-1024` CNSA 2.0 Cat. 5 (`mlkem1024v1:...`) with AES-256-GCM. The production relay holds no decryption private key; decryption occurs exclusively offline during lawful disclosure via [`scripts/compliance-ops.mjs`](../../scripts/compliance-ops.mjs).
  - **Symmetric Encryption / Hash Fallback**: When `ACCESS_LOG_ENC_KEY` is configured, records are encrypted with AES-256-GCM (`aesgcm1:<iv>.<ct>`). When no key is configured, only an irreversible hash (`unsealed_hash:<sha256>`) is retained—never plaintext IP addresses.

### 2.3 Cryptographic E2EE Abuse Reporting (`POST /api/delivery/v1/abuse/report`)

- Specification module: [`protocol/abuse-report.ts`](../../protocol/abuse-report.ts) (`sorane.delivery.abuse_report.v1`).
- Recipients may voluntarily submit a signed bundle combining: (1) their own signature (`reporter_signature_b64u`), (2) the relay-signed `SubmissionReceiptCredential`, and (3) the sender-signed inner `COSE_Sign1`.
- Without decrypting ordinary traffic, the relay cryptographically verifies when it accepted the envelope and that the reported payload was genuinely signed by the claimed sender key (preventing recipient fabrication).
- The Web PWA ([`site/app/app.js`](../../site/app/app.js)) exposes built-in UI controls for E2EE abuse reporting as well as APPI/GDPR self-export and self-erasure (`/self/export`, `DELETE /self`) (PR #88, #92).

### 2.4 International Compliance (US / EU), 5-Cloud KVS Persistence, and OpenAPI

- **US / EU Compliance (PR #88, #92)**:
  - **DMCA / EU DSA**: `451 Unavailable For Legal Reasons` with reason codes, appeal URLs, and Statements of Reasons; transparency report aggregation; CSAM / NCMEC auto-preservation workflows implemented in parity across TypeScript and Rust relays.
  - **EU CRA (Cyber Resilience Act) VEX**: [`scripts/generate-bom.mjs`](../../scripts/generate-bom.mjs) generates and validates CycloneDX 1.6 VEX (`vex.cdx.json`) alongside SBOM/CBOM ([`docs/security/slsa-sbom-cbom.md`](../security/slsa-sbom-cbom.md)).
- **5-Cloud KVS `ComplianceStore` (PR #92)**: [`worker/kvs-store.ts`](../../worker/kvs-store.ts) and Rust [`crates/send-relay-core/src/compliance.rs`](../../crates/send-relay-core/src/compliance.rs) persist takedowns, suspensions, legal holds, CAS-chained admin audit logs, encrypted access audit records, and abuse reports across SQLite, Durable Objects, and all five stateless KVS clouds (Firestore, DynamoDB, Valkey, OCI NoSQL, Cosmos DB).
- **OpenAPI Specification**: Compliance and admin endpoints are specified in [`docs/schemas/delivery-relay-v1.openapi.json`](../schemas/delivery-relay-v1.openapi.json).

### 2.5 Operations Runbook, Offline CLI, and Legal Draft Pages (PR #101, #105)

- **Operations Runbook**: [`docs/operations/compliance-runbook.md`](../operations/compliance-runbook.md) ([日本語](../operations/compliance-runbook-ja.md)) defines SOPs for key setup, abuse triage, takedowns, Legal Holds, lawful disclosure, and periodic audits.
- **Offline Ops CLI**: [`scripts/compliance-ops.mjs`](../../scripts/compliance-ops.mjs) supports Write-Only ECIES keypair generation, offline access-audit decryption, admin audit chain verification, and transparency report generation.
- **Public Legal Draft Pages**: [`site/build.mjs`](../../site/build.mjs) statically builds bilingual Terms of Service, Privacy Policy (including external transmission disclosures), and Abuse Reporting guidance (`/legal/*`, `/ja/legal/*`).

---

## 3. Client-Side Malware & Dangerous-File Defense-in-Depth

- Implementation modules: [`protocol/file-safety.ts`](../../protocol/file-safety.ts) (TypeScript / Web PWA [`site/app/app.js`](../../site/app/app.js)) and [`crates/send-client/src/file_safety.rs`](../../crates/send-client/src/file_safety.rs) (Rust CLI / SDK).
- **Layered Controls**:
  1. **Filename Sanitization**: Strips Unicode BiDi control characters (such as `U+202E` RLO extension spoofing), control characters, and path traversal segments.
  2. **Dangerous & Double-Extension Detection**: Flags `.exe`, `.ps1`, `.bat`, `.lnk`, `.hta`, `.apk`, `.dmg`, `.sh`, `.html`, `.svg`, `.docm`, and double extensions such as `.pdf.exe`.
  3. **Magic Bytes (True File Type) Verification**: Inspects decrypted leading bytes (PE `MZ`, ELF, Mach-O, PDF, PNG, JPEG, ZIP, HTML, SVG) and detects mismatches against declared MIME types or extensions.
  4. **Push Attachment Quarantine**: `quarantinePushAttachments: true` suppresses automatic download of relay-hosted attachments from unverified senders.
  5. **Client-Side Scanning (CSS) Hook**: `onBeforeSaveScan` integrates with local ClamAV, ICAP, or OS antivirus APIs prior to writing files to disk.
  6. **OS Quarantine Attribute (MOTW)**: Rust's `apply_os_quarantine_mark` writes Windows `:Zone.Identifier` (`ZoneId=3`).
