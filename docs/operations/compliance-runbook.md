# soraneSend Legal Compliance Operations Runbook

**English** · [日本語](compliance-runbook-ja.md)

This document is the Standard Operating Procedure (SOP) for `soraneSend` relay operators.
It defines practical workflows, production secret management, and audit procedures aligned with Japan's Information Distribution Platform Act (IDPA), US DMCA §512 / 18 U.S.C. § 2258A, EU DSA / GDPR / CRA, and Japan's APPI.

> **Important**: This runbook covers technical and operational procedures only. Always consult legal counsel for individual legal determinations, disclosure eligibility, and notice/consultation wording.

---

## 1. Initial Production Setup & Key Management (Write-Only Design)

### 1.1 Generating the Write-Only P-256 ECIES Audit Keypair

Deploy **only the public key** to the relay runtime, and store the private key on offline media (HSM, KMS, or an encrypted air-gapped USB drive). Even if the relay server is compromised, historical source IPs and TCP source ports remain undecryptable.

```bash
# 1. Generate the keypair on an offline or hardened admin workstation (private key saved with mode 0600)
node scripts/compliance-ops.mjs keygen \
  --private-out /secure-offline-media/audit-private.jwk.json \
  --public-out  ./audit-public.jwk.json
```

### 1.2 Production Environment Variables / Secrets

| Variable | Storage | Purpose & Notes |
| --- | --- | --- |
| `DELIVERY_ADMIN_TOKEN` | Secret | High-entropy token (32+ bytes) for Admin API `Authorization: Bearer ...` |
| `DELIVERY_AUDIT_PUBLIC_KEY_JWK` | Env / Secret | **Public JWK only** from Section 1.1 (must NOT contain the `d` parameter) |
| `DELIVERY_TRUSTED_FLAGGER_DIDS` | Env | Comma-separated DIDs of EU DSA Art. 22 certified Trusted Flaggers (optional) |
| `DELIVERY_ACCESS_AUDIT_TTL_MS` | Env | Auto-purge TTL for access audit logs (default: `7776000000` = 90 days) |

**Cloudflare Workers example:**
```bash
npx wrangler secret put DELIVERY_ADMIN_TOKEN
npx wrangler secret put DELIVERY_AUDIT_PUBLIC_KEY_JWK < ./audit-public.jwk.json
```

### 1.3 Private Intake Channels
- `legal@sorane.dev`: Lawful disclosure, takedown, DMCA, DSA, and APPI requests (kept separate from public GitHub Issues; access restricted to legal/compliance operators).
- `security@sorane.dev`: Vulnerability reports and EU CRA notices (published in `https://send.sorane.dev/.well-known/security.txt`).

---

## 2. Information Distribution Platform Act: Sender Disclosure & Legal Hold

### 2.1 Initial Response (Preservation Order / Evidence Preservation)

Upon receiving a court preservation order or valid preservation request, immediately place a **Legal Hold** to suspend 90-day TTL expiry and recipient-ACK deletion:

```bash
curl -sS -X POST "${RELAY_URL}/internal/admin/legal-hold" \
  -H "Authorization: Bearer ${DELIVERY_ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "target_kind": "key_hash",
    "target_id": "<64-char hex key_hash or envelope_id>",
    "case_ref": "JP-COURT-2026-XXXX",
    "operator_id": "legal-ops-01",
    "ttl_days": 180
  }'
```

- While a Legal Hold is active, APPI self-erasure (`DELETE /api/delivery/v1/self`) for the target account is automatically deferred with `423 Locked`, and ACKed encrypted envelopes are preserved in `compliance_preserved_evidence`.

### 2.2 Extracting & Offline-Decrypting Access Audit Logs

Once a disclosure order is finalized (and after statutory sender consultation where applicable), fetch the sealed access audit logs for the target window and decrypt them offline:

```bash
# 1. Fetch sealed access audit records from the relay
curl -sS "${RELAY_URL}/internal/admin/access-audit?target_id=<target_id>&from_ms=<start_utc_ms>&to_ms=<end_utc_ms>" \
  -H "Authorization: Bearer ${DELIVERY_ADMIN_TOKEN}" \
  -o /tmp/audit-sealed.json

# 2. Transfer to the offline environment and decrypt with the offline private key (output mode 0600)
node scripts/compliance-ops.mjs decrypt-audit \
  --private-key /secure-offline-media/audit-private.jwk.json \
  --input /tmp/audit-sealed.json \
  --out /secure-offline-media/disclosure-JP-COURT-2026-XXXX.json

# 3. Securely remove temporary working files
rm -f /tmp/audit-sealed.json
```

Decrypted records include `occurred_at_utc` (UTC millisecond precision), `network_info.ip` (source IP), `network_info.port` (TCP source port), `action`, and `target_id`.

---

## 3. Takedowns (`451`), DMCA §512, and EU DSA Art. 17

### 3.1 Immediate Takedown (Malware, Illegal Content, Court Orders)

```bash
curl -sS -X POST "${RELAY_URL}/internal/admin/takedown" \
  -H "Authorization: Bearer ${DELIVERY_ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "target_kind": "key_hash",
    "target_id": "<key_hash>",
    "reason": "malware_distribution",
    "case_ref": "CASE-2026-001",
    "operator_id": "trust-safety-01",
    "statement_of_reasons": {
      "decision_type": "account_suspension",
      "facts_and_circumstances": "Verified COSE_Sign1 abuse report confirming malicious payload distribution.",
      "legal_or_tos_ground": "ToS Section 4 (Prohibited Conduct: Malware)",
      "redress_options": "Appeal within 30 days via legal@sorane.dev citing CASE-2026-001."
    }
  }'
```

- Subsequent send, resolve, and inbox requests for the target return `451 Unavailable For Legal Reasons`.

### 3.2 DMCA §512(c) Takedown (`dispute_hold`) & Counter-Notice Restoration

For DMCA notices, set `status: "dispute_hold"` and `record_strike: true` (reaching 3 strikes automatically escalates to permanent suspension under `repeat_infringer_policy`):

```bash
# Provisional DMCA hold (dispute_hold + strike)
curl -sS -X POST "${RELAY_URL}/internal/admin/takedown" \
  -H "Authorization: Bearer ${DELIVERY_ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "target_kind": "key_hash",
    "target_id": "<key_hash>",
    "status": "dispute_hold",
    "reason": "dmca_takedown",
    "case_ref": "DMCA-2026-0042",
    "operator_id": "dmca-agent-01",
    "record_strike": true
  }'
```

If a valid Counter-Notice (17 U.S.C. § 512(g)) is received and no lawsuit notice arrives within the statutory waiting period (10–14 business days), restore the target:

```bash
curl -sS -X POST "${RELAY_URL}/internal/admin/dispute-restore" \
  -H "Authorization: Bearer ${DELIVERY_ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "target_kind": "key_hash",
    "target_id": "<key_hash>",
    "case_ref": "DMCA-2026-0042-COUNTER",
    "operator_id": "dmca-agent-01"
  }'
```

---

## 4. CSAM Reporting Workflow (18 U.S.C. § 2258A / NCMEC)

1. When a signed report with `reason_code: "csam"` is submitted to `POST /api/delivery/v1/abuse/report` by a recipient or Trusted Flagger, the relay **automatically places a 90-day Legal Hold** (`case_ref: "NCMEC-AUTO-<report_id>"`) on the sender and envelope.
2. Operators monitor `GET /internal/admin/abuse-reports` (or alert integrations). Upon confirming `reason_code === "csam"`:
   - **Never make private copies for decryption or viewing.**
   - For US-facing operations, promptly report to the **NCMEC CyberTipline** and record the CyberTipline report ID.
   - Immediately `takedown` (`451`) the sender account and maintain the Legal Hold for the statutory preservation period (minimum 90 days, or longer if extended).

---

## 5. Periodic Audits & Transparency Reporting (Monthly / Quarterly)

### 5.1 Admin Audit Chain Verification (Recommended Weekly)

```bash
node scripts/compliance-ops.mjs verify-chain \
  --relay "${RELAY_URL}" \
  --token "${DELIVERY_ADMIN_TOKEN}"
```

Confirm that `OK: Admin audit hash chain verified (...)` is printed. Escalate immediately as a security incident if verification fails.

### 5.2 Transparency Report Generation (Quarterly / Annual: EU DSA & IDPA)

```bash
node scripts/compliance-ops.mjs transparency-report \
  --relay "${RELAY_URL}" \
  --token "${DELIVERY_ADMIN_TOKEN}" \
  --period 2026-Q4 \
  --out ./transparency-2026-Q4.md
```

### 5.3 EU CRA CycloneDX 1.6 SBOM / CBOM / VEX Refresh

Run on every release, adding CycloneDX 1.6 VEX entries to `docs/security/vex-advisories.json` whenever dependency vulnerabilities apply:

```bash
npm run bom:check
node scripts/generate-bom.mjs --out-dir bom-out
# Attach bom-out/sbom.cdx.json, cbom.cdx.json, bom.cdx.json, vex.cdx.json to release artifacts
```

---

## 6. External Registration & Pre-Launch Checklist

- [ ] **Key Provisioning**: Configure `DELIVERY_ADMIN_TOKEN` and `DELIVERY_AUDIT_PUBLIC_KEY_JWK` (public key only) on the production relay; store the private key offline.
- [ ] **Intake Mailboxes**: Verify delivery and restricted operator access for `legal@sorane.dev` and `security@sorane.dev`; publish PGP public key.
- [ ] **Legal Review**: Obtain counsel sign-off on `/legal/terms/`, `/legal/privacy/`, `/legal/abuse/` drafts and lawful disclosure SOPs.
- [ ] **DMCA Designated Agent**: Register with the US Copyright Office DMCA Directory (for US-facing operations; renew every 3 years).
- [ ] **NCMEC CyberTipline ESP Registration**: Register ESP reporting account (for US-facing operations).
- [ ] **EU Legal Representative**: Designate DSA Art. 13 / GDPR Art. 27 representative prior to full EU rollout.
- [ ] **Scheduled Jobs**: Automate weekly `verify-chain` checks and quarterly `transparency-report` publication.
