# Changelog

All notable changes to **soraneSend** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-29

### Highlights
- **Core Protocol & Cryptographic Agility**: COSE Sign-then-Encrypt envelopes (`X-Wing` ML-KEM-768 + X25519, `ML-KEM-1024`, `P-256` fallback; `ES256`, `ML-DSA-65/87`, `SLH-DSA`, opt-in `FN-DSA`), three-tier payload transport (inline COSE `<= 512 KiB`, presigned S3 PUT `< 10 MiB`, streaming chunked-AEAD multipart `>= 10 MiB`), Push & Pull (`blob_url` quarantine), and PQC/CNSA 2.0 readiness auditing.
- **3-Tier `did:jwk` & Social Graph**: Public/Anchor, Pairwise Relationship, and Thread/Ephemeral DIDs; 2 primitives (`Invite` / `Knock`) × 3 axes; 5-state `ContactVault` Join-Semilattice sync.
- **Optional Profiles A–E**: blind/OIDC/VC directory aliases, DO WebSocket Hibernation / SSE / Web Push / CloudEvents / WebRTC signaling, 3-layer delivery receipt VCs & review threads, OID4VCI/OID4VP (`SD-JWT VC` & `ISO 18013-5 mdoc`), and Profile E `AgentDelegationCredential` + Passkey HITL `ApprovalAttestation` + hash-chained `OrgOpenAuditEntry` v2.
- **Cross-Stack Implementations**: TypeScript (`protocol/`, `worker/`, `deploy/container/`), Rust (`crates/`), Go (`interop/go/`), Android/Kotlin (`sdk/android/`), iOS/macOS Swift (`sdk/ios/SendKit/`), Web PWA (`/app/`, `/spot/`, `/lab/`), MCP/CLI (`mcp/`), and 17 zero-`sorry` Lean 4 formal specification modules (`docs/formal/delivery/`).
- **Supply Chain & Compliance**: deterministic CycloneDX 1.6 SBOM/CBOM verification (`npm run bom:check`, `npm run cbom:accept`), SLSA L3 release workflow with detached PQC checksum signatures, and legal compliance / Write-Only ECIES sealing across 5 cloud KVS backends.

### Added
- **Multi-device lossless roster merge & key-free delta handoff (`/app/`)**: cryptographically verified join-semilattice CRDT merging (`site/app/roster-merge.js`) supporting both full encrypted backups and private-key-free single-roster delta files (`sorane.send.roster-delta.v1`), with fail-closed rejection of tampered, foreign-signed, or cross-roster events.
- **Offline / online recovery UX (`/app/`)**: persistent `#network-status-banner` surfacing offline readiness, sticky sync-failure retry actions, automatic reconnect sync, and one-click publishing for offline-created ledgers.
- **Zero-dependency static site checking (`npm run check:site`)**: TypeScript `checkJs` verification across `site/app/`, `site/lab/`, `site/spot/`, and `site/legal-intake.js` against emitted `protocol/*.d.ts` declarations, wired into CI.
- **Automated WCAG 2.1 AA accessibility audit (Playwright / CDP E2E)**: verifies skip links, landmark targets, accessible names, ARIA role/attribute conformance, WAI-ARIA Tabs Pattern keyboard navigation, and computed contrast ratios across `/app/` and `/spot/`.
- **Release readiness gate & operational readiness drill**: `npm run release:check` (`scripts/check-release-readiness.mjs`, including `--tag` release verification), `npm run ops:drill` (`scripts/ops-readiness-drill.mjs`), and bilingual production readiness runbooks (`docs/operations/production-readiness.md`, `docs/operations/production-readiness-ja.md`).
- **OIDC / SSF interoperability & MCP AuthZEN PDP**: added Shared Signals (CAEP/RISC) OIDF & monban interop CI workflow (`.github/workflows/shared-signals.yml`), alias lifecycle verification, and AuthZEN PDP authorization evaluation (`worker/authzen-evaluation.ts`, `mcp/delivery-tools.ts`).
- **Android My Number Wallet preview & Inter-Organizational Handoff design**: added Android Wallet My Number presentation request preview dialog (`AndroidMyNumberWalletDialog.kt`) and inter-organizational personal data handoff design/profiles (`docs/design/inter-organizational-handoff-ja.md`).

### Changed
- **Codebase modularity**:
  - Split `worker/delivery-relay.ts` into domain route modules (`worker/relay-{context,admin-routes,blob-routes,identity-routes,inbox-routes}.ts`).
  - Split `crates/send-relay-bin/src/router.rs`, `router/tests.rs`, and `sqlite_store.rs` (`sqlite_store/{compliance,tests}.rs`) into domain submodules, and split `crates/send-client/src/lib.rs` into `vault`, `receipt`, `client`, and `tests`.
  - Split `mcp/server.ts` into `mcp/{catalog,helpers,tool-context,delivery-tools,oid4vp-tools,blob-tools,roster-tools}.ts`.
  - Split `site/app/` (`shared-utils.js`, `attachments.js`, `create-form.js`, `responses-ui.js`, `roster-merge.js`) and `site/lab/` (`wallet-ui.js`, `ai-ui.js`), eliminating duplicate `vault-store.js`.
  - Split `scripts/generate-bom.mjs` into `scripts/bom-cbom-inventory.mjs` and `scripts/bom-validation.mjs`.
- **CI & release hygiene**: deduplicated PR workflow runs (`push: branches: [main]` + PR-scoped `concurrency` across workflows including `shared-signals.yml`), hardened `.github/workflows/release.yml` with `check:site`, `check:worker`, `cbom:accept`, and `--tag` release verification, aligned Android default `versionName` to `0.1.0`, aligned Cloudflare Workers `compatibility_date` to `2026-12-28`, and refreshed `metrics/` snapshots.

### Fixed
- Eliminated 110 production `Mutex::lock().unwrap()` panic points in Rust SQLite/core stores with lock-poisoning recovery.
- Fixed missing `fetchPublishedManifest` import in `site/app/app.js`, invalid `drawQrCode` mode argument and missing `CheckinRecord.actor_did` in `site/lab/roster-ui.js`, and missing `aria-label` attributes on dynamic form-builder inputs in `site/app/create-form.js`.
- Fixed `scripts/pack-mcp.mjs` to bundle all compiled `mcp/*.js` modules automatically.
