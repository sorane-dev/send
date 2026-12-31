# AGENTS.md — `sorane-dev/send`

This repository provides `soraneSend` (crypto-agile capability-based E2EE document delivery protocol, client SDKs, relays, MCP AuthZEN PDP, SSF interop, and formal specifications).

- **Conformance Tier**: Tier 1 (High-Assurance Services, Crypto, E2EE Delivery, AI/MCP)
- **License**: `MIT OR Apache-2.0` (clean-room only; never copy code from `AGPL-3.0-only` or CLA-restricted repositories)

## Normative Hierarchy

Follow the `sorane-dev` English-canonical normative hierarchy hosted in [`sorane-dev/sorane`](https://github.com/sorane-dev/sorane):

1. **`SORANE-SEC-GL`**: https://sorane.dev/security/toc.html
2. **`SORANE-ARCH`**: https://sorane.dev/architecture/toc.html
3. **`SORANE-CODE`**: https://sorane.dev/coding-practice/toc.html

## Repository Invariants

- **Ciphertext-only relay (`ARCH-TRUST-02`)**: Relays MUST NOT hold plaintext document contents or user decryption keys; enforce bounded retention and fail-closed AuthZEN authorization.
- **PQC & Crypto-Agility (`SEC-PQC-01..08`)**: Preserve hybrid KEM (`X-Wing` / `ML-KEM-1024`), prohibit co-wrapping with classical-only KEMs, keep `docs/security/cbom.cdx.json` synchronized, and maintain ML-DSA-87 key pinning.
- **Published contracts**: Keep `docs/schemas/delivery-protocol-v2.schema.json` and `docs/schemas/delivery-relay-v1.openapi.json` (mirrored at `https://sorane.dev/schemas/`) synchronized with runtime handlers and tests.
- **Thin FFI boundary (`CODE-RUST-01`)**: Keep any required C-ABI `unsafe` confined strictly to `crates/send-crypto-ffi` with explicit `// SAFETY:` invariants.
- **Claim vs. evidence (`CODE-PRIN-02`)**: Use synthetic documents and test credentials only; separate local/synthetic test passes from deployed environment verification.

## Local Verification

```bash
cargo test --locked --workspace
npm test
```
