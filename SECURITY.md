# Security Policy

soraneSend is a working prototype for cryptographic agility. Use synthetic
documents and test credentials during evaluation. An independent security review
and production operational validation remain outstanding. Lean proofs cover
specified models, and artifact attestations establish build provenance.
[Validation status](README.md#validation-status)

## Reporting a Vulnerability

Please report security vulnerabilities privately through GitHub Security Advisories:

- https://github.com/sorane-dev/send/security/advisories/new

Do **not** open public GitHub issues for suspected security vulnerabilities, cryptographic flaws, or supply-chain compromises. Include reproduction steps, affected commit/tag, and impact assessment.

## Software & Cryptography Bills of Materials (SBOM / CBOM)

soraneSend maintains machine-readable **CycloneDX 1.6** inventories covering Node.js/npm dependencies, Rust Cargo crates, vendored post-quantum cryptography bundles (`protocol/vendor/*.mjs`), digest-pinned container base images, and all cryptographic algorithms, protocols, and key material classes:

- Checked-in CBOM (drift-checked in CI): [`docs/security/cbom.cdx.json`](docs/security/cbom.cdx.json)
- Local deterministic generation: `npm run bom:generate` (writes `bom-out/sbom.cdx.json`, `bom-out/cbom.cdx.json`, `bom-out/bom.cdx.json`)
- Compliance & SLSA hygiene check: `npm run bom:check`
- Detailed specification & PQC posture: [`docs/security/slsa-sbom-cbom.md`](docs/security/slsa-sbom-cbom.md)

## Verifying Release Artifacts (SLSA Build Level 3)

Tagged releases (`v*.*.*`) are built in ephemeral GitHub-hosted runners via [`.github/workflows/release.yml`](.github/workflows/release.yml) and produce:

1. **GitHub Artifact Attestations** (SLSA Build Provenance v1.0 + unified CycloneDX 1.6 SBOM/CBOM attestation via `actions/attest-build-provenance` and `actions/attest`).
2. **Isolated SLSA Build Level 3 Provenance** signed outside the build job's trust boundary by the official `slsa-framework/actions` observer reusable workflow (`slsa-attester`).
3. **Container OCI Attestations** on `ghcr.io/sorane-dev/send-relay-rust` and `ghcr.io/sorane-dev/send-relay-node`.

### Verify Release Archive with GitHub CLI

```sh
# 1. Verify SHA-256 checksums
sha256sum -c SHA256SUMS.txt

# 2. Verify SLSA Build Provenance attestation
gh attestation verify send-relay-linux-x86_64.tar.gz \
  --repo sorane-dev/send \
  --signer-workflow sorane-dev/send/.github/workflows/release.yml

# 3. Verify CycloneDX 1.6 SBOM+CBOM attestation
gh attestation verify send-relay-linux-x86_64.tar.gz \
  --repo sorane-dev/send \
  --predicate-type https://cyclonedx.org/bom
```

### Verify Container Image

```sh
gh attestation verify oci://ghcr.io/sorane-dev/send-relay-rust:vX.Y.Z \
  --repo sorane-dev/send \
  --signer-workflow sorane-dev/send/.github/workflows/release.yml
```

### Verify Isolated SLSA Build L3 Provenance (`slsa-verifier`)

Download the release archive and the attached SLSA attestation bundle from the GitHub Release, then verify using [`slsa-framework/verifier`](https://github.com/slsa-framework/verifier) (see [`docs/security/slsa-sbom-cbom.md`](docs/security/slsa-sbom-cbom.md) for full verification flags).

### Release signing policy

Stable tags require a pinned public JWK at `docs/security/release-pqc-public.jwk.json`
and the matching `RELEASE_PQC_SIGNING_KEY_JWK` Actions secret. Verify both checksum
signatures using an independently authenticated public key. The release job
blocks container and archive publication on mismatches. Only numbered preview
tags (`vX.Y.Z-preview.N`) may omit both keys. Treat unsigned previews as evaluation
builds. Preserve previous public keys when rotating the signer.

```sh
node scripts/release-pqc-sign.mjs verify --in SHA384SUMS.txt \
  --sig SHA384SUMS.txt.pqc.sig.json --pubkey-file "$TRUSTED_SIGNER"
node scripts/release-pqc-sign.mjs verify --in SHA512SUMS.txt \
  --sig SHA512SUMS.txt.pqc.sig.json --pubkey-file "$TRUSTED_SIGNER"
```
