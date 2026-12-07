# SBOM, CBOM, and release provenance

**English** · [日本語](slsa-sbom-cbom-ja.md)

soraneSend is a working prototype. These controls inventory components and
cryptographic material and record build provenance. Independent security
assessment and operational validation belong to the separate
[project validation scope](../../README.md#validation-status).

## Generate and check inventories

Run the following commands with Node.js 26 LTS:

```sh
npm ci
npm run bom:generate
npm run bom:check
```

The generator writes CycloneDX 1.6 SBOM (`sbom.cdx.json`), CBOM
(`cbom.cdx.json`), EU CRA VEX (`vex.cdx.json`, seeded from
`docs/security/vex-advisories.json` when present), and combined output
(`bom.cdx.json`) under `bom-out/`. It inventories npm and Cargo dependencies,
vendored cryptographic bundles, pinned container images, algorithms, protocols,
and key classes. The checked-in [CBOM](cbom.cdx.json) is compared against
generated output in CI, and `npm run bom:check` also enforces source-coverage
drift detection (`checkCbomSourceCoverage`) so any new first-party source file
importing or implementing cryptography must be registered in the CBOM. Run
`npm run bom:update-cbom` when an intentional cryptographic inventory change
requires updating it. Review the diff and run the BOM checks again.

## Verify release artifacts

The tagged [release workflow](../../.github/workflows/release.yml) builds
archives and images, attaches GitHub build and BOM attestations, and uses an
isolated observer workflow for SLSA Build Level 3 provenance. The
[supply-chain workflow](../../.github/workflows/supply-chain.yml) exercises
repository and dependency controls.

```sh
sha256sum -c SHA256SUMS.txt
gh attestation verify send-relay-linux-x86_64.tar.gz \
  --repo sorane-dev/send \
  --signer-workflow sorane-dev/send/.github/workflows/release.yml
gh attestation verify send-relay-linux-x86_64.tar.gz \
  --repo sorane-dev/send --predicate-type https://cyclonedx.org/bom
```

For container and independent provenance verification, see the
[security policy](../../SECURITY.md) and the
[full workflow and verification examples](slsa-sbom-cbom-ja.md).
