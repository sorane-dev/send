#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail

pin=docs/security/release-pqc-public.jwk.json
if [[ ! -f "$pin" && -z "${RELEASE_PQC_SIGNING_KEY_JWK:-}" && "${GITHUB_REF_NAME:-}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+-preview\.[0-9]+$ ]]; then
  echo "::notice::Preview without a configured signing identity. Detached PQC signatures omitted."
  exit 0
fi
if [[ ! -s "$pin" || -z "${RELEASE_PQC_SIGNING_KEY_JWK:-}" ]]; then
  echo "::error::Release requires the pinned public JWK and matching signing secret."
  exit 1
fi

timestamp=$(git show -s --format=%cI HEAD)
for bits in 384 512; do
  sums="release-dist/SHA${bits}SUMS.txt"
  node scripts/release-pqc-sign.mjs sign --in "$sums" --out "$sums.pqc.sig.json" --signed-at "$timestamp"
  env -u RELEASE_PQC_SIGNING_KEY_JWK node scripts/release-pqc-sign.mjs verify \
    --in "$sums" --sig "$sums.pqc.sig.json" --pubkey-file "$pin"
done
