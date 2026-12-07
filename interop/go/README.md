# soraneSend — Independent Go Implementation (`interop/go`)

Independent, minimal-dependency Go 1.24+ implementation of the **soraneSend v2**
cryptographic envelope protocol and Relay API (`/api/delivery/v1`) client, built to
verify specification portability and cross-language interoperability.

This client is part of the soraneSend cryptographic agility working prototype.
Evaluate it with synthetic documents and test credentials.
[Validation status](../../README.md#validation-status)

## File transfers

`Client.SendFile` accepts an `io.Reader` and the exact plaintext size.
`Client.DownloadBlobToWriter` verifies chunks and both final hashes. Write to
a temporary destination and publish the file after the method succeeds.
`StorageBuckets`, `RegisterStorageBucket`, `SetDefaultStorageBucket`, and
`DisableStorageBucket` manage per-account buckets on Node and Cloudflare
Worker relays. [Storage specification](../../docs/design/custom-s3-storage.md)

## Protocol Coverage

In addition to Core COSE envelopes, TOFU (`tofu.go`), SSRF guards (`ssrf.go`),
3-layer delivery receipts (`receipt.go`), and streaming S3 multipart transfers
(`chunked.go`, `storage.go`), the Go SDK implements:

- **3-tier DID & Social Graph (`social_graph.go`)**: `Invite` / `Knock` × 3-axis
  channel establishment, multi-use invite Pairwise upgrade, COSE-signed
  `EndorsementAttestation`, Profile E `channel:establish` proxy validation,
  role-scoped encryption key routing, and `ContactVault` 5-state sync lattice +
  orthogonal LWW mute ([design](../../docs/design/did-management-and-social-graph.md)).
- **OID4VP Pull/Push verification (`oid4vp.go`)**: replay-protected nonce,
  audience, holder key binding, and policy checks.
- **Profile E delegation & audit (`delegation.go`)**: `AgentDelegationCredential`,
  delegated session & approval verification, JAR signing, and audit chain parity.

## Cryptography & Dependencies

All cryptographic primitives use **Go 1.24 standard library packages only** (zero
third-party crypto dependencies):

- **X-Wing Hybrid PQ KEM** (`draft-connolly-cfrg-xwing-kem`): `crypto/mlkem` (FIPS 203 ML-KEM-768) + `crypto/ecdh` (X25519) + `crypto/sha3` (SHAKE256 + SHA3-256, label `\.//^\`)
- **Classical Fallback KEM** (`ECDH-ES+HKDF-256`): `crypto/ecdh` (P-256) + `crypto/hkdf` (SHA-256)
- **Signatures (`ES256`)**: `crypto/ecdsa` (P-256, raw 64-byte IEEE P1363 `r || s`)
- **Agile AEAD & KDF (`agility.go`, `cose.go`)**: `AES-256-GCM` (default), `ChaCha20-Poly1305`, `Camellia-256-GCM` (opt-in PoC), `AES256GCM+Camellia256GCM` cascade (opt-in PoC), plus `HKDF-SHA256`, `HKDF-SHA3-256`, and `KMAC256` — negotiated via `EndpointManifest.CryptoCapabilities` and enforced by `AgilityPolicy` (with fail-closed empty-family checks)
- **Compression**: `compress/flate` with deflate-bomb bounds (64 MiB max, 200x ratio cap, 1 MiB floor)
- **CBOR**: single external dependency `github.com/fxamacker/cbor/v2` configured with duplicate-key rejection, max nesting depth 32, indefinite-length forbidden, and trailing-byte rejection.

## Running Tests

From the repository root, build TypeScript and the Rust binaries once so all cross-language tests (including the 3-language Rust ↔ Go ↔ TypeScript matrix against both Node.js SQLite Relay and Rust Axum/SQLite Relay) run:

```sh
npm ci
npm run build
cargo build --locked -p send-relay-bin -p send-client
```

Then run the full Go unit, cross-language, and 3-language E2E suite:

```sh
cd interop/go
go test -v -race ./...
```

## Standalone CLI (`cmd/send-interop`)

```sh
go run ./cmd/send-interop keygen
go run ./cmd/send-interop verify-manifest -file manifest.json
go run ./cmd/send-interop verify-receipt -file receipt.json -issuer did:jwk:...
go run ./cmd/send-interop e2e -relay http://127.0.0.1:8080/api/delivery/v1
```
