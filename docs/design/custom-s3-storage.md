# Per-account S3 storage and large file transfers

**English** · [日本語](custom-s3-storage-ja.md)

soraneSend accounts can register multiple private S3-compatible buckets on a
Node or Cloudflare Worker relay. The sender selects a bucket per transfer.
When omitted, the relay uses the sender's default, then shared storage if no
default is registered. Bucket IDs belong to the relay that issued them.

## Configuration and limits

| Destination | Maximum plaintext file size |
| --- | ---: |
| Shared storage, with per-account storage enabled | 10 MB |
| Custom bucket | 5 GB |
| Custom bucket explicitly validated by the operator | Up to 10 GB |

These are decimal units and configured limits. A lower provider limit applies.
The relay separately reserves ciphertext bytes, including one 16-byte AEAD tag
per part. An empty file still has one tagged part. Account and deployment
reservations, retention, and provider part and object limits also apply.

- Set `S3_CUSTOM_STORAGE_KEY` on Node, Worker, and Rust deployments to a secret
  containing a random 32-byte key encoded as base64url. The relay encrypts
  stored credentials with that key and binds
  the ciphertext to the owner and bucket ID. Rotating it requires migrating
  existing encrypted credentials.
- Rust deployments upgrading from a build that stored `access_key_id` and
  `secret_access_key` directly must rotate those S3 credentials and re-register
  each profile. Legacy plaintext records fail closed with
  `storage_credentials_migration_required`; remove them and any retained
  backups according to the incident-response retention policy.
- Set `S3_CUSTOM_ENDPOINTS` to a comma-separated allowlist of trusted HTTPS
  origins. External storage API redirects are rejected. Set
  `S3_CUSTOM_VERIFIED_10GB_BUCKETS` to the validated `https://endpoint/bucket`
  entries for which 10 GB is enabled.
- Keep shared-bucket configuration in the existing `S3_*` settings. Raise
  `BLOB_MAX_BYTES_PER_KEY` and the Node deployment's `BLOB_MAX_TOTAL_BYTES` to
  match the admitted ciphertext sizes and expected concurrency.
- For each provider, test signed PUT/GET, HEAD and object metadata, multipart
  completion and abort, checksums, and CORS including exposure of `ETag`.
  Configure a bucket lifecycle rule to abort incomplete uploads.

## Bucket management

The account root key authenticates `GET`, `POST`, `PATCH`, and `DELETE` at
`/api/delivery/v1/storage/buckets`. GET lists profiles and the current default.
POST registers the HTTPS endpoint, bucket, region, address style, and access
credentials. PATCH sets `storage_id` as the default, or clears it with `null`.
DELETE disables a profile for new sends. The relay retains the routing
information needed for existing objects. IDs are never reused. Registration is
limited to 32 profiles per account. Responses and envelopes omit S3 credentials.

## Transfer and verification

1. Authenticate the sender and apply recipient policy. Pin the destination,
   owner, recipients, random `blob_id`, S3 upload ID, and exact part layout to the
   reservation. Publish the envelope through the relay holding that reservation.
2. Read and encrypt each part once. Use the same ciphertext when retrying a
   part. A short-lived grant can authorize part signing for its specific relay
   and reservation. Renew authentication after expiry. Complete and abort use
   ordinary key authentication. Restarting a non-replayable input after process
   exit requires a persistent ciphertext spool.
3. Complete after all parts are present. Verify object identity and ciphertext
   length with HEAD if the completion response was lost. Finalize the metadata
   before sending the reference. Reservation release is idempotent. Failed
   cleanup can be retried.
4. Place the top-level `blob_ref` in the signed, encrypted payload. In multipart
   format, `blob_id` addresses the object, `cipher_sha256` verifies its ciphertext,
   and `plain_sha256` verifies the plaintext. Concatenate the encrypted chunks
   with no additional framing. The receiver derives frame sizes from
   `size`, `chunk_size`, and `chunk_count` and rejects extra or missing bytes.
5. Authorize the owner or recipient before issuing a download URL. Verify AEAD
   and both final hashes before publishing the download. Stage SDK writer
   output in a temporary destination when partial data must stay private.

## Clients and evidence

The TypeScript SDK exposes `requestStorageBuckets`,
`sealAndDeliverDocumentAuto` with `storageBucketId`, and
`downloadBlobToWritable`. Use `storageBucketId: 'default'` to explicitly
request the relay's default routing. Android, iOS, and Web apps expose profile
management and attachment transfer. The Rust and Go SDKs accept readers and
writers. The TypeScript and Rust CLIs also expose these workflows.

The [Lean model](../formal/delivery/README.md) checks owner and capacity rules,
routing stability, scoped grants, retries, and byte accounting. It assumes
atomic storage updates and unforgeable signatures. Local simulated-S3 tests
transferred 6 MiB between TypeScript, Go, and Rust. Deployments must separately
validate real provider CORS, 5 GB and 10 GB transfers, and concurrency and recovery.
[Project validation status](../../README.md#validation-status)
