# Distributed document delivery protocol

**English** · [日本語](distributed-document-delivery-ja.md)

soraneSend is a working prototype for cryptographic agility in distributed
document delivery. Evaluate it with synthetic documents and test keys.
[Validation status](../../README.md#validation-status)

The [protocol schema](../schemas/delivery-protocol-v2.schema.json) defines wire
objects. [OpenAPI](../schemas/delivery-relay-v1.openapi.json) defines the relay
contract. [Lean](../formal/delivery/README.md) models selected invariants.

## Client workflows

The Web, Android, and Swift clients combine conversations and a wallet.
Conversation actions use the delivery protocol for encrypted messages,
attachments, and credential requests or responses. The Web wallet encrypts
locally entered test profiles with a passkey PRF or a passphrase. It shares
only the fields confirmed in the disclosure dialog. This local profile flow
conveys user-provided values. Issuer-signed presentations use a separate
verification path with issuer trust and request binding.

Android and iOS have native document-reading and wallet flows with
platform-specific support. See the [Android SDK](../../sdk/android/README.md)
and the [OID4VP and Digital Credentials API design](oid4vp-mdoc-dc-api.md).
The [in-app guidance design](ai-assistant-and-byoai.md) documents each client's
assistant capability and the Web provider data flows.

A Web contact link wraps the existing `send://` address in the app URL's
fragment. The recipient explicitly proceeds before the app resolves and checks
the destination manifest. The person who shared the link can receive the first
message from an empty chat list. While that view is visible and the keys are
unlocked, it checks the inbox every 20 seconds. Anyone who has the contact link
can use it to try to start a chat.

## Identity and discovery

A root signing key identifies a party through a `did:jwk`. Its key hash
identifies a relay bucket. A signed endpoint manifest carries the active
encryption and signing keys, a sequence number, validity times, submission
policy, and ordered relay endpoints. Verify the proof and expiry, lock the
manifest to the expected DID or pinned identity, and reject sequence rollback.
Key succession requires authorization from the old and new keys. An omitted
`signing_keys` field represents an empty list in the signed canonical form.

Identity and relay placement are separate. Human-readable names, organization
and tenant-scoped aliases, and external credentials can assist discovery
([Alias resolution and trust](did-name-resolution.md)). Across applications,
uniform `did:jwk` identities operate in three lifecycle tiers—**Public / Anchor
DID** (intake entry point & trust anchor), **Pairwise Relationship DID**
(persistent 1-to-1 anti-spam capability bucket), and **Thread / Ephemeral DID**
(per-case / per-collection channel)—and establish channels via **2 primitives
(`Invite` / `Knock`) × 3 axes** synchronized in a Passkey PRF-encrypted
`ContactVault` ([DID management, pairwise anti-spam, and social graph](did-management-and-social-graph.md)).

## Envelopes and cryptographic agility

The sender signs the payload with COSE_Sign1 and encrypts the result with
COSE_Encrypt. The envelope binds the expected recipient, document identifier,
and content metadata through external AAD. Recipients verify the sender and the
bound metadata before accepting the payload. The HTTP binary path uses
`application/cose`. The JSON `sdd1:` path carries the same COSE bytes. Relays
check the envelope ID against the hash of those bytes before acceptance.

- The manifest and COSE headers declare algorithms explicitly. Reject a key
  whose type or algorithm is inconsistent with the operation.
- X-Wing combines ML-KEM-768 with X25519 and is preferred for key encapsulation.
  For a recipient with usable X-Wing keys, wrap the content key only to the
  chosen X-Wing keys. P-256 with HKDF is available for recipients with only
  supported classical keys. A classical-only transfer has classical security.
- ES256 is the default signature algorithm. The TypeScript registry also
  exercises SLH-DSA-SHA2-128f and FN-DSA-512 with implementation-specific
  identifiers. Availability varies across SDKs. Treat new algorithms, key
  migrations, and interoperability as separate evaluation cases.
- A signing subkey must match the sender manifest, be active and unexpired,
  and have the required authorization for the operation.

See [the expanded design](distributed-document-delivery-ja.md) for COSE
structures, a manifest example, operational flows, and the phased design.

## Inline and offloaded payloads

The TypeScript automatic sender selects an inline envelope when the sealed
payload fits within 512 KiB, single-request presigned S3 for eligible buffered
files under the multipart threshold, or streaming multipart. The default
automatic multipart threshold is 10 MiB. Selecting a custom storage profile
uses multipart regardless of size. Relay policy and provider limits can be
lower than these client thresholds.

Multipart senders reserve a random ID before reading the source, encrypt each
fixed-size part once, and retain the ciphertext for retry. For part index
`i` (zero-based), the nonce is the eight-byte prefix followed by the
four-byte big-endian index. The AAD is
`CBOR(["sorane.blob.chunk.v1", doc_id, i, is_last])`, with the last flag
encoded as 0 or 1. The receiver uses the signed sizes and count for framing.
The signed payload contains the top-level `blob_ref`, including the
ciphertext and plaintext hashes. Verify both before committing the download.

Upload directly to private object storage using a scoped signed URL. The
relay issues a signed GET only after checking the blob ACL. The file cipher
key stays inside the encrypted envelope. Relays and providers process routing,
size, and timing metadata. A relay that signs URLs for a custom bucket also
handles that bucket's credentials. [Storage protocol and settings](custom-s3-storage.md)

Push offload uses the recipient's relay. In sender-hosted Pull, the sender
supplies an HTTPS `blob_url` for a previously uploaded ciphertext. The
receiver applies trust and quarantine policy before fetching, then validates
the network destination and verifies the ciphertext and plaintext. Use the
storage relay for the envelope of a relay-hosted multipart transfer.

## Relay profiles and operation

| Layer | Contract |
| --- | --- |
| Core | Manifest discovery, challenge and session authentication, submission, inbox, acknowledgement, and blob access |
| Social Graph | 3-tier `did:jwk` lifecycle, `Invite` / `Knock` × 3-axis establishment, Pairwise anti-spam, `ContactVault` 5-state sync lattice |
| A, directory | Public and tenant-scoped resolution, TOFU, and identity binding |
| B, realtime | Inbox streaming, webhook and push notifications, and ephemeral WebRTC signaling |
| C, evidence and workflow | Submission, relay delivery and recipient receipt credentials, and thread state transitions |
| D, identity authorization | OID4VP presentation verification and adapter-specific submission policy. External systems supply issuance and some Pull authorization decisions. |
| E, delegated agents & proxies | Scoped sessions (`channel:establish` integrated), human countersignatures, principal revocation and audit logs |

Challenge proofs are single use. Large signatures can be exchanged for a
short-lived session token through `/auth/session`. The standard receive path
uses the recipient key even when the identity provider cannot be reached.
Keep notification destinations on an explicit allowlist. Delivery receipts
record the action by their issuer: relay storage, recipient acknowledgement,
or recipient verification of the document. Pin the relay issuer DID from
trusted deployment configuration before verifying relay receipts.

Signed manifests can list multiple independent relays. Fan-out and fallback
help when a relay is unavailable where the delivery mode supports them. The
recipient deduplicates by envelope ID and records acknowledgements so an old
copy does not reappear as unread. Offloaded data follows its upload reservation.
Independent relays do not share authentication or immediately replicate
storage state. Validate failure recovery and the effect of prolonged outages
before relying on this design for continuity.

The Cloudflare Worker, Node container, and Rust relay have different
optional features and persistence. The Node and Worker adapters implement
per-account S3 storage. The Google Cloud deployment runs a container on
Cloud Run with Firestore for relay state and GCS for objects. Rust's protected
submission path fails closed where the issuer-backed verifier is unavailable.
[Google Cloud deployment](../../deploy/gcp/README.md)
[Local deployment and adapter notes](../../README.md)
