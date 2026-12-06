# DID name resolution and alias normalization

**English** · [日本語](did-name-resolution-ja.md)

soraneSend separates a party's root-key identity from mutable names and relay
locations. Resolve an alias to a DID and relay hints, derive the key hash from
the DID, and verify the signed manifest before sending. A directory response
does not supersede the pinned identity or constitute evidence of control by
itself. [Validation status](../../README.md#validation-status)

## Aliases and trust

Use public, user-controlled identifiers when suitable, such as a domain or an
account address. Names reserved for externally verified identities require
the corresponding issuer proof; self-asserted bindings on reserved `web:` and
`matrix:` namespaces are rejected (PR #96). Binding or updating aliases via
`/aliases/bind` or `/accounts/bind*` requires root challenge/session PoP
(PR #85, #86). The directory distinguishes self-asserted, IdP-verified, and
VC-attested bindings (supporting both `ES256` and `ML-DSA-65` SD-JWT holder
key-binding, PR #103). Apply the destination's minimum trust requirement and
reject unauthorized changes to higher-trust bindings.

Japan-specific organization resolution uses normalized 13-digit identifiers
(`corp:jp:<number>`). Name normalization and candidate lookup assist
discovery. Name matches remain ambiguous and require confirmation of the
intended organization and key. The [Japanese design notes](did-name-resolution-ja.md)
document the normalization rules for company names, personal attributes,
and Japanese calendar dates.

For tenant-scoped personal lookup, derive the blind alias with a tenant-keyed
HMAC over canonical attributes. Keep tenant keys and raw attributes outside
public lookup. Possession of a blind alias alone does not grant a caller
access. Authenticate the tenant read and write paths, validate `tenant_id` and
`jwks_uri` against SSRF / cross-domain abuse (PR #63), and avoid exposing an
existence oracle. The design also describes tenant PoP JWT expiry and replay
checks. [Alias schemas and relay endpoints](../schemas/delivery-relay-v1.openapi.json)

## Resolution flow

1. Parse the identifier and fetch the appropriate public directory, WebFinger,
   well-known descriptor, or tenant-scoped record.
2. Validate the remote host and descriptor before accepting relay hints. Treat
   names, relay hints, and credential providers as distinct trust inputs.
3. Verify the DID and signed manifest. On first use, confirm risky matches out
   of band and pin the DID and key hash (rejecting mismatched `data.alias_key`
   entries in the alias vault cache to prevent TOFU poisoning, PR #65). Reject
   later key mismatches unless there is authorized key succession.
4. Apply the same recipient check when opening delivery envelopes and before
   acting on a document-bound recipient field.

The TypeScript adapters and Go/Rust clients expose discovery and TOFU
functionality with different connector coverage. Verify the issuer-backed
binding flow in the intended deployment before relying on a reserved alias.
[Protocol design](distributed-document-delivery.md)
