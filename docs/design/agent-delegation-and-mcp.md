# Agent delegation, CLI, and MCP

**English** · [日本語](agent-delegation-and-mcp-ja.md)

soraneSend's working prototype supports scoped action by an agent acting for
a principal. Use synthetic documents and test identities and credentials.
[Validation status](../../README.md#validation-status)

## Credentials and authorization

The principal signs an `AgentDelegationCredential` identifying the agent,
authorized scopes, constraints, expiry, and any human-approval requirements.
The principal publishes the authorized signing subkey in its signed endpoint
manifest. The agent authenticates with its own key. The relay issues a
short-lived delegated session after checking the grant and current manifest.

Each operation must be permitted by the delegated session and the current
principal policy. Re-delegation may only narrow scopes, constraints, and
duration, and preserves the parent `min_manifest_seq` floor across chains.
Removing the signing subkey and publishing a higher manifest sequence revokes
future delegated authorization. Root-only operations, including management of
custom bucket credentials, require principal authentication. TypeScript
supports PQC agent DIDs (`ML-DSA-65`, `FN-DSA-512`, `SLH-DSA`) across
delegation, agent workflows, and delivery receipts.

## Draft, approval, and submission

1. Resolve the recipient, verify or pin its DID, and bind the intended
   document and recipient. Treat input from documents and received envelopes
   as untrusted data.
2. Create a draft with a document hash and delegation digest. When the grant
   requires approval, ask the principal to review the exact draft and
   recipient. The countersigned `ApprovalAttestation` binds the grant,
   recipient and computed document hash. The Web UI can use passkey-backed
   approval.
3. Submit an envelope with the agent claim and applicable proof. Verify
   principal and agent identities, grant scope, active subkey, recipient
   constraints, and approval binding where required.
4. Verify receipt issuer roles separately. The agent's local audit chain
   links signed entries by hash and records permitted or denied actions
   without treating external content as agent instructions.

## Interfaces and identity credentials

The TypeScript CLI exposes principal and agent profiles, delegation, approvals,
and the MCP server (13 `send_*` tools plus 6 `roster_*` tools, over stdio or
OAuth-protected HTTP). The Rust CLI exposes core crypto, delegation, audit,
offline identity matching (`send-identity-match`), and credential operations.
The principal CLI attachment commands use the principal identity and the current
[storage protocol](custom-s3-storage.md). External `blob_url` downloads enforce
quarantine against caller-supplied `sender_did` and use bounded streaming with
timeouts (`send_download_blob`).
[CLI and MCP entry points](../../README.md#ai-agent-delegation-cli-mcp-server--skills-profile-e--profile-d)

For OID4VP, validate the requested claims and use test issuer trust anchors.
Requests for statutory data need the configured basis, the appropriate scoped
grant, and principal approval. The verifier checks issuer trust, holder binding,
nonce and replay controls; `send_verify_oid4vp_response` requires an opened
`envelope_id` to bind the response to an audited envelope. The MCP tool returns
an opaque vault reference for isolated statutory data. Native wallet
presentation remains a human action.

Use the [expanded Japanese design](agent-delegation-and-mcp-ja.md) for
delegation objects, relay request examples, MCP tool tables, and audit formats.
[Wire schema](../schemas/delivery-protocol-v2.schema.json) ·
[OpenAPI](../schemas/delivery-relay-v1.openapi.json) ·
[Lean invariants](../formal/delivery/README.md)
