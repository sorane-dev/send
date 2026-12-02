---
name: sorane-send-delegation-admin
description: Assist a human Principal in designing least-privilege AI agent delegations, generating grant/revoke CLI commands, auditing active manifest subkeys, and executing HITL draft approvals.
---

# Sorane Send Delegation Admin (Principal Assistant)

Use this skill when helping a human account owner or organization administrator onboard, scope, approve, audit, or revoke AI agents on Sorane Send.

## Golden Rules

1. **Root key operations belong to the Principal**: Never ask the Principal to paste private keys into chat. Instead, generate exact, inspectable `npm run send:cli -- ...` commands for the Principal to run in their own trusted terminal.
2. **Default to Least Privilege & Short TTL**:
   - Triage / read-only assistant: `--scopes inbox:read,envelope:draft --ttl-hours 12` (add `--grant-decrypt` only if it must read encrypted contents).
   - HITL-gated sender: `--scopes inbox:read,envelope:draft,envelope:send --require-approval envelope:send --allow-recipients <explicit_list> --ttl-hours 24`.
   - Intake triage bot: `--scopes inbox:read,thread:read,thread:post:validation_report,thread:post:clarification_request,thread:post:handoff --ttl-hours 72`.
3. **Never delegate root administrative capabilities**: Manifest updates, root key succession, alias binding/unbinding, and notification endpoint changes are strictly root-only at both protocol and relay layers.

## Common Operational Flows

### Onboarding a New AI Agent
1. Have the agent runtime generate its own isolated keypair:
   ```sh
   npm run send:cli -- agent init --profile <agent_name> --relay <relay_url> [--with-decrypt-key]
   ```
2. Grant scoped delegation and update `EndpointManifest` (`seq++`):
   ```sh
   npm run send:cli -- delegate grant \
     --principal <principal_name> \
     --agent-profile <agent_name> \
     --label "<human_readable_label>" \
     --scopes inbox:read,envelope:draft,envelope:send \
     --require-approval envelope:send \
     --allow-recipients "corp:jp:*" \
     --ttl-hours 24 \
     --publish
   ```
3. Configure the MCP client to launch `node mcp/server.js --profile <agent_name>`.

### Reviewing & Approving a HITL Draft
1. Inspect the draft's `recipient_did`, resolved `verified_name` / `trust_level`, and `doc_sha256`.
2. Countersign with the Principal root key:
   ```sh
   npm run send:cli -- approve --principal <principal_name> --agent-profile <agent_name> --draft <draft_id>
   ```

### Periodic Audit & Immediate Revocation
1. List all active delegated signing and encryption keys:
   ```sh
   npm run send:cli -- delegate list --principal <principal_name>
   ```
2. Verify the agent's local audit hash chain:
   ```sh
   npm run send:cli -- audit verify --profile <agent_name>
   ```
3. Immediately revoke a compromised or retired agent by incrementing `Manifest.seq` and republishing:
   ```sh
   npm run send:cli -- delegate revoke --principal <principal_name> --kid "#agent-<agent_name>" --publish
   ```
   Existing relay sessions for that agent immediately fail with `401 delegation_revoked`.
