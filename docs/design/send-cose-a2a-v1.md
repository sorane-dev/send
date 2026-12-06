# Send COSE envelopes over A2A v1.0

The extension URI is
`https://send.sorane.dev/developers/spec/send-cose-a2a-v1.md`.

The Agent Card declares the required extension, a Send EndpointManifest URL,
a payload schema URL and the X-Wing KEM. The client checks the recipient DID
against an existing organizational trust binding and verifies the signed
Manifest before encrypting. Operators exchange a peer-specific bearer
credential and pin each peer's signed Manifest before enabling intake.

The client sends `A2A-Version: 1.0`, this extension's URI in `A2A-Extensions`
and its bearer credential in `Authorization`. `SendMessage` carries exactly
one `application/cose` part with `raw` containing the standard base64 encoding
of the Send `COSE_Encrypt` bytes. Its `messageId` equals the signed payload's
`message_id` and the envelope's authenticated document ID. The inner content
type is `application/json`. Every recipient wrap uses X-Wing. This extension
uses Send's existing versioned envelope and its X-Wing COSE profile.

The synthetic employment intake returns an A2A task. An initial request with
a missing date returns `TASK_STATE_INPUT_REQUIRED`. The client verifies and
decrypts the correction in `status.message.parts`, then sends a
`employment.resubmission` with the server's task ID and the signed correction
message ID in `in_reply_to`. The completed task carries an encrypted acceptance.

The task's `metadata.recipientReceipt` attests to verification by the intake
agent. Its envelope ID identifies the exact submitted ciphertext. Business
acceptance is the signed and encrypted `employment.accepted` message.
`GetTask` retrieves the current status for the authenticated peer. Replaying
the same message ID and envelope returns the recorded response, including
after a restart. Reusing that message ID for a different envelope is rejected.

The adapter is a synthetic evaluation service with bounded JSON requests,
a configured peer list, a single correction round and a SQLite journal. It
also supports `ListTasks` and `CancelTask`. External approval workflows may
continue to use Send Profile E. Configure HTTPS at the reverse proxy for any
non-loopback use. For transport PQC, verify that the actual client-to-proxy
connection negotiates `X25519MLKEM768` (RFC 10024). Hybrid TLS and Send
end-to-end encryption have separate verification paths.

## Local operator setup

1. Run `npm ci` and `npm run build` using the repository’s Node.js 26.
2. Generate synthetic identities with the Send CLI. For example, use
   `npm run send:cli -- principal init --name intake --require-pqc --signing-alg ML-DSA-65`
   for the intake and the same command with a different name for the peer.
3. Create a service configuration readable only by the operator. Set
   `manifest` to the intake profile's signed Manifest, `signingKey` to its
   signing private JWK, and `encryptionKeys` to an array of its recipient
   private JWKs. Set `peers` to entries with a signed `manifest` and independent
   `bearer` credential. Generate the credentials with a CSPRNG. Only the
   peer's public Manifest belongs in the intake configuration.
4. Run `node deploy/container/employment-agent.mjs /path/to/config.json /path/to/intake.sqlite`.
   Fetch the Agent Card from `http://127.0.0.1:8081/.well-known/agent-card.json`.
   The card is signed with the intake identity's ES256 or ML-DSA-65 JWS key.
   For an HTTPS reverse proxy, set `publicOrigin` to its externally visible
   origin before starting the service.

The automated client uses two SQLite Send relays and independent A2A JSON-RPC
requests on loopback. It submits the encrypted request through the intake
relay, passes the exact COSE bytes to the A2A adapter, and sends the encrypted
correction through the requesting peer's relay. The adapter's SQLite journal
preserves the A2A response across restart. A deployment can use the standalone
A2A interface directly and verify the recipient receipt returned on the task.


## Cryptographic profile versions

This extension currently uses Send's X-Wing COSE envelope and supports RFC 9964
ML-DSA-65 signing in TypeScript. The IETF PQ HPKE and COSE HPKE PQ/T drafts are
candidates for a future negotiated envelope version. Their wire encodings and
algorithm registrations are tracked independently of the current format.
