# Shared Signals push receiver

The Send Worker, Node relay and Rust relay can receive signed [SSF 1.0](https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html) events over [RFC 8935 push](https://www.rfc-editor.org/rfc/rfc8935.html). Configure `DELIVERY_SSF_RECEIVER` with the HTTPS `issuer`, the stream's `audience`, and the issuer's public `jwks` object. Update the pinned keys as part of the transmitter's key rotation.

Create a push stream in the transmitter and use the Send relay's `/api/delivery/v1/ssf/push` URL. With monban, use the same client as OIDC registration so that monban emits the pairwise `sub` known to Send. Subscribe to `account-disabled` and `account-enabled` from the [RISC profile](https://openid.net/specs/openid-risc-1_0-final.html). The receiver checks the configured issuer and audience, SET type, signature, and the event's `iss_sub` subject. The publisher's newer event wins. A disable wins when events share the same issuance second.

## Manage a push stream

Build Send and choose one way to authorize the transmitter's management API.
Supply a bearer credential through `SSF_MANAGEMENT_TOKEN`, or set
`SSF_TOKEN_ENDPOINT` to the authorization server's HTTPS token endpoint and
supply `SSF_CLIENT_ID` and `SSF_CLIENT_SECRET`. The second option uses the
OAuth Client Credentials grant with `client_secret_basic`. The command requests
`ssf.read` for reads and `ssf.manage` for changes, renews expired tokens, and
keeps the client secret out of stream requests and receiver configuration.

Set `SSF_ISSUER`, `SSF_AUDIENCE`, and `SSF_PUSH_URL` to the agreed issuer,
stream audience, and Send push endpoint URL.

```sh
npm run build
node deploy/shared-signals/manage-stream.mjs create \
  --issuer "$SSF_ISSUER" --audience "$SSF_AUDIENCE" --push "$SSF_PUSH_URL" \
  > send-ssf-receiver.json
```

Install the generated JSON as `DELIVERY_SSF_RECEIVER`. It includes the pinned
public keys, `stream_id`, and a random `verification_state`. The receiver
matches verification SETs to the configured opaque stream ID. If a verification
SET echoes a state, the receiver also validates that state. A transmitter can
verify its stream without a state as described by SSF 1.0.

```sh
node deploy/shared-signals/manage-stream.mjs verify \
  --issuer "$SSF_ISSUER" --audience "$SSF_AUDIENCE" \
  --stream-id "$(jq -r .stream_id send-ssf-receiver.json)" \
  --state "$(jq -r .verification_state send-ssf-receiver.json)"
```

Confirm the verification push received HTTP 202. Set a fresh expected state on the
receiver before a later verification probe. The `delete` command takes the same
issuer, audience, and stream ID and checks the stream issuer before deleting it.
The tool uses transmitter metadata and management endpoints on the configured
issuer's HTTPS origin.

## Account lifecycle

A disable hides matching OIDC-backed directory entries from both public alias resolution and the account lookup API. It also prevents new OIDC publication by that subject. An enable restores visibility to the existing binding unless another policy suspends it. The receiver needs the verified issuer-local subject stored when an alias is bound. Older records without that field have to be verified again before relying on signals.

The PWA refreshes resolution when opening a new chat by alias. Existing conversations retain the recipient's pinned DID and encryption keys. Delivery addressed directly to those keys uses its existing policy, and the signal leaves stored encrypted messages and vault keys intact. A CAEP session-revoked event does not change alias visibility. Send's OIDC registration does not create an IdP-backed Send session.

In the isolated monban and Send Workerd environment, the operator command created a stream, verified it with the configured state, and deleted it after the test. Monban emitted signed account events from its admin account controls. Send returned the registered alias before the disable, hid it after disable, and restored it after enable. The relay tests also cover issuer and subject isolation, the audience, signature and token type, duplicate delivery, and out-of-order updates.

The same monban test used the operator's Client Credentials mode with both SSF scopes and repeated the stream and alias lifecycle checks.

## Run the OIDF push plan

Reuse the local suite from the [OIDC workflow](oidc-registration.md). The runner
starts Send's push dispatcher on the local loopback interface and calls the same
stream-management code used by the operator command. Supply a test TLS certificate
and key for the host the suite uses for delivery. The Docker suite normally
reaches the receiver at `https://host.docker.internal:8795`.

```sh
NODE_EXTRA_CA_CERTS=/path/to/suite-ca.pem node deploy/shared-signals/test-oidf-local.mjs \
  /path/to/receiver-test.pem /path/to/receiver-test.key
NODE_EXTRA_CA_CERTS=/path/to/suite-ca.pem node deploy/shared-signals/test-oidf-local.mjs \
  /path/to/receiver-test.pem /path/to/receiver-test.key --auth dynamic
```

Set `LOCAL_OIDF_SUITE` to the suite origin. The pinned Compose setup uses
`https://localhost:8443`.

OIDF Suite 5.3.5 at revision `246b2c1`, local plan `eLRZzgIwIYXfU`, recorded **11 PASSED** in the [SSF Receiver CAEP Interop push plan](https://openid.net/certification/ssf_testing/) with static authorization. The run covered stream creation and deletion, requested and unsolicited verification, wrong state and stream subject rejection, a mismatched stream issuer, supported events, invalid SET rejection, queued and repeated delivery, and CAEP events. The suite sent HTTPS requests to the Send push dispatcher backed by its in-memory store. The runner used the operator's stream-management code.

On the same suite release, plan `Hptn8tVXBDhGP` recorded **12 PASSED** with dynamic authorization and `client_secret_basic`. The expiry module issued a 20-second access token, delivered another event after expiry, and observed stream deletion with a new token. The static variant also passed all 11 modules on rerun (`GNExGLKw0rwQp`).

## Regression checks in CI

The Shared Signals interoperability workflow runs both OIDF push variants. Its
optional `monban` dispatch input also runs the monban account lifecycle against
the production Worker entry point and its SQLite Durable Objects in Workerd.
That job uses a read-only `MONBAN_CHECKOUT_TOKEN` to fetch the pinned monban
checkout. To run the same check with an existing local checkout, build the site,
install dependencies in that monban checkout, and run:

```sh
npm run build:site
WRANGLER_SEND_METRICS=false node deploy/shared-signals/test-monban-workerd.mjs ~/repo/monban
```

The local fixture routes monban's signed push requests through the Workerd test
harness. It checks stream verification, account disable and enable for the same
pairwise subject, and a delayed disable signed by the previous key. The two
public verification keys overlap while the transmitter changes its active key.
Both public directory lookups retain the state from the newer event.
