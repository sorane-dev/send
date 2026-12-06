# Shared Signals push receiver

The Send Worker can receive signed [SSF 1.0](https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html) events over [RFC 8935 push](https://www.rfc-editor.org/rfc/rfc8935.html). Configure `DELIVERY_SSF_RECEIVER` with the HTTPS `issuer`, the stream's `audience`, and the issuer's public `jwks` object. Update the pinned keys as part of the transmitter's key rotation.

Create a push stream in the transmitter and use the Send relay's `/api/delivery/v1/ssf/push` URL. With monban, use the same client as OIDC registration so that monban emits the pairwise `sub` known to Send. Subscribe to `account-disabled` and `account-enabled` from the [RISC profile](https://openid.net/specs/openid-risc-1_0-final.html). The receiver checks the configured issuer and audience, SET type, signature, and the event's `iss_sub` subject. The publisher's newer event wins. A disable wins when events share the same issuance second.

A disable hides the matching OIDC-backed alias from fresh public resolution and prevents new OIDC publication by that subject. An enable restores visibility to the existing binding unless another policy suspends it. The receiver needs the verified issuer-local subject stored when an alias is bound. Older records without that field have to be verified again before relying on signals.

The PWA refreshes resolution when opening a new chat by alias. Existing conversations retain the recipient's pinned DID and encryption keys. Delivery addressed directly to those keys uses its existing policy, and the signal leaves stored encrypted messages and vault keys intact. A CAEP session-revoked event does not change alias visibility. Send's OIDC registration does not create an IdP-backed Send session.

In the isolated monban and Send Worker environment, monban successfully delivered a verification event and emitted signed account events from its admin account controls. Send returned the registered alias before the disable, hid it after disable, and restored it after enable. The relay tests also cover issuer and subject isolation, the audience, signature and token type, duplicate delivery, and out-of-order updates.

The pilot uses a stream configured on the transmitter. The [OIDF Receiver plan](https://openid.net/certification/ssf_testing/) covers Receiver-driven stream management and CAEP interop in addition to push delivery. This pilot has not been qualified against that plan.
