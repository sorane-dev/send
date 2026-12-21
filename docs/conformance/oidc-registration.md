# OIDC alias registration

The Send PWA Wallet uses the TypeScript relay as a confidential OIDC relying
party. Publish your Send identity before registering its public alias. Wallet
offers **Verify and publish** when the same-origin relay has OIDC registration
configured. Leave the alias blank to use the provider's default alias. Google
uses the verified address, and a generic OIDC provider uses its issuer and subject.
After returning from the provider, unlock the same Send vault to confirm the
published alias. A sender on that relay can enter the full alias in **New chat**
to resolve and verify the recipient manifest.

## Configure a relay

Register a confidential client with an OpenID Provider supporting authorization
code flow with S256 PKCE. Register the exact callback
at `https://<send-host>/api/delivery/v1/oauth/oidc/callback`.

Set `DELIVERY_OIDC_REGISTRATION` to a JSON configuration like this.

```json
{
  "provider": "google",
  "issuer": "https://accounts.google.com",
  "client_id": "CLIENT_ID",
  "redirect_uri": "https://send.example/api/delivery/v1/oauth/oidc/callback"
}
```

For the default `client_secret_basic`, store the provider's client secret as
`DELIVERY_OIDC_CLIENT_SECRET`. Generate a
separate relay-only `DELIVERY_OIDC_COOKIE_KEY` with
`node -e 'console.log(require("node:crypto").randomBytes(32).toString("base64url"))'`
and store it as a secret. Use the same cookie key on every instance of this relay.
Rotating the key expires pending registrations. The relay discovers endpoint
metadata from the configured issuer. Signed ID Tokens use RS256 by default.
Set `"id_token_alg": "ES256"` if the provider and client registration agree on
ES256. The relay supports one browser OIDC provider per deployment. When the
provider advertises [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207.html)
support, Send requires the issuer in both successful responses and errors such
as an authorization cancellation.

For Mikaki, register the client's ES256 public JWK including its `kid`. Use
`"provider": "oidc"`, `"token_endpoint_auth_method": "private_key_jwt"`,
`"id_token_alg": "ES256"` and `"scope": "openid"`. Store the matching private
P-256 JWK including the same `kid` as `DELIVERY_OIDC_CLIENT_SIGNING_JWK`. Send
signs a new assertion for each token request with the discovered token endpoint
as its audience. Set `"scope": "openid email"` only when the Mikaki deployment
enables verified email and the client and user have granted its release. The
alias continues to use the issuer and the pairwise subject.

Updates to OIDC-backed corporate and Workspace organization aliases require an
explicit mapping from canonical alias to trusted issuer to issuer-local subject.
Configure this JSON as `DELIVERY_OIDC_ORGANIZATION_ALIAS_OWNERS`.

```json
{
  "google:hd:example.jp": {
    "https://accounts.google.com": ["AUTHORIZED_SUBJECT"]
  },
  "corp:jp:8000012010038": {
    "https://idp.example.jp": ["AUTHORIZED_SUBJECT"]
  }
}
```

The organization claim must also match the alias. Both relays check the owner or the configured AuthZEN decision for g-BizID
corporate bindings. Rust applies this to `/accounts/bind-oidc` and rejects invalid
authorization configuration at startup. A local parent grant covers departments.
A delegated alias requires an affirmative PDP decision. Prime accounts can
publish a corporate or departmental alias, members only a departmental alias.
Entry accounts and missing, unknown or conflicting account types cannot publish
a corporate alias. These checks do not reauthorize pre-existing entries. An existing binding continues
resolving with its current evidence until it is updated, removed, or suspended.
The relay retains the verified issuer-local subject internally for potential
account lifecycle integration. Public resolution omits this internal field.

## Delegate organization alias decisions to AuthZEN

To use a separate [AuthZEN 1.0](https://openid.net/specs/authorization-api-1_0-final.html)
policy decision point, set `DELIVERY_OIDC_ALIAS_AUTHZEN` on the relay.

```json
{
  "endpoint": "https://idp.example.jp/access/v1/evaluation",
  "issuer": "https://idp.example.jp",
  "aliases": ["corp:jp:8000012010038"]
}
```

Store the PEP's bearer credential as `DELIVERY_OIDC_ALIAS_AUTHZEN_TOKEN`.
Bind the credential to an evaluation client on the PDP. Send checks the signed
OIDC identity and matching organization claim before querying the PDP with an
`oidc-user` subject identified by the verified `sub` and `properties.issuer`, a
`publish` action, and the canonical alias as a `send-organization-alias`
resource. Match those fields in your policy. The decision is evaluated on each
publication and update. Other aliases use the configured local owners.

A denied decision, a malformed response or an unavailable PDP prevents a new
binding or update. Existing directory entries use their recorded binding and
can be suspended with [Shared Signals](shared-signals.md) or relay administration.
In the isolated monban test, the configured PDP allowed the owner, denied the
second member with the same corporate claim, and denied the owner's next
update when its policy was removed. Send's tests also check timeout behavior.

The [OIDF AuthZEN Basic PDP plan](https://openid.net/certification/authzen_testing/)
recorded **41 PASSED** against monban `6bdf2d63`, which includes the AuthZEN fix
`9302269c`. The rerun used Suite 5.3.5 (`246b2c1`), static metadata, and a bearer
API key with the properties fixture (local plan `o11ruFjdNbXC1`). It cleared the
earlier failures for missing `X-Request-ID` on errors and malformed request
objects, plus the warnings for unsupported HTTP methods (local plan
`JRBEhR9AawmVc` on `ad131ef7`). The browser integration above was repeated with
the same fixed monban revision and confirmed allow, deny, and rejection of a
subsequent update after policy removal.

On monban `114f32cf`, the same static-metadata Evaluation w/properties plan
passed all 41 cases (`Ziip2UIKsSLAH`). The independent Discovery plan
(`cYCmicmDHBH9J`) and the 41 Evaluation modules using discovery
(`TNOXyixjmCsTH`) finished with zero failures. Their only warning was about the
five published monban metadata extensions `authzen_version`,
`combining_algorithm`, `evaluations_semantics_supported`,
`subject_attributes_schema`, and `subject_types_supported`. The Suite labels
those modules `WARNING`.

## Check a staging relay with a real provider

Use an isolated relay store and a dedicated confidential client in the provider.
Register the staging callback exactly and configure the relay with the issuer,
client credentials and registration cookie key. In a new Send browser profile,
open **Use a different relay** during onboarding and enter the staging HTTPS
origin before creating the Send identity.

For a corporate alias, issue the same `corporate_number` claim to two test
accounts and configure only the first account's Send-client subject as an alias
owner. Confirm the other account is denied, then publish the alias with the
authorized account and deliver an encrypted message from a separate Send
profile. With monban, use the pairwise `sub` issued to this client as the owner.

This flow was exercised with Chromium, a local monban `ad131ef7` Node issuer,
and a local HTTPS Send Worker with isolated SQLite Durable Objects. Both test
accounts received the same synthetic company claim from monban's token-issue
hook. The unlisted member was denied, the owner published the alias, and the
owner decrypted the message delivered by the third profile.

## Run the OIDF RP plans

The **OIDC RP conformance** GitHub Actions workflow runs the Basic and
Configuration plans and selected Core RP cases for `private_key_jwt` with RS256
and ES256 ID Tokens on relevant pull requests. It supports manual runs and
starts the pinned suite
from [`compose.oidf.yml`](../../deploy/oidc-registration/compose.oidf.yml).

Use an isolated local OIDF Conformance Suite. The driver uses synthetic keys
and client credentials, follows the OP's redirect with a simulated browser
cookie jar, and invokes Send's production dispatcher and binding logic. Use the
local suite's CA certificate for verified TLS.

```sh
npm run build
NODE_EXTRA_CA_CERTS=/path/to/suite-ca.pem node deploy/oidc-registration/test-oidf-local.mjs
NODE_EXTRA_CA_CERTS=/path/to/suite-ca.pem node deploy/oidc-registration/test-oidf-local.mjs --profile config
NODE_EXTRA_CA_CERTS=/path/to/suite-ca.pem node deploy/oidc-registration/test-oidf-local.mjs --profile private-key-jwt
NODE_EXTRA_CA_CERTS=/path/to/suite-ca.pem node deploy/oidc-registration/test-oidf-local.mjs --profile private-key-jwt --id-token-alg ES256
```

The driver defaults to `https://localhost.emobix.co.uk:8443`. When using the
pinned Compose file, set `LOCAL_OIDF_SUITE=https://localhost:8443` to match the
image's TLS certificate. Pass an optional module
name to run one case. The run checks the suite verdict and whether Send created
the intended binding. The suite can skip the unsigned ID Token module because
Send requires signed ID Tokens. The run qualifies the tested RP path against
the local suite. Production IdP registration and formal certification are
separate steps.

Local plan `SquFqdgtviHPW` on OIDF Suite 5.3.5 at revision `246b2c1` recorded
13 PASSED and one SKIPPED for the unsigned ID Token module. The result was
reproduced after adding AuthZEN (`BA3ZNh2flbj4K`) and after integrating the
current main branch (`EzDIvycSyIJqQ`). A local Chromium run
with Workerd and SQLite Durable Objects exercised Wallet registration, vault
unlock, callback replay rejection, and encrypted message delivery to the
published alias from a second browser account.

Configuration RP plan `xO0jSQaciU6Jv` on the same suite recorded **5 PASSED,
1 SKIPPED** for the optional unsigned ID Token. It covered discovery, rejection
of mismatched discovery issuer metadata before authorization, the discovered
JWKS URI, and both signing-key rotation cases. In the two-registration rotation
case, both callbacks bound the alias. The JWKS discovery case ends at the key
fetch in the suite. The driver verifies Send reached the UserInfo boundary after
ID Token verification and stops there, so that case performs no alias binding.

Core RP plan `A5P0nMPvlN1EG` recorded **17 PASSED** for the selected code-flow
cases with `private_key_jwt`, including nonce and ID Token rejection, UserInfo
subject matching, discovery, and signing-key rotation. The suite validated the
client assertions against an ephemeral public JWK. These are selected cases
from the Comprehensive Core RP plan.

The expanded Suite 5.3.5 run recorded **19 PASSED** with RS256 ID Tokens
(`fTazy4gQYnxmH`), including missing audiences and the UserInfo Bearer header.
With ES256 ID Tokens it recorded **9 PASSED** (`eJUhkOl1wvLVF`), covering a
successful registration, missing audience, the UserInfo Bearer header, an
invalid signature reaching signing-key lookup, Discovery, and both OP signing
key rotation cases. The Basic and Configuration plans also passed again
(`FIccttdqMvp1P`: 13 passed, one skipped; `lnAKtEPSxvpIh`: five passed, one skipped).

An isolated run against the Mikaki normal-profile Worker at `3b47fd40` also
published the issuer-scoped subject alias with both `openid` and `openid email`.
It used a test client, seeded SSO and consent, and ephemeral signing keys. The
verified email appeared only for the authorized `openid email` request.
