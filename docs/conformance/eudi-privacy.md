# EUDI age verification and unlinkable presentations

The Send HTTPS Verifier has age-only profiles for the EU PID mdoc and the EU Proof of Age attestation. The Send Wallet CLI applies issuer reuse policy to the mdocs it holds. The Longfellow profile and the synthetic BBS CLI each prove the same age condition.

## EU age verification

Build Send with `npm ci` and `npm run build`. Configure the [HTTPS Verifier](../design/oid4vp-mdoc-dc-api.md#5-oid4vp-10-final--haip-10-の-https-verifier) with these additional settings.

| Setting | Value |
| --- | --- |
| `OID4VP_PURPOSE` | `eudi_age_over_18` for PID type `eu.europa.ec.eudi.pid.1`, or `eudi_proof_of_age` for type `eu.europa.ec.av.1`. |
| `OID4VP_RESPONSE_MODE` | `direct_post.jwt` for redirect, or `dc_api.jwt` for the in-browser route. |
| `OID4VP_SIGNING_KEY` and `OID4VP_SIGNING_CHAIN` | RP access private key in PKCS#8 PEM and the WRPAC chain in PEM, leaf first. Supply the access certificate chain without its root. |
| `OID4VP_REGISTRATION_CERTIFICATE` | Path to the RP's compact JWT registration certificate. Send includes it as `verifier_info` with format `registration_cert`. |
| `OID4VP_IACA_ROOTS` | PEM bundle containing the approved issuers' trust anchors exported from the environment's trust list. |
| `OID4VP_STATUS_ORIGINS` | HTTPS origins permitted to serve issuer status lists. |

`POST /sessions` requires the existing administrator token. The calling application passes the session cookie to the same browser that starts verification. Open `presentation_uri` for DC API, or pass `authorization_request` to the Wallet for a redirect. The DC API page uses the signed request and binds the encrypted response to the browser origin, nonce, and encryption key. The Verifier accepts only the requested Boolean age flag with value `true` and returns a decision to the browser.

### Wallet reuse

The mdoc Wallet reads `credential_metadata.credential_reuse_policy` in the selected issuer configuration. For `arf_annex_ii`, it follows issuer preference among Method A (`once_only`) and Method B (`limited-time`). It applies the issuer's proof count and renewal thresholds. Method A reserves the issued mdoc in a persistent local ledger before signing the response. Retries and parallel Wallet processes share the same ledger. Method B enforces the credential's signed validity and shows the renewal prompt when the remaining lifetime reaches the configured threshold.

Run the normal issuance CLI to replenish the vault after the renewal prompt. If the issuer is unavailable and all unexpired credentials in the selected batch have been used, rerun the presentation CLI with `--offline-fallback` to offer a previously used credential. The browser displays the linkability consequence before approval. This CLI uses interactive renewal and operator-confirmed fallback.

ETSI specifies the metadata and behavior in [TS 119 472-3 V1.1.1, 4.2.4](https://www.etsi.org/deliver/etsi_ts/119400_119499/11947203/01.01.01_60/ts_11947203v010101p.pdf#page=12).

### Longfellow

Run the [Longfellow v0.9 reference Verifier](https://github.com/longfellow-zk/longfellow-zk/tree/v0.9/reference/verifier-service) on loopback with the approved age issuers' CA roots and the v7 one-attribute circuit. Pin upstream revision `fe83ec6c4efa5f98bc2439c8b06e5eccd153aca0`. The reference executable accepts `-port 127.0.0.1:8888 -cacerts <roots> -circuit_dir <circuits> -vical_url ''`; the last option leaves trust with the supplied CA file. Deploy the service under the same local operator as Send.

Set `OID4VP_PURPOSE=eudi_proof_of_age`, `OID4VP_RESPONSE_MODE=dc_api.jwt` and `OID4VP_LONGFELLOW_URL=http://127.0.0.1:8888/zkverify`. Send requests `mso_mdoc_zk` in this mode. It checks the requested circuit and proof timestamp, the issuing certificate chain and the exact disclosed claim, then delegates verification of the proof against its own session transcript to the reference verifier. Use this profile with approved short-lived Proof of Age credentials. The plain mdoc route handles credential status lists.

To reproduce the cryptographic integration test, compile the fixture against the upstream `mdoc_static` library and set these paths.

```sh
clang++ -std=c++20 -I "$LF_INSTALL/include" test/fixtures/longfellow-prover.cc \
  "$LF_INSTALL/lib/libmdoc_static.a" -lcrypto -lzstd -o /tmp/send-longfellow-prover

SEND_TEST_LONGFELLOW_SERVER=/path/to/upstream/server \
SEND_TEST_LONGFELLOW_PROVER=/tmp/send-longfellow-prover \
SEND_TEST_LONGFELLOW_CIRCUIT=/path/to/circuits/8d079211715200ff06c5109639245502bfe94aa869908d31176aae4016182121 \
  node --test --test-name-pattern='Longfellow v7' test/agent-oid4vp-mdoc.test.mjs
```

Give the test a circuit directory containing the one file above for a faster startup. The test runs a separate loopback verifier on port 8877 with its synthetic issuer root.

### Synthetic BBS age proof

The BBS CLI issues a W3C Data Integrity `bbs-2023` credential with a hidden synthetic reference and a signed age statement. There is no holder identifier in the issued credential. The challenge binds each proof to an HTTPS RP origin, a fresh nonce and an expiry. The CLI Verifier pins the issuer's Multikey, uses local JSON-LD contexts, and marks the operator's challenge file as used after acceptance.

```sh
umask 077
node deploy/bbs-age/cli.mjs keygen https://issuer.example issuer-private.json issuer-public.json
node deploy/bbs-age/cli.mjs issue issuer-private.json credential.json

node deploy/bbs-age/cli.mjs challenge https://rp-one.example challenge-a.json
node deploy/bbs-age/cli.mjs challenge https://rp-two.example challenge-b.json

node deploy/bbs-age/cli.mjs derive https://rp-one.example credential.json issuer-public.json challenge-a.json proof-a.json
node deploy/bbs-age/cli.mjs derive https://rp-two.example credential.json issuer-public.json challenge-b.json proof-b.json

node deploy/bbs-age/cli.mjs verify https://rp-one.example proof-a.json issuer-public.json challenge-a.json
node deploy/bbs-age/cli.mjs verify https://rp-two.example proof-b.json issuer-public.json challenge-b.json
```

Keep the challenge files under the corresponding RP's control. This lab profile uses baseline BBS for synthetic credentials, with a common daily expiry and no hardware or anonymous holder binding. It is separate from the EUDI PID credential format.

## Evidence

| Trial | Result |
| --- | --- |
| EU PID over the HTTPS DC API endpoint with a synthetic issuer | Matched the OpenID4VP 1.0 transcript vector. Accepted only `age_over_18=true` and rejected false, birth-date disclosure, another origin and replay. |
| ARF policy and vault | Selected supported issuer preference, verified atomic reservation across concurrent and reopened vaults, and exercised batch exhaustion, explicit offline fallback and limited-time reuse through mdoc presentation. |
| Real Longfellow v0.9 prover and verifier | The same synthetic EU Proof of Age mdoc produced two different proofs that Send accepted. A proof encrypted for another session was rejected by the reference verifier. |
| BBS synthetic issue, derive and verify | Two RP origins accepted distinct proofs for the same credential. A different challenge, a different RP, replay and an expired challenge were rejected. The pinned BBS library also verified a published W3C derived-proof vector. |
| OIDF 5.3.5 Verifier regression | mdoc plan `nljabwEtUuhZi` had 3 `PASSED` and 4 `REVIEW`. SD-JWT VC plan `3Pab94UaqrMu7` had 9 `PASSED` and 5 `REVIEW`. Screenshots are attached to all review cases. |
| OIDF 5.3.5 Wallet regression | mdoc issuance plan `JrJGMQ8lGSY5e` had 23 `PASSED`, with no failures or warnings. |

The local OIDF 5.3.5 PID wallet fixture did not supply the requested age attribute. The age and Longfellow result above uses separately generated signed test documents. Registered RP tests against the EU reference Wallet still need a WRPAC, WRPRC, and trusted test-issuer provisioning for the selected environment. The standalone browser path is the DC API path exercised here. The Send delivery SDK's existing native bridges have their own interoperability work.

Use the [EU Launchpad registration guide](https://github.com/eu-digital-identity-wallet/eudi-srv-web-relyingparty-registration-py/blob/main/launchpad2026.md) for sandbox certificates. See [ARF 3.0.0 Annex 2](https://eudi.dev/3.0.0/annexes/annex-2/annex-2.02-high-level-requirements-by-topic/), the [EU Proof of Age profile](https://docs.ageverification.dev/av-doc-technical-specification/docs/annexes/annex-A/annex-A-av-profile/), and the [W3C BBS Interoperability Report](https://w3c.github.io/vc-di-bbs-test-suite/).
