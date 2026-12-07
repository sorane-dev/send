# OpenID4VC conformance results

Send was tested on 2026-12-06 with the official OIDF suite 5.3.5 (revision `246b2c1`) running locally. The test inputs were synthetic credentials and disposable certificates.

| Send role | OIDF plan and variants | Local plan ID | Suite result |
| --- | --- | --- | --- |
| OpenID4VCI 1.0 Final / HAIP 1.0 Wallet | `oid4vci-1_0-wallet-haip-test-plan`, `mdoc`, `wallet_initiated` | `ittJVUXQ9H9iB` | All 23 modules `FINISHED/PASSED`, including 11 FAPI modules. |
| OpenID4VP 1.0 Final / HAIP 1.0 Verifier | `oid4vp-1final-verifier-haip-test-plan`, `iso_mdl`, `direct_post.jwt` | `c1Df5ErNQJIZW` | 7 `FINISHED`, 3 `PASSED`, 4 `REVIEW` with browser evidence attached. |
| OpenID4VCI 1.0 Final / HAIP 1.0 Wallet | `mdoc`, `wallet_initiated`, `eu.europa.ec.eudi.pid.mdoc.1.jwt.keyattest` | `2deqFQPDiPqgr` | All 23 modules `FINISHED/PASSED`, including batch and encrypted issuance. |
| OpenID4VCI 1.0 Final / HAIP 1.0 Wallet | `oid4vci-1_0-wallet-haip-test-plan`, `mdoc`, `issuer_initiated`, `by_reference` | `0taIJaI8tW8YL` | All 23 modules `FINISHED/PASSED`. |
| OpenID4VCI 1.0 Final / HAIP 1.0 Wallet | `oid4vci-1_0-wallet-haip-test-plan`, `mdoc`, `issuer_initiated`, `by_value` | `fMsJJK39ketrS` | All 23 modules `FINISHED/PASSED`. |
| OpenID4VP 1.0 Final / HAIP 1.0 Wallet | `oid4vp-1final-wallet-haip-test-plan`, `iso_mdl` format, `eudi_pid` credential type, `direct_post.jwt` | `GlhjokSpsHs1s` | 18 `FINISHED`, 8 `PASSED`, 10 `REVIEW`. |
| OpenID4VP 1.0 Final / HAIP 1.0 Verifier | `oid4vp-1final-verifier-haip-test-plan`, `sd_jwt_vc`, `direct_post.jwt` | `1gts78kumfHy2` | 14 `FINISHED`, 9 `PASSED`, 5 `REVIEW` with browser evidence attached. |

The Wallet runs covered immediate, deferred, batch and encrypted issuance, Client Attestation challenges, issuance notifications, and FAPI rejection cases. They loaded each accepted mdoc from the encrypted vault and checked its binding to the original holder key. A separate Chrome run (`U31TynxIGrnzA`) exercised the CLI callback and rejected callback reuse.

The mdoc Verifier rejected the invalid session transcript, the revoked status-list entry, and the revoked identifier-list entry. All four positive modules showed `Presentation verified` in the initiating browser, rejected access from another browser with HTTP 403, and rejected reuse of the return code with HTTP 400. The December 7 rerun verified the suite's critical `mdlDS` certificate extension against the document-signing purpose.

The issuer-initiated runs checked both ways of conveying a Credential Offer, including the issuer state in PAR. A browser run also exercised the Send Wallet CLI with a reference offer (`tjWxnjcySjk4h`, module `r3SjxDXJjKFvq7F`). It stored the credential and rejected callback reuse. Send then received a synthetic EU PID mdoc from the suite's issuer (`vwdOFJnWQV2PG`, module `NrOHLcvDaoW9cUw`), loaded it with its original holder key from the encrypted vault, and used that same mdoc for the OID4VP Wallet plan. Chrome exercised Send's confirmation page and Verifier return. The negative modules have screenshots of Send's rejection or missing-credential screen.

The SD-JWT VC Verifier rejected a wrong credential type, revoked status, invalid issuer and holder signatures, wrong `sd_hash`, `aud` and `nonce`, and stale and future key-binding timestamps. The positive modules for both Verifier formats have screenshots of successful browser verification. The plans listed above recorded zero failures and warnings on the reported runs.

Reproduce the runs using the [Wallet instructions](../../deploy/oid4vci-wallet/README.md#run-the-official-conformance-plan) and the [Verifier instructions](../design/oid4vp-mdoc-dc-api.md#oidf-suite-での再現). The evidence covers the Send Node.js Wallet and HTTPS Verifier with synthetic credentials, browser confirmation, and the suite's emulated peers. Production trust provisioning and formal certification have separate acceptance steps.

The Android and browser DC API bridges still need external Wallet interoperability testing. The existing Send delivery path builds `OpenID4VPHandover` with the client ID and an encoded thumbprint. [OpenID4VP 1.0 Appendix B.2.6.2](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html) specifies `OpenID4VPDCAPIHandover` with the origin, nonce, and a byte-string thumbprint for an encrypted response. The redirect-based Wallet plan uses Appendix B.2.6.1.

The standalone Verifier's EUDI age profiles, browser DC API route, and unlinkability experiments have a separate [verification record](eudi-privacy.md).
