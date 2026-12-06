# OpenID4VC conformance results

Send was tested on 2026-12-06 with the official OIDF suite 5.3.5 (revision `246b2c1`) running locally. The test inputs were synthetic credentials and disposable certificates.

| Send role | OIDF plan and variants | Local plan ID | Suite result |
| --- | --- | --- | --- |
| OpenID4VCI 1.0 Final / HAIP 1.0 Wallet | `oid4vci-1_0-wallet-haip-test-plan`, `mdoc`, `wallet_initiated` | `ittJVUXQ9H9iB` | All 23 modules `FINISHED/PASSED`, including 11 FAPI modules. |
| OpenID4VP 1.0 Final / HAIP 1.0 Verifier | `oid4vp-1final-verifier-haip-test-plan`, `iso_mdl`, `direct_post.jwt` | `Hk3qiraYsFfyw` | 7 `FINISHED`, 3 `PASSED`, 4 `REVIEW`. |

The Wallet run covered immediate, deferred, batch and encrypted issuance, Client Attestation challenges, issuance notifications, and FAPI rejection cases. It loaded each accepted mdoc from the encrypted vault and checked its binding to the original holder key. A separate Chrome run (`U31TynxIGrnzA`) exercised the CLI callback and rejected callback reuse. The three selected key-attestation runs in `zwBekWjGObpRN` also passed.

The Verifier rejected the invalid session transcript, the revoked status-list entry, and the revoked identifier-list entry. The positive modules covered presentation, POST retrieval of the Request Object, repeated retrieval, and a credential without status. Those four modules have browser screenshots attached for OIDF review. The run recorded zero failures and warnings.

Reproduce the runs using the [Wallet instructions](../../deploy/oid4vci-wallet/README.md#run-the-official-conformance-plan) and the [Verifier instructions](../design/oid4vp-mdoc-dc-api.md#oidf-suite-での再現). The evidence covers the Node.js Wallet CLI and Verifier with the suite's emulated counterparts. Issuer-initiated issuance, SD-JWT VC, production trust provisioning, physical Wallet interoperability, and formal certification have separate acceptance steps.
