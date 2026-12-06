# OpenID4VC conformance results

Send was tested on 2026-12-06 with the official OIDF suite 5.3.5 (revision `246b2c1`) running locally. The test inputs were synthetic credentials and disposable certificates.

| Send role | OIDF plan and variants | Local plan ID | Suite result |
| --- | --- | --- | --- |
| OpenID4VP 1.0 Final / HAIP 1.0 Verifier | `oid4vp-1final-verifier-haip-test-plan`, `iso_mdl`, `direct_post.jwt` | `rJO8gh0wi2P8v` | 7 `FINISHED`, 3 `PASSED`, 4 `REVIEW`. |

The Verifier rejected the invalid session transcript, the revoked status-list entry, and the revoked identifier-list entry. The positive modules covered presentation, POST retrieval of the Request Object, repeated retrieval, and a credential without status. Those four modules have browser screenshots attached for OIDF review. The run recorded zero failures and warnings.

Reproduce the run using the [HTTPS Verifier instructions](../design/oid4vp-mdoc-dc-api.md#5-oid4vp-10-final--haip-10-の-https-verifier). The evidence covers the Node.js Verifier with the suite's mock Wallet. Production trust provisioning, physical Wallet interoperability, and formal certification have separate acceptance steps.
