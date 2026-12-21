// SPDX-License-Identifier: MIT OR Apache-2.0
//! Test-only stdin/stdout exchange with test/interop/timestamp.mjs.
use send_crypto::cose::{CoseSigner, SigningKeyPair};
use send_crypto::receipt::{
    PqcTimestampEvidence, build_rfc3161_timestamp_req, issue_pqc_timestamp_token,
    verify_pqc_timestamp_token,
};
use send_types::DidJwk;

fn main() {
    let (expected, token): (DidJwk, PqcTimestampEvidence) =
        serde_json::from_reader(std::io::stdin()).unwrap();
    let digest = [42u8; 48];
    verify_pqc_timestamp_token(&token, &digest, Some(&expected)).unwrap();
    let signer = SigningKeyPair::generate_ml_dsa_87().unwrap();
    let evidence = issue_pqc_timestamp_token(
        &digest,
        "sha-384",
        &signer,
        "2026-12-19T00:00:01.123Z",
        Some("1.2.3.4"),
    )
    .unwrap();
    let requests: Vec<_> = ["sha-256", "sha-384"]
        .iter()
        .flat_map(|alg| {
            let input = vec![42u8; if *alg == "sha-256" { 32 } else { 48 }];
            [vec![], vec![0], vec![0, 1], vec![0x80], vec![0, 0x80]].map(|nonce| {
                hex::encode(build_rfc3161_timestamp_req(&input, alg, Some(&nonce)).unwrap())
            })
        })
        .collect();
    serde_json::to_writer(std::io::stdout(), &(signer.did(), evidence, requests)).unwrap();
}
