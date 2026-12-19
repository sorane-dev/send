// SPDX-License-Identifier: MIT OR Apache-2.0
pub mod audit;
pub mod compliance;
pub mod directory;
pub mod kvs;
pub mod ssrf;
pub mod store;
pub mod stream;
pub mod tee;

use base64ct::{Base64UrlUnpadded, Encoding};
use send_crypto::cose::{key_hash_from_did, verify_cose_sign1};
use send_types::{DidJwk, KeyHash};
use store::RelayStore;

pub async fn verify_challenge_credentials(
    store: &dyn RelayStore,
    did_str: &str,
    nonce: &str,
    sig_b64: &str,
    now_ms: u64,
) -> Result<(DidJwk, KeyHash), &'static str> {
    if did_str.len() > 8192 || nonce.len() > 256 || sig_b64.len() > 32768 {
        return Err("challenge_header_too_large");
    }
    let did: DidJwk = did_str.parse().map_err(|_| "invalid_did")?;
    let pub_jwk = did.decode_public_jwk().map_err(|_| "invalid_did")?;
    let bucket = key_hash_from_did(&did).map_err(|_| "invalid_did")?;

    let sig_bytes =
        Base64UrlUnpadded::decode_vec(sig_b64).map_err(|_| "invalid_challenge_signature")?;
    let verified =
        verify_cose_sign1(&sig_bytes, &pub_jwk, &[]).map_err(|_| "invalid_challenge_signature")?;
    let expected = format!("{nonce}:{bucket}");
    if verified.payload != expected.as_bytes() {
        return Err("challenge_payload_mismatch");
    }
    let consumed = store
        .consume_challenge(nonce, &bucket, now_ms)
        .await
        .map_err(|_| "store_error")?;
    if !consumed {
        return Err("invalid_or_expired_nonce");
    }
    Ok((did, bucket))
}
