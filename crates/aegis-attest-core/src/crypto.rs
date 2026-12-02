//! ML-DSA-65 (FIPS 204) and SLH-DSA-SHA2-128f (FIPS 205) verification, pure Rust,
//! empty context string (the "pure" signing mode the engine uses).

use base64::Engine;

pub const ML_DSA_65_PK_LEN: usize = 1952;
pub const ML_DSA_65_SIG_LEN: usize = 3309;
pub const SLH_DSA_128F_PK_LEN: usize = 32;
pub const SLH_DSA_128F_SIG_LEN: usize = 17088;

/// Strict standard base64 (padding required, canonical trailing bits).
pub fn b64decode(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(s).ok()
}

pub fn b64encode(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// Signer fingerprint: lowercase hex SHA3-256 of the raw public key.
pub fn fingerprint(pk: &[u8]) -> String {
    crate::merkle::sha3_hex(pk)
}

pub fn verify_ml_dsa_65(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
    let (Ok(pk), Ok(sig)) = (
        <&EncodedVerifyingKey<MlDsa65>>::try_from(pk),
        <&EncodedSignature<MlDsa65>>::try_from(sig),
    ) else {
        return false;
    };
    let Some(sig) = Signature::<MlDsa65>::decode(sig) else {
        return false;
    };
    VerifyingKey::<MlDsa65>::decode(pk).verify_with_context(msg, b"", &sig)
}

pub fn verify_slh_dsa_sha2_128f(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    use slh_dsa::{Sha2_128f, Signature, VerifyingKey};
    if pk.len() != SLH_DSA_128F_PK_LEN || sig.len() != SLH_DSA_128F_SIG_LEN {
        return false;
    }
    let (Ok(vk), Ok(sig)) = (
        VerifyingKey::<Sha2_128f>::try_from(pk),
        Signature::<Sha2_128f>::try_from(sig),
    ) else {
        return false;
    };
    vk.try_verify_with_context(msg, b"", &sig).is_ok()
}
