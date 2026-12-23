//! Pure-Rust XEdDSA signing and verification over Curve25519 (X25519 keys),
//! following the Signal XEdDSA specification: https://signal.org/docs/specifications/xeddsa/

use crate::error::{BugleysError, Result};
use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::montgomery::MontgomeryPoint;
use curve25519_dalek::scalar::Scalar;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha512};

fn clamp_scalar_bytes(mut k: [u8; 32]) -> [u8; 32] {
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    k
}

/// Computes `SHA-512(prefix || data)` where `prefix` is 31 `0xFF` bytes prefixed by `0xFE` (matching XEdDSA `hash_i`).
fn hash_with_domain(domain: u8, parts: &[&[u8]]) -> [u8; 64] {
    let mut hasher = Sha512::new();
    let mut prefix = [0xffu8; 32];
    prefix[0] = domain;
    hasher.update(prefix);
    for p in parts {
        hasher.update(p);
    }
    hasher.finalize().into()
}

/// Converts a clamped Curve25519 private key to its canonical Edwards keypair `(A, a)`
/// where `A`'s sign bit is 0.
fn calculate_key_pair(private_key: &[u8; 32]) -> (CompressedEdwardsY, Scalar) {
    let clamped = clamp_scalar_bytes(*private_key);
    let e = Scalar::from_bytes_mod_order(clamped);
    let e_point: EdwardsPoint = &e * ED25519_BASEPOINT_TABLE;
    let compressed = e_point.compress();
    let sign = (compressed.as_bytes()[31] & 0x80) >> 7;
    let mut a_bytes = *compressed.as_bytes();
    a_bytes[31] &= 0x7f;
    let a = if sign == 0 { e } else { -e };
    (CompressedEdwardsY(a_bytes), a)
}

/// Signs `message` using a 32-byte X25519 private key according to Signal's XEdDSA specification.
/// Returns a 64-byte signature `(R || s)` with the sign bit of the public key embedded in `sig[63]`.
pub fn xeddsa_sign(private_key: &[u8], message: &[u8]) -> Result<[u8; 64]> {
    if private_key.len() != 32 {
        return Err(BugleysError::Crypto(format!(
            "XEdDSA private key must be 32 bytes, got {}",
            private_key.len()
        )));
    }
    let mut priv_arr = [0u8; 32];
    priv_arr.copy_from_slice(private_key);
    let mut z = [0u8; 64];
    OsRng.fill_bytes(&mut z);
    xeddsa_sign_with_nonce(&priv_arr, message, &z)
}

/// Deterministic variant of [`xeddsa_sign`] accepting an explicit 64-byte random nonce `z`.
pub fn xeddsa_sign_with_nonce(
    private_key: &[u8; 32],
    message: &[u8],
    z: &[u8; 64],
) -> Result<[u8; 64]> {
    let (a_comp, a) = calculate_key_pair(private_key);
    let a_bytes = a.to_bytes();

    let r_hash = hash_with_domain(0xfe, &[&a_bytes, message, z]);
    let r = Scalar::from_bytes_mod_order_wide(&r_hash);
    let r_point: EdwardsPoint = &r * ED25519_BASEPOINT_TABLE;
    let r_comp = r_point.compress();

    let mut h_hasher = Sha512::new();
    h_hasher.update(r_comp.as_bytes());
    h_hasher.update(a_comp.as_bytes());
    h_hasher.update(message);
    let h_digest: [u8; 64] = h_hasher.finalize().into();
    let h = Scalar::from_bytes_mod_order_wide(&h_digest);

    let s = r + (h * a);

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(r_comp.as_bytes());
    sig[32..].copy_from_slice(&s.to_bytes());
    Ok(sig)
}

/// Verifies a 64-byte XEdDSA signature against a 32-byte (or 33-byte `0x05`-prefixed) X25519 public key.
pub fn xeddsa_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let raw_pub = match public_key.len() {
        32 => public_key,
        33 if public_key[0] == 5 => &public_key[1..],
        _ => return false,
    };
    if signature.len() != 64 {
        return false;
    }

    let mut sig = [0u8; 64];
    sig.copy_from_slice(signature);
    let sign = sig[63] >> 7;
    sig[63] &= 0x7f;
    let mut key = [0u8; 32];
    key.copy_from_slice(raw_pub);
    let Some(point) = MontgomeryPoint(key).to_edwards(sign) else {
        return false;
    };
    let Ok(verifier) = ed25519_dalek::VerifyingKey::from_bytes(point.compress().as_bytes()) else {
        return false;
    };
    verifier
        .verify_strict(message, &ed25519_dalek::Signature::from_bytes(&sig))
        .is_ok()
}
