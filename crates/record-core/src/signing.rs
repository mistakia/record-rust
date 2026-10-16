//! Entry signing (§3.4.5). record-node signs `sha256(dag-cbor(unsigned))`
//! with noble's default prehash, so the ECDSA message hash is
//! `sha256(sha256(cbor))`; signatures are RFC 6979, low-S, DER, lowercase hex.

use crate::entry::{SignedEntry, UnsignedEntry};
use anyhow::{Context, Result};
use k256::ecdsa::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use sha2::{Digest as _, Sha256};

pub struct RecordIdentity {
    signing_key: SigningKey,
}

impl RecordIdentity {
    pub fn from_private_key_hex(private_key_hex: &str) -> Result<Self> {
        let bytes = hex::decode(private_key_hex.trim()).context("private key is not hex")?;
        Ok(Self {
            signing_key: SigningKey::from_slice(&bytes)?,
        })
    }

    /// Compressed public key, 66 lowercase hex characters.
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.signing_key.verifying_key().to_encoded_point(true).as_bytes())
    }

    pub fn signature_der_hex(&self, unsigned: &UnsignedEntry) -> Result<String> {
        let digest = Sha256::digest(crate::dag_cbor::encode(unsigned)?);
        // `sign` hashes its message with SHA-256 again, matching noble's prehash.
        let signature: Signature = self.signing_key.sign(&digest);
        let signature = signature.normalize_s().unwrap_or(signature);
        Ok(hex::encode(signature.to_der().as_bytes()))
    }

    pub fn sign(&self, unsigned: UnsignedEntry) -> Result<SignedEntry> {
        let sig = self.signature_der_hex(&unsigned)?;
        Ok(SignedEntry::from_unsigned(unsigned, self.public_key_hex(), sig))
    }
}

/// Verify a signed entry against its own `key`, as record-node does: the key
/// must be 66 lowercase hex characters of a compressed point, high-S
/// signatures are accepted, and any malformed key or signature is a failed
/// verification rather than an error.
pub fn verify_entry(entry: &SignedEntry) -> bool {
    is_compressed_public_key_hex(&entry.key) && verify_signature(entry).unwrap_or(false)
}

pub fn is_compressed_public_key_hex(key: &str) -> bool {
    key.len() == 66
        && (key.starts_with("02") || key.starts_with("03"))
        && key
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn verify_signature(entry: &SignedEntry) -> Result<bool> {
    let verifying_key = VerifyingKey::from_sec1_bytes(&hex::decode(&entry.key)?)?;
    let signature = Signature::from_der(&hex::decode(&entry.sig)?)?;
    let signature = signature.normalize_s().unwrap_or(signature);
    let digest = Sha256::digest(crate::dag_cbor::encode(&entry.unsigned())?);
    Ok(verifying_key.verify(&digest, &signature).is_ok())
}
