//! Keys and entry signing (§3.1, §3.3, §3.4). The signing input is
//! dag-cbor(unsigned entry); its SHA-256 digest is the message handed to
//! ECDSA-secp256k1-with-SHA-256, so the ECDSA message hash is
//! `sha256(sha256(cbor))`. Signatures are RFC 6979, low-S, DER, lowercase hex.

use crate::entry::{SignedEntry, UnsignedEntry};
use crate::error::{ErrorCode, ProtocolError, ProtocolResult};
use k256::ecdsa::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use sha2::{Digest as _, Sha256};

pub struct RecordIdentity {
    signing_key: SigningKey,
}

impl RecordIdentity {
    /// Any valid secret scalar, the published test keys included: for
    /// vectors and tests.
    pub fn from_private_key_bytes(bytes: &[u8]) -> ProtocolResult<Self> {
        let signing_key = SigningKey::from_slice(bytes)
            .map_err(|_| ProtocolError::new(ErrorCode::InvalidPrivateKey, "not a valid secp256k1 secret scalar"))?;
        Ok(Self { signing_key })
    }

    pub fn from_private_key_hex(private_key_hex: &str) -> ProtocolResult<Self> {
        let bytes = hex::decode(private_key_hex.trim())
            .map_err(|_| ProtocolError::new(ErrorCode::InvalidPrivateKey, "private key is not hex"))?;
        Self::from_private_key_bytes(&bytes)
    }

    /// A real identity (§3.3): the §3.4.5 test-vector key k = 1 is refused.
    pub fn identity_from_private_key_bytes(bytes: &[u8]) -> ProtocolResult<Self> {
        let is_test_vector_key = bytes.len() == 32 && bytes[..31].iter().all(|byte| *byte == 0) && bytes[31] == 1;
        if is_test_vector_key {
            return Err(ProtocolError::new(
                ErrorCode::TestKeyRefused,
                "the §3.4.5 test-vector key k = 1 is refused as a real identity",
            ));
        }
        Self::from_private_key_bytes(bytes)
    }

    /// Compressed public key, 66 lowercase hex characters.
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.signing_key.verifying_key().to_encoded_point(true).as_bytes())
    }

    pub fn signature_der_hex(&self, unsigned: &UnsignedEntry) -> String {
        // `sign` hashes its message with SHA-256 again, matching noble's prehash.
        let signature: Signature = self.signing_key.sign(&signing_digest(unsigned));
        let signature = signature.normalize_s().unwrap_or(signature);
        hex::encode(signature.to_der().as_bytes())
    }

    pub fn sign(&self, unsigned: UnsignedEntry) -> SignedEntry {
        let sig = self.signature_der_hex(&unsigned);
        SignedEntry::from_unsigned(unsigned, self.public_key_hex(), sig)
    }
}

/// sha256 of the signing input: exactly the six unsigned fields, so a stray
/// `hash`, `key` or `sig` never reaches it (§3.4.1).
pub fn signing_digest(unsigned: &UnsignedEntry) -> [u8; 32] {
    Sha256::digest(crate::dag_cbor::encode(unsigned).expect("an unsigned entry encodes")).into()
}

/// 66 lowercase hex characters of a compressed point, prefix 02 or 03
/// (§3.1); uncompressed and hybrid encodings of the same point are refused.
pub fn is_compressed_public_key_hex(key: &str) -> bool {
    (key.starts_with("02") || key.starts_with("03")) && crate::value::is_lower_hex(key, 66)
}

/// §3.4.4: a signature verifies only in its one encoding, lowercase hex of
/// strict DER with s at most half the curve order. Any other encoding of a
/// valid signature, uppercase hex or the high-S twin (r, n - s), would hash
/// to a twin entry with the same next, so it fails. `from_der` is strict
/// DER. A malformed key or signature is a failed verification, not an error.
pub fn verify_entry_signature(entry: &SignedEntry) -> bool {
    let verify = || -> Option<bool> {
        if !is_lowercase_hex_bytes(&entry.sig) {
            return Some(false);
        }
        let verifying_key = VerifyingKey::from_sec1_bytes(&hex::decode(&entry.key).ok()?).ok()?;
        let signature = Signature::from_der(&hex::decode(&entry.sig).ok()?).ok()?;
        // normalize_s returns a signature only when s is high.
        if signature.normalize_s().is_some() {
            return Some(false);
        }
        Some(
            verifying_key
                .verify(&signing_digest(&entry.unsigned()), &signature)
                .is_ok(),
        )
    };
    verify().unwrap_or(false)
}

/// Lowercase hex of whole bytes, of any length.
fn is_lowercase_hex_bytes(text: &str) -> bool {
    !text.is_empty() && text.len().is_multiple_of(2) && crate::value::is_lower_hex(text, text.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::Clock;
    use crate::Ipld;

    fn signed_entry() -> SignedEntry {
        let mut private_key = [0u8; 32];
        private_key[31] = 2;
        let identity = RecordIdentity::from_private_key_bytes(&private_key).unwrap();
        identity.sign(UnsignedEntry {
            id: "/record/test/library".to_owned(),
            payload: Ipld::Null,
            next: vec![],
            refs: vec![],
            v: 2,
            clock: Clock {
                id: identity.public_key_hex(),
                time: 1,
            },
        })
    }

    #[test]
    fn only_lowercase_low_s_der_verifies() {
        let entry = signed_entry();
        assert!(verify_entry_signature(&entry));

        let uppercase = SignedEntry {
            sig: entry.sig.to_uppercase(),
            ..entry.clone()
        };
        assert_ne!(uppercase.sig, entry.sig);
        assert!(!verify_entry_signature(&uppercase));

        let signature = Signature::from_der(&hex::decode(&entry.sig).unwrap()).unwrap();
        let (r, s) = signature.split_scalars();
        let high_s = Signature::from_scalars(r, -*s).unwrap();
        assert!(high_s.normalize_s().is_some(), "the twin is high-S");
        let high_s = SignedEntry {
            sig: hex::encode(high_s.to_der().as_bytes()),
            ..entry.clone()
        };
        assert!(!verify_entry_signature(&high_s));
    }
}
