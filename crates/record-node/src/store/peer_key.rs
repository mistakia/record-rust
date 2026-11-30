//! The libp2p peer key as record-node's Helia keeps it: the libp2p keychain
//! entry `self`, with no keychain password. `/pkcs8/self` holds the
//! protobuf-encoded private key sealed by @libp2p/crypto's AES-GCM cipher,
//! multibase base64 (`m`) of salt (16) || nonce (12) || ciphertext || tag (16),
//! under an AES-128 key from PBKDF2-HMAC-SHA256 over the empty password with
//! 32767 iterations. `/info/self` is `{"name":"self","id":<key id>}`.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce};
use data_encoding::BASE64_NOPAD;
use libp2p::identity::Keypair;
use libp2p::PeerId;
use rand::RngCore;
use sha2::{Digest as _, Sha256};

use super::datastore::Datastore;
use super::{StoreError, StoreResult};

const SELF_KEY: &str = "/pkcs8/self";
const SELF_INFO: &str = "/info/self";
const SALT_LENGTH: usize = 16;
const NONCE_LENGTH: usize = 12;
const TAG_LENGTH: usize = 16;
const KEY_LENGTH: usize = 16;
const ITERATIONS: u32 = 32767;
/// The keychain's data-encryption key when no password is configured.
const PASSWORD: &[u8] = b"";

pub struct PeerKey {
    keypair: Keypair,
}

impl PeerKey {
    /// The stored peer key, or `None` when the datastore has none. A stored
    /// key that does not decrypt or decode refuses: a fresh key would give
    /// the node a different peer id.
    pub fn load(datastore: &Datastore) -> StoreResult<Option<Self>> {
        let Some(sealed) = datastore.get(SELF_KEY)? else {
            return Ok(None);
        };
        let refuse = |reason: &str| StoreError::PeerKey {
            path: datastore.path_of(SELF_KEY).unwrap_or_default(),
            reason: reason.to_owned(),
        };
        let text = std::str::from_utf8(&sealed).map_err(|_| refuse("not text"))?;
        let protobuf = open(text).ok_or_else(|| refuse("does not decrypt with the keychain's empty password"))?;
        let keypair = Keypair::from_protobuf_encoding(&protobuf).map_err(|error| refuse(&error.to_string()))?;
        Ok(Some(Self { keypair }))
    }

    /// Generate an Ed25519 key, libp2p's default, and store it as the
    /// keychain would.
    pub fn create(datastore: &Datastore) -> StoreResult<Self> {
        let key = Self {
            keypair: Keypair::generate_ed25519(),
        };
        key.save(datastore)?;
        Ok(key)
    }

    pub fn from_keypair(keypair: Keypair) -> Self {
        Self { keypair }
    }

    pub fn save(&self, datastore: &Datastore) -> StoreResult<()> {
        let protobuf = self.protobuf();
        datastore.put(SELF_KEY, seal(&protobuf).as_bytes())?;
        let info = serde_json::json!({ "name": "self", "id": key_id(&protobuf) });
        datastore.put(SELF_INFO, info.to_string().as_bytes())
    }

    pub fn keypair(&self) -> &Keypair {
        &self.keypair
    }

    pub fn peer_id(&self) -> PeerId {
        self.keypair.public().to_peer_id()
    }

    fn protobuf(&self) -> Vec<u8> {
        self.keypair
            .to_protobuf_encoding()
            .expect("every key type the node holds encodes")
    }
}

fn derive_key(salt: &[u8]) -> [u8; KEY_LENGTH] {
    let mut key = [0u8; KEY_LENGTH];
    pbkdf2::pbkdf2_hmac::<Sha256>(PASSWORD, salt, ITERATIONS, &mut key);
    key
}

fn open(text: &str) -> Option<Vec<u8>> {
    let sealed = BASE64_NOPAD.decode(text.trim().strip_prefix('m')?.as_bytes()).ok()?;
    if sealed.len() < SALT_LENGTH + NONCE_LENGTH + TAG_LENGTH {
        return None;
    }
    let (salt, rest) = sealed.split_at(SALT_LENGTH);
    let (nonce, ciphertext_and_tag) = rest.split_at(NONCE_LENGTH);
    let cipher = Aes128Gcm::new(&derive_key(salt).into());
    cipher.decrypt(Nonce::from_slice(nonce), ciphertext_and_tag).ok()
}

fn seal(plaintext: &[u8]) -> String {
    let mut salt = [0u8; SALT_LENGTH];
    let mut nonce = [0u8; NONCE_LENGTH];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce);
    let cipher = Aes128Gcm::new(&derive_key(&salt).into());
    let ciphertext_and_tag = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext)
        .expect("AES-GCM encrypts any key-sized input");
    let mut sealed = Vec::with_capacity(SALT_LENGTH + NONCE_LENGTH + ciphertext_and_tag.len());
    sealed.extend_from_slice(&salt);
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(&ciphertext_and_tag);
    format!("m{}", BASE64_NOPAD.encode(&sealed))
}

/// The keychain's key id: base58btc of the sha2-256 multihash of the
/// protobuf private key, without the multibase prefix.
fn key_id(protobuf: &[u8]) -> String {
    let mut multihash = vec![0x12, 0x20];
    multihash.extend_from_slice(&Sha256::digest(protobuf));
    bs58::encode(multihash).into_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_key_opens() {
        let protobuf = Keypair::generate_ed25519().to_protobuf_encoding().unwrap();
        assert_eq!(open(&seal(&protobuf)).unwrap(), protobuf);
        let mut tampered = seal(&protobuf).into_bytes();
        let last = tampered.len() - 2;
        tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
        assert!(open(std::str::from_utf8(&tampered).unwrap()).is_none());
    }
}
