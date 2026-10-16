//! The libp2p peer key: Ed25519, persisted in libp2p's protobuf encoding.
//! It is separate from the secp256k1 Record identity that signs entries.

use anyhow::{Context, Result};
use libp2p::identity::Keypair;
use std::path::Path;

pub fn load_or_create_peer_key(path: &Path) -> Result<Keypair> {
    if path.exists() {
        let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
        return Keypair::from_protobuf_encoding(&bytes)
            .context("peer key file is not a libp2p protobuf key");
    }
    let keypair = Keypair::generate_ed25519();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, keypair.to_protobuf_encoding()?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(keypair)
}
