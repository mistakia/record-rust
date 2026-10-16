//! Gossipsub configured to interoperate with @libp2p/gossipsub under its
//! StrictSign default: signed messages only, and a message id equal to
//! js `msgIdFnStrictSign` — the sender's protobuf public key followed by
//! the 8-byte big-endian sequence number.

use anyhow::{anyhow, Result};
use libp2p::gossipsub::{self, ConfigBuilder, MessageAuthenticity, MessageId, ValidationMode};
use libp2p::identity::Keypair;
use libp2p::multihash::Multihash;
use libp2p::PeerId;

/// Record messages are at most 256 KiB of JSON; leave room for RPC framing.
pub const MAX_TRANSMIT_BYTES: usize = 1024 * 1024;
/// Multihash code of an identity multihash, which inlines an Ed25519 or
/// secp256k1 public key in its peer id.
const IDENTITY_MULTIHASH_CODE: u64 = 0x00;

/// The js StrictSign message id for a message from `source` with `sequence_number`.
pub fn strict_sign_message_id(source: &PeerId, sequence_number: u64) -> Option<Vec<u8>> {
    let multihash = Multihash::<64>::from_bytes(&source.to_bytes()).ok()?;
    if multihash.code() != IDENTITY_MULTIHASH_CODE {
        return None;
    }
    let mut id = multihash.digest().to_vec();
    id.extend_from_slice(&sequence_number.to_be_bytes());
    Some(id)
}

fn message_id(message: &gossipsub::Message) -> MessageId {
    match (message.source.as_ref(), message.sequence_number) {
        (Some(source), Some(sequence_number)) => {
            match strict_sign_message_id(source, sequence_number) {
                Some(id) => MessageId::new(&id),
                None => MessageId::new(&message.data),
            }
        }
        // Unsigned messages are rejected under Strict validation before this matters.
        _ => MessageId::new(&message.data),
    }
}

pub fn build_gossipsub(keypair: &Keypair) -> Result<gossipsub::Behaviour> {
    let config = ConfigBuilder::default()
        .validation_mode(ValidationMode::Strict)
        .message_id_fn(message_id)
        .max_transmit_size(MAX_TRANSMIT_BYTES)
        .build()
        .map_err(|error| anyhow!("gossipsub config: {error}"))?;
    gossipsub::Behaviour::new(MessageAuthenticity::Signed(keypair.clone()), config)
        .map_err(|error| anyhow!("gossipsub: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Captured from a live exchange and recomputed by js `msgIdFnStrictSign`
    /// (scripts/check-message-id.mjs).
    #[test]
    fn strict_sign_message_id_matches_js() {
        let source: PeerId = "12D3KooWSa5aniKs5M5r2gdq3jKEBoYS94beA19SKJZK9EQfiwPt"
            .parse()
            .unwrap();
        let id = strict_sign_message_id(&source, 1_792_121_272_966_367_001).unwrap();
        assert_eq!(
            hex::encode(id),
            "08011220f8edcb0f784c65a659d33375a56bc6093163ea2fa988b9ded1bdf7769293f82f18dee4cd7d94c719"
        );
    }
}
