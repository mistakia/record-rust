//! This node's announcement (§5.3.2) over record-core's codec: own
//! recordstores first, the default one leading, then each open, non-empty
//! link, each with the signed entry carrying its current About record;
//! never an identity, listens or labels library. Profiles are this
//! identity's own and the verified ones of linked libraries' single-key
//! owners. Libraries after the own ones are trimmed from the end until the
//! message fits the 256 KiB bound.

use std::collections::BTreeMap;

use record_core::entry::SignedEntry;
use record_core::identity_record::PROFILE_KEY;
use record_core::message::{encode_announcement, signed_entry_json, AnnouncedLibrary, Announcement};
use record_core::operation::Operation;
use record_core::records::ABOUT_KEY;
use serde_json::Value;

use super::Board;
use crate::peer::State;

/// An announced library with the JSON form of its About entry.
pub fn announced_library(address: &str, about: Option<&SignedEntry>) -> AnnouncedLibrary {
    AnnouncedLibrary {
        address: address.to_owned(),
        about: about.and_then(|entry| signed_entry_json(entry).ok()),
    }
}

/// The encoded announcement: `own_count` own libraries lead `libraries`;
/// `profiles` holds each owner's profile entry at most once, keyed by its
/// signing key. `None` when even the own libraries do not fit.
pub fn compose(
    libraries: Vec<AnnouncedLibrary>,
    own_count: usize,
    owners: &BTreeMap<String, String>,
    profiles: Vec<Value>,
) -> Option<Vec<u8>> {
    if libraries.is_empty() {
        return None;
    }
    encode_announcement(&Announcement { libraries, profiles }, own_count, owners)
}

/// This node's announcement now, or `None` when it announces nothing.
pub(crate) fn build_announcement(state: &State, board: &Board) -> Option<Vec<u8>> {
    let default = state.default_own_library().ok().flatten();
    let mut own = state.own_recordstore_addresses().ok()?;
    own.sort_by_key(|address| Some(address) != default.as_ref());
    let linked: Vec<String> = state
        .linked_addresses()
        .ok()?
        .into_iter()
        .filter(|address| !own.contains(address))
        .filter(|address| state.libraries.get(address).is_some_and(|oplog| !oplog.is_empty()))
        .collect();
    let mut libraries = Vec::new();
    let mut owners = BTreeMap::new();
    for address in own.iter().chain(&linked) {
        let oplog = state.libraries.get(address);
        let about = oplog
            .and_then(|oplog| oplog.live_entry(&ABOUT_KEY))
            .filter(|entry| matches!(entry.operation, Operation::About { .. }))
            .map(|entry| &entry.hashed.entry);
        libraries.push(announced_library(address, about));
        if let Some([owner]) = oplog.map(|oplog| oplog.chain().write_list()) {
            owners.insert(address.clone(), owner.clone());
        }
    }
    let public_key = state.public_key();
    let mut profiles: Vec<(String, Value)> = Vec::new();
    let own_profile = state
        .identity_oplog()
        .ok()
        .and_then(|oplog| oplog.live_entry(&format!("profile:{}", *PROFILE_KEY)))
        .and_then(|entry| signed_entry_json(&entry.hashed.entry).ok());
    if let Some(profile) = own_profile {
        profiles.push((public_key, profile));
    }
    for owner in owners.values() {
        if profiles.iter().any(|(key, _)| key == owner) {
            continue;
        }
        if let Some(profile) = board.profile(owner) {
            if let Ok(json) = signed_entry_json(&profile.0.entry) {
                profiles.push((owner.clone(), json));
            }
        }
    }
    compose(
        libraries,
        own.len(),
        &owners,
        profiles.into_iter().map(|(_, profile)| profile).collect(),
    )
}

#[cfg(test)]
mod tests {
    use record_core::entry::signed_entry_from_json;

    use super::*;

    fn vector_case(name: &str) -> Value {
        let dir = std::env::var("RECORD_DOCS_DIR")
            .unwrap_or_else(|_| format!("{}/../../../record-docs", env!("CARGO_MANIFEST_DIR")));
        let path = format!("{dir}/spec/fixtures/vectors/network-message-vector.json");
        let text = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{path}: {error}"));
        let vector: Value = serde_json::from_str(&text).unwrap();
        vector["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == name)
            .cloned()
            .unwrap()
    }

    /// The vector's entries, held as signed entries the way an oplog holds
    /// them, announce as the vector's message: the same JSON and byte
    /// length. Each map's keys come out in sorted order rather than the
    /// generator's insertion order; a receiver re-encodes with dag-cbor, so
    /// the order changes no hash or signature.
    #[test]
    fn an_announcement_from_held_entries_encodes_as_the_vector() {
        let case = vector_case("announcement");
        let message = &case["inputs"]["message"];
        let library = &message["libraries"][0];
        let about = signed_entry_from_json(&library["about"]).unwrap();
        let profile = signed_entry_from_json(&message["profiles"][0]).unwrap();
        let address = library["address"].as_str().unwrap();
        let owners = BTreeMap::from([(address.to_owned(), profile.entry.key.clone())]);
        let bytes = compose(
            vec![announced_library(address, Some(&about.entry))],
            1,
            &owners,
            vec![signed_entry_json(&profile.entry).unwrap()],
        )
        .unwrap();
        let expected: Value = serde_json::from_str(case["expected"]["json"].as_str().unwrap()).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), expected);
        assert_eq!(bytes.len() as u64, case["expected"]["byte_length"].as_u64().unwrap());
        let decoded = record_core::message::decode_announcement(&bytes).unwrap();
        let about_again = signed_entry_from_json(decoded.libraries[0].about.as_ref().unwrap()).unwrap();
        assert_eq!(about_again.hash, case["expected"]["about_entry_hash"].as_str().unwrap());
        let profile_again = signed_entry_from_json(&decoded.profiles[0]).unwrap();
        assert_eq!(
            profile_again.hash,
            case["expected"]["profile_entry_hash"].as_str().unwrap()
        );
    }

    /// An oversize announcement keeps every own library and drops linked
    /// ones from the end, with the profiles only they named.
    #[test]
    fn an_oversize_announcement_trims_linked_libraries_from_the_end() {
        let case = vector_case("announcement");
        let message = &case["inputs"]["message"];
        let about = signed_entry_from_json(&message["libraries"][0]["about"]).unwrap();
        let profile = signed_entry_from_json(&message["profiles"][0]).unwrap();
        let address = message["libraries"][0]["address"].as_str().unwrap();
        let mut libraries = vec![announced_library(address, Some(&about.entry))];
        let mut owners = BTreeMap::new();
        for index in 0..400 {
            let linked = record_core::access_control::derive_library(
                &profile.entry.key,
                record_core::access_control::LibraryType::Recordstore,
                &format!("linked{index:04}"),
            )
            .unwrap()
            .address;
            libraries.push(announced_library(&linked, Some(&about.entry)));
            if index == 399 {
                owners.insert(linked, profile.entry.key.clone());
            }
        }
        let untrimmed = encode_announcement(
            &Announcement {
                libraries: libraries.clone(),
                profiles: Vec::new(),
            },
            usize::MAX,
            &BTreeMap::new(),
        );
        assert!(untrimmed.is_none(), "the fixture must not fit");
        let bytes = compose(
            libraries.clone(),
            1,
            &owners,
            vec![signed_entry_json(&profile.entry).unwrap()],
        )
        .unwrap();
        assert!(bytes.len() <= record_core::bounds::NETWORK_MESSAGE_MAX_BYTES);
        let decoded: Value = serde_json::from_slice(&bytes).unwrap();
        let kept = decoded["libraries"].as_array().unwrap();
        assert!(kept.len() > 1 && kept.len() < libraries.len());
        assert_eq!(kept[0]["address"], address);
        for (index, library) in kept.iter().enumerate() {
            assert_eq!(library["address"].as_str().unwrap(), libraries[index].address);
        }
        assert_eq!(
            decoded["profiles"],
            Value::Array(Vec::new()),
            "the dropped owner's profile left too"
        );
        assert!(compose(libraries, 401, &BTreeMap::new(), Vec::new()).is_none());
    }
}
