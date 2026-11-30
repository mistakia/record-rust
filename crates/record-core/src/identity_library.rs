//! The state an identity library records (§4.8.2 to §4.8.4): the libraries
//! it claims, retired for good by any DEL, its links, its pins, and its
//! profile. Resolution is per (type, key), which the oplog's state keys
//! already are. Whether a claimed library is really owned needs its AC
//! chain, which the node checks. The state is derived from the oplog, never
//! persisted beside it.

use crate::identity_record::{IdentityOperation, IdentityRecord, ProfileRecord};
use crate::operation::Operation;
use crate::oplog::{compare_current_state, Oplog, VerifiedEntry};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimedLibrary {
    /// Whether a DEL retired it; retirement is terminal.
    pub retired: bool,
    /// Its PUT that is least under §4.4.2 order: the oldest, which orders
    /// the own libraries.
    pub first_put: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentityLibraryState {
    /// Every address with a library record.
    pub libraries: BTreeMap<String, ClaimedLibrary>,
    /// The link set: addresses whose current link record is a PUT, with
    /// their alias.
    pub links: BTreeMap<String, Option<String>>,
    /// Canonical CIDs whose current pin record is a PUT.
    pub pins: BTreeSet<String>,
    /// The current profile record, if any.
    pub profile: Option<ProfileRecord>,
}

fn identity_operation(entry: &VerifiedEntry) -> Option<&IdentityOperation> {
    match &entry.operation {
        Operation::Identity(operation) => Some(operation),
        _ => None,
    }
}

/// The entry §4.4.2 order sorts last: the least, where the current entry is
/// the greatest. The record timestamp stands in for the envelope's.
pub fn least_entry<'a>(entries: impl IntoIterator<Item = &'a VerifiedEntry>) -> Option<&'a VerifiedEntry> {
    entries.into_iter().fold(None, |least, entry| match least {
        Some(least) if compare_current_state(&entry.hashed, &least.hashed) != Ordering::Greater => Some(least),
        _ => Some(entry),
    })
}

pub fn identity_library_state(oplog: &Oplog) -> IdentityLibraryState {
    let mut state = IdentityLibraryState::default();
    for state_key in oplog.state_keys() {
        let entries: Vec<&VerifiedEntry> = oplog
            .entries_for_key(state_key)
            .filter(|entry| identity_operation(entry).is_some())
            .collect();
        let current = oplog.current(state_key).and_then(identity_operation);
        if state_key.starts_with("library:") {
            // A DEL names only the key, so the address comes from a PUT for it.
            let puts = entries
                .iter()
                .copied()
                .filter(|entry| matches!(identity_operation(entry), Some(IdentityOperation::Put { .. })));
            if let Some(first) = least_entry(puts) {
                if let Some(IdentityOperation::Put {
                    record: IdentityRecord::Library { address, .. },
                    ..
                }) = identity_operation(first)
                {
                    let retired = entries
                        .iter()
                        .any(|entry| matches!(identity_operation(entry), Some(IdentityOperation::Del { .. })));
                    state.libraries.insert(
                        address.clone(),
                        ClaimedLibrary {
                            retired,
                            first_put: first.hashed.hash.clone(),
                        },
                    );
                }
            }
            continue;
        }
        match current {
            Some(IdentityOperation::Put {
                record: IdentityRecord::Link { address, alias, .. },
                ..
            }) => {
                state.links.insert(address.clone(), alias.clone());
            }
            Some(IdentityOperation::Put {
                record: IdentityRecord::Pin { cid, .. },
                ..
            }) => {
                state.pins.insert(cid.clone());
            }
            Some(IdentityOperation::Put {
                record: IdentityRecord::Profile(profile),
                ..
            }) => state.profile = Some(profile.clone()),
            _ => {}
        }
    }
    state
}
