//! The peer's side of replication: merging what the engine fetched, the
//! content payloads and blobs that follow a merge, and the replication
//! policy (§4.6.1) deciding item 6. Each runs under the peer lock and
//! returns the events the engine emits once the lock is released.

use std::collections::BTreeMap;

use ipld_core::ipld::Ipld;
use record_core::access_control::LibraryType;
use record_core::filter::filter_matches;
use record_core::identity_record::{IdentityOperation, IdentityRecord};
use record_core::operation::Operation;
use record_core::oplog::VerifiedEntry;
use record_core::records::{decode_payload, validate_track_content};
use record_core::value::{as_list, as_map, str_field};
use serde_json::{json, Value};

use super::json::json_to_ipld;
use super::{PeerResult, State};
use crate::index::entry_pins;
use crate::replication::Notice;
use crate::store::ReplicationMode;

/// What decides a library's item 6.
pub(crate) enum BlobPolicy {
    Keep,
    Skip,
    /// A selective filter over the track view, and the libraries whose
    /// labels the view's `tags` read.
    Selective {
        filter: Ipld,
        label_libraries: Vec<String>,
    },
}

/// What a merge or a payload's arrival changed, for the engine.
#[derive(Default)]
pub(crate) struct Replicated {
    pub merged: Vec<String>,
    /// The library's put count and sorted heads after the merge.
    pub length: i64,
    pub heads: Vec<String>,
    /// Entries whose content payload is not stored, with its CID.
    pub missing_content: Vec<(String, String)>,
    /// Blobs the policy keeps that are not stored yet.
    pub wanted_blobs: Vec<String>,
    pub events: Vec<(&'static str, Value)>,
}

fn track_content(state: &State, entry: &VerifiedEntry) -> Option<(String, Ipld)> {
    let Operation::Track { envelope, .. } = &entry.operation else {
        return None;
    };
    let bytes = state.store.blocks.get(&envelope.content).ok().flatten()?;
    let content = decode_payload(&bytes).ok()?;
    validate_track_content(&content).ok()?;
    Some((envelope.content.clone(), content))
}

/// The object a selective filter reads for one live Track entry (§4.6.1);
/// a field whose source is absent or null is left out.
pub(crate) fn track_view(address: &str, entry: &VerifiedEntry, content: &Ipld, labels: Vec<String>) -> Ipld {
    let mut view = BTreeMap::new();
    view.insert("library_address".to_owned(), Ipld::String(address.to_owned()));
    view.insert("added_by".to_owned(), Ipld::String(entry.hashed.entry.key.clone()));
    if let Operation::Track { envelope, .. } = &entry.operation {
        view.insert("added_at".to_owned(), Ipld::Integer(i128::from(envelope.timestamp)));
    }
    view.insert(
        "tags".to_owned(),
        Ipld::List(labels.into_iter().map(Ipld::String).collect()),
    );
    let map = as_map(content);
    let field = |map: Option<&BTreeMap<String, Ipld>>, key: &str| {
        map.and_then(|map| map.get(key))
            .filter(|value| !matches!(value, Ipld::Null))
            .cloned()
    };
    for (name, value) in [
        ("cid", field(map, "hash")),
        ("audio_size_bytes", field(map, "size")),
        (
            "duration_seconds",
            field(field(map, "audio").as_ref().and_then(as_map), "duration"),
        ),
        ("title", field(field(map, "tags").as_ref().and_then(as_map), "title")),
        ("artist", field(field(map, "tags").as_ref().and_then(as_map), "artist")),
    ] {
        if let Some(value) = value {
            view.insert(name.to_owned(), value);
        }
    }
    let sources: Vec<Ipld> = map
        .and_then(|map| map.get("resolver"))
        .and_then(as_list)
        .unwrap_or_default()
        .iter()
        .filter_map(as_map)
        .filter_map(|resolver| str_field(resolver, "extractor"))
        .map(|extractor| Ipld::String(extractor.to_owned()))
        .collect();
    view.insert("source".to_owned(), Ipld::List(sources));
    Ipld::Map(view)
}

impl State {
    /// Tell the replication engine, when one runs.
    pub(crate) fn notify(&self, notice: Notice) {
        if let Some(notices) = &self.notices {
            let _ = notices.send(notice);
        }
    }

    /// Own libraries keep everything; a link follows its policy, `full`
    /// when none is stored; any other library keeps nothing.
    pub(crate) fn blob_policy(&self, address: &str) -> BlobPolicy {
        let writer = self
            .libraries
            .get(address)
            .is_some_and(|oplog| oplog.chain().is_writer(&self.public_key()));
        self.blob_policy_of(address, writer)
    }

    /// The policy of a library this identity writes to or not, for an open
    /// that has not inserted its oplog yet.
    pub(crate) fn blob_policy_of(&self, address: &str, writer: bool) -> BlobPolicy {
        if writer || address == self.identity_address {
            return BlobPolicy::Keep;
        }
        match self.effective_policy(address) {
            Ok(Some((ReplicationMode::Full, _))) => BlobPolicy::Keep,
            Ok(Some((ReplicationMode::Selective, filter))) => {
                let mut label_libraries = vec![address.to_owned()];
                for own in self.own_libraries().unwrap_or_default() {
                    if matches!(own.library_type, LibraryType::Recordstore | LibraryType::Labels)
                        && !label_libraries.contains(&own.address)
                    {
                        label_libraries.push(own.address);
                    }
                }
                BlobPolicy::Selective {
                    filter: json_to_ipld(&filter),
                    label_libraries,
                }
            }
            _ => BlobPolicy::Skip,
        }
    }

    /// Whether the policy keeps an entry's item 6. A selective filter
    /// decides tracks only (§4.6.1).
    pub(crate) fn keeps(&self, policy: &BlobPolicy, address: &str, entry: &VerifiedEntry) -> bool {
        match policy {
            BlobPolicy::Keep => true,
            BlobPolicy::Skip => false,
            BlobPolicy::Selective {
                filter,
                label_libraries,
            } => {
                let Operation::Track { key, .. } = &entry.operation else {
                    return true;
                };
                let Some((_, content)) = track_content(self, entry) else {
                    return false;
                };
                let labels = self
                    .indexes
                    .query
                    .track_labels(key, label_libraries)
                    .unwrap_or_default();
                filter_matches(Some(filter), &track_view(address, entry, &content, labels))
            }
        }
    }

    /// Pin the entries' blocks, payloads and the blobs the policy keeps
    /// that are stored, and list what is missing.
    fn pin_entries(&mut self, address: &str, hashes: &[String], replicated: &mut Replicated) -> PeerResult<()> {
        let policy = self.blob_policy(address);
        let Some(oplog) = self.libraries.get(address) else {
            return Ok(());
        };
        let mut set = self.indexes.pins.load_set(address)?.unwrap_or_default();
        self.indexes.pins.begin(address)?;
        let mut added = Vec::new();
        for hash in hashes {
            let Some(entry) = oplog.entry(hash) else {
                continue;
            };
            if let Operation::Track { envelope, .. } = &entry.operation {
                if !self.store.blocks.has(&envelope.content).unwrap_or(false) {
                    replicated
                        .missing_content
                        .push((hash.clone(), envelope.content.clone()));
                }
            }
            let keeps = self.keeps(&policy, address, entry);
            let pins = entry_pins(&self.store.blocks, entry, |_| keeps);
            for (cid, recursive) in &pins {
                if *recursive && !set.get(cid).is_some_and(|held| *held) && !self.has_blob(cid) {
                    replicated.wanted_blobs.push(cid.clone());
                }
            }
            added.extend(self.indexes.pins.pin_into(&self.store.blocks, &mut set, pins)?);
        }
        self.indexes.pins.record(address, &added)?;
        self.indexes.pins.settle(address)?;
        Ok(())
    }

    fn entry_events(&self, address: &str, hashes: &[String], replicated: &mut Replicated) -> PeerResult<()> {
        if address == self.identity_address {
            return Ok(());
        }
        let Some(oplog) = self.libraries.get(address) else {
            return Ok(());
        };
        let mut labelled = Vec::new();
        let mut only_labels = true;
        for hash in hashes {
            let Some(entry) = oplog.entry(hash) else {
                continue;
            };
            match &entry.operation {
                Operation::Track { key, .. } => {
                    only_labels = false;
                    if let Ok(track) = self.library_track(address, key) {
                        replicated
                            .events
                            .push(("track:added", json!({ "library_address": address, "track": track })));
                    }
                }
                Operation::TrackDel { key, .. } => {
                    only_labels = false;
                    replicated
                        .events
                        .push(("track:removed", json!({ "library_address": address, "track_id": key })));
                }
                Operation::Labels { record, .. } => {
                    for (track_id, _) in record.pairs() {
                        if !labelled.contains(&track_id.to_owned()) {
                            labelled.push(track_id.to_owned());
                        }
                    }
                }
                _ => only_labels = false,
            }
        }
        if !labelled.is_empty() {
            replicated.events.push((
                "library:labels-changed",
                json!({ "library_address": address, "track_ids": labelled }),
            ));
            if only_labels {
                return Ok(());
            }
        }
        let totals = self.indexes.query.totals(address)?;
        replicated.events.push((
            "library:index-updated",
            json!({
                "library_address": address,
                "track_count": totals.track_count,
                "is_processing_index": false,
                "processing_count": 0,
            }),
        ));
        Ok(())
    }

    /// Merge fetched entry blocks into an open library (§4.5): store them
    /// and the heads, bring the query index up to the oplog, pin, and, for
    /// the identity library, open what it now records or links.
    pub(crate) fn merge_replicated(&mut self, address: &str, blocks: &[Vec<u8>]) -> PeerResult<Replicated> {
        let mut replicated = Replicated::default();
        let State {
            store,
            indexes,
            libraries,
            ..
        } = self;
        let Some(oplog) = libraries.get_mut(address) else {
            return Ok(replicated);
        };
        let result = store.merge(oplog, blocks)?;
        if result.merged.is_empty() {
            return Ok(replicated);
        }
        indexes.query.catch_up(&store.blocks, oplog)?;
        replicated.merged = result.merged.clone();
        self.pin_entries(address, &result.merged, &mut replicated)?;
        self.entry_events(address, &result.merged, &mut replicated)?;
        if address == self.identity_address {
            self.sync_identity()?;
        }
        replicated.length = self.indexes.query.totals(address)?.put_count;
        replicated.heads = self
            .libraries
            .get(address)
            .map(|oplog| oplog.heads().iter().cloned().collect())
            .unwrap_or_default();
        Ok(replicated)
    }

    /// Content payloads that reached the store: index the entries' keys
    /// again and pin what their policy now keeps.
    pub(crate) fn content_arrived(&mut self, address: &str, hashes: &[String]) -> PeerResult<Replicated> {
        let mut replicated = Replicated::default();
        let Some(oplog) = self.libraries.get(address) else {
            return Ok(replicated);
        };
        let keys: Vec<String> = hashes
            .iter()
            .filter_map(|hash| oplog.entry(hash))
            .flat_map(|entry| entry.state_keys.iter().cloned())
            .collect();
        self.indexes.query.project_keys(&self.store.blocks, oplog, keys)?;
        self.pin_entries(address, hashes, &mut replicated)?;
        replicated.missing_content.clear();
        self.entry_events(address, hashes, &mut replicated)?;
        Ok(replicated)
    }

    /// Every live track entry's item 6 the policy keeps, holding those
    /// stored and listing those missing: on open, link and a policy change.
    pub(crate) fn keep_library_blobs(&mut self, address: &str) -> PeerResult<Replicated> {
        let mut replicated = Replicated::default();
        let Some(oplog) = self.libraries.get(address) else {
            return Ok(replicated);
        };
        let hashes: Vec<String> = oplog
            .current_state()
            .values()
            .filter(|hash| {
                oplog.entry(hash).is_some_and(|entry| {
                    matches!(
                        entry.operation,
                        Operation::Track { .. }
                            | Operation::Identity(IdentityOperation::Put {
                                record: IdentityRecord::Profile(_),
                                ..
                            })
                    )
                })
            })
            .cloned()
            .collect();
        self.pin_entries(address, &hashes, &mut replicated)?;
        if let Some(avatar) = self.owner_avatar(address) {
            if !self.has_blob(&avatar) {
                replicated.wanted_blobs.push(avatar);
            }
        }
        Ok(replicated)
    }

    /// The avatar of a linked library's single-key owner from its latest
    /// verified profile, unless the policy is `index_only` (§4.6.1).
    pub(crate) fn owner_avatar(&self, address: &str) -> Option<String> {
        let oplog = self.libraries.get(address)?;
        let [owner] = oplog.chain().write_list() else {
            return None;
        };
        if *owner == self.public_key() {
            return None;
        }
        if matches!(self.blob_policy(address), BlobPolicy::Skip) {
            return None;
        }
        self.board.profile(owner)?.1.avatar
    }

    /// A fetched blob, now stored: pinned into each library's set that
    /// still keeps it, and recursively for a pin record.
    pub(crate) fn land_blob(
        &mut self,
        cid: &str,
        libraries: &[String],
        pinned: bool,
    ) -> PeerResult<Vec<(&'static str, Value)>> {
        let mut events = Vec::new();
        for address in libraries {
            if !self.libraries.contains_key(address) || matches!(self.blob_policy(address), BlobPolicy::Skip) {
                continue;
            }
            let mut set = self.indexes.pins.load_set(address)?.unwrap_or_default();
            self.indexes.pins.begin(address)?;
            let added = self
                .indexes
                .pins
                .pin_into(&self.store.blocks, &mut set, [(cid.to_owned(), true)])?;
            self.indexes.pins.record(address, &added)?;
            self.indexes.pins.settle(address)?;
        }
        if pinned && self.pins()?.contains(cid) {
            self.indexes.pins.pin(&self.store.blocks, cid, true)?;
            events.push(("track:pinned", json!({ "cid": cid })));
        }
        Ok(events)
    }

    /// Pin records whose blobs are not all stored (§4.6.2).
    pub(crate) fn unheld_pins(&self) -> Vec<String> {
        self.pins()
            .unwrap_or_default()
            .into_iter()
            .filter(|cid| !self.has_blob(cid))
            .collect()
    }

    /// Whether a library is one this node wants: the identity library,
    /// one it records, or a link.
    pub(crate) fn wants_library(&self, address: &str) -> bool {
        address == self.identity_address
            || self
                .identity_state()
                .is_ok_and(|state| state.libraries.contains_key(address) || state.links.contains_key(address))
    }

    /// The links whose chain is not stored, so whose replica is not open.
    pub(crate) fn unopened_links(&self) -> Vec<String> {
        self.linked_addresses()
            .unwrap_or_default()
            .into_iter()
            .filter(|address| !self.libraries.contains_key(address))
            .collect()
    }

    pub(crate) fn is_paused(&self, address: &str) -> bool {
        !self.connected(address)
    }
}

#[cfg(test)]
mod tests {
    use record_core::signing::RecordIdentity;

    use super::*;

    #[test]
    fn the_track_view_leaves_out_absent_fields() {
        let identity = RecordIdentity::from_private_key_hex(&"11".repeat(32)).unwrap();
        let chain =
            record_core::access_control::derive_library(&identity.public_key_hex(), LibraryType::Recordstore, "view")
                .unwrap();
        let resolved = record_core::access_control::resolve_ac_chain(&chain.address, |cid| {
            chain
                .objects()
                .iter()
                .find(|object| object.cid == cid)
                .map(|object| object.bytes.clone())
        })
        .unwrap();
        let mut oplog = record_core::oplog::Oplog::new(resolved);
        let track_id = "ab".repeat(32);
        let content_cid =
            record_core::content_id::content_id_of_bytes(&record_core::dag_cbor::encode_ipld(&Ipld::Integer(1)));
        let envelope = record_core::records::Envelope::track(&track_id, &content_cid, 7).unwrap();
        let payload = record_core::operation::put_payload(&track_id, envelope.to_ipld(), None);
        let (entry, _) = oplog.append(payload, &identity).unwrap();
        let content = Ipld::Map(BTreeMap::from([
            ("hash".to_owned(), Ipld::String("zaudio".to_owned())),
            ("size".to_owned(), Ipld::Integer(10)),
            (
                "tags".to_owned(),
                Ipld::Map(BTreeMap::from([("title".to_owned(), Ipld::String("Song".to_owned()))])),
            ),
        ]));
        let view = track_view(&chain.address, &entry, &content, vec!["x".to_owned()]);
        let view = as_map(&view).unwrap();
        assert_eq!(view.get("title"), Some(&Ipld::String("Song".to_owned())));
        assert_eq!(view.get("added_at"), Some(&Ipld::Integer(7)));
        assert!(!view.contains_key("artist"));
        assert!(!view.contains_key("duration_seconds"));
        assert_eq!(view.get("source"), Some(&Ipld::List(Vec::new())));
    }
}
