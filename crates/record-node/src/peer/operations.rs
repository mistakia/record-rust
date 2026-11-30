//! The chapter 7 operations, each under the peer's one lock: identity and
//! profile, own libraries and links, replication policy, capabilities,
//! About, labels, tracks, listens, pins and images. Write targets resolve as
//! 7-http-api.yaml's "Write targets" section fixes them; every refusal is a
//! [`PeerError`] the API maps to an error envelope.

use std::collections::{BTreeMap, BTreeSet};

use ipld_core::ipld::Ipld;
use record_core::access_control::{parse_library_address, LibraryType};
use record_core::capability::{
    assert_issuable_capability, build_capability_record, build_revocation_record, grantee_matches, AccessRecordType,
};
use record_core::content_id::{canonical_cid, content_id_of_bytes, is_protocol_cid, to_base58btc};
use record_core::dag_cbor::encode_ipld;
use record_core::error::{ErrorCode, ProtocolError};
use record_core::filter::{filter_shape, Shape};
use record_core::identity_record::{IdentityOperation, IdentityRecord, IdentityRecordType, ProfileRecord};
use record_core::operation::{put_payload, track_del_payload, Operation};
use record_core::oplog::Oplog;
use record_core::records::{
    assert_label, build_labels_record, compute_log_id, compute_track_id, decode_payload, label_state_key, record_key,
    validate_track_content, AboutRecord, Envelope, LabelPair, ListenPayload, ABOUT_KEY,
};
use record_core::signing::RecordIdentity;
use record_core::value::{as_map, str_field};
use serde_json::{json, Map, Value};
use unicode_normalization::UnicodeNormalization;

use super::json::json_to_ipld;
use super::views::{capability_entries, describe_capability, mode_name, revocation_of};
use super::{now_ms, write_refusal, Peer, PeerError, PeerResult, State};
use crate::index::reads::ListTracks;
use crate::store::{identity_key, ReplicationMode, StoredPolicy};

#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteKind {
    Label,
    About,
    Track,
}

struct WriteTarget {
    address: String,
    capability_id: Option<String>,
}

/// A label change (`PATCH /tracks/{id}/tags`): `set` excludes the others.
#[derive(Clone, Debug, Default)]
pub struct LabelChange {
    pub add: Option<Vec<String>>,
    pub remove: Option<Vec<String>>,
    pub set: Option<Vec<String>>,
}

/// GET /tracks, its parameters validated.
#[derive(Clone, Debug, Default)]
pub struct TrackQuery {
    pub library_addresses: Option<Vec<String>>,
    pub label_libraries: Option<Vec<String>>,
    pub tags: Vec<String>,
    pub tag_groups: Vec<Vec<String>>,
    pub query: Option<String>,
    pub shuffle: bool,
    pub sort: String,
    pub descending: bool,
    pub offset: i64,
    pub limit: i64,
}

fn invalid(message: impl Into<String>) -> PeerError {
    PeerError::Invalid(message.into())
}

fn protocol_invalid(error: ProtocolError) -> PeerError {
    PeerError::Invalid(error.message)
}

const TRACK_ID_LENGTH: usize = 64;

fn checked_track_id(track_id: &str) -> PeerResult<String> {
    if track_id.len() == TRACK_ID_LENGTH && track_id.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(track_id.to_owned())
    } else {
        Err(invalid(format!("a track id is 64 lowercase hex chars: {track_id}")))
    }
}

fn normal_labels(labels: &Option<Vec<String>>) -> PeerResult<Option<Vec<String>>> {
    let Some(labels) = labels else {
        return Ok(None);
    };
    let mut normal: Vec<String> = Vec::new();
    for label in labels {
        let label = assert_label(&Ipld::String(label.nfc().collect())).map_err(protocol_invalid)?;
        if !normal.contains(&label) {
            normal.push(label);
        }
    }
    Ok(Some(normal))
}

pub(crate) fn checked_label_change(change: &LabelChange) -> PeerResult<LabelChange> {
    if change.add.is_none() && change.remove.is_none() && change.set.is_none() {
        return Err(invalid("a label change gives add, remove, or set"));
    }
    if change.set.is_some() && (change.add.is_some() || change.remove.is_some()) {
        return Err(invalid("set replaces the labels, so it excludes add and remove"));
    }
    let checked = LabelChange {
        add: normal_labels(&change.add)?,
        remove: normal_labels(&change.remove)?,
        set: normal_labels(&change.set)?,
    };
    let remove = checked.remove.clone().unwrap_or_default();
    if let Some(both) = checked.add.iter().flatten().find(|label| remove.contains(label)) {
        return Err(invalid(format!("a label is both added and removed: {both}")));
    }
    Ok(checked)
}

fn applied(oplog: &Oplog, pair: &LabelPair) -> bool {
    matches!(
        oplog.current(&label_state_key(pair)).map(|entry| &entry.operation),
        Some(Operation::Labels { record, .. }) if record.applies(pair)
    )
}

fn next_labels(current: &BTreeSet<String>, change: &LabelChange) -> BTreeSet<String> {
    if let Some(set) = &change.set {
        return set.iter().cloned().collect();
    }
    let remove = change.remove.clone().unwrap_or_default();
    current
        .iter()
        .filter(|label| !remove.contains(label))
        .cloned()
        .chain(change.add.iter().flatten().cloned())
        .collect()
}

struct LabelDiff {
    set: Vec<LabelPair>,
    unset: Vec<LabelPair>,
}

fn label_diff(track_id: &str, before: &BTreeSet<String>, after: &BTreeSet<String>) -> LabelDiff {
    LabelDiff {
        set: after
            .difference(before)
            .map(|label| (track_id.to_owned(), label.clone()))
            .collect(),
        unset: before
            .difference(after)
            .map(|label| (track_id.to_owned(), label.clone()))
            .collect(),
    }
}

fn labels_payload(diff: LabelDiff, capability_id: Option<&str>) -> PeerResult<Ipld> {
    let record = build_labels_record(diff.set, diff.unset, now_ms()).map_err(protocol_invalid)?;
    let value = record.to_ipld();
    Ok(put_payload(&record_key(&value), value, capability_id))
}

fn peer_track_labels(track_id: &str, tags: &BTreeSet<String>) -> Value {
    json!({ "track_id": track_id, "tags": tags.iter().collect::<Vec<_>>() })
}

/// The marshaled libp2p form of a secp256k1 key (KeyType Secp256k1 = 2).
fn marshal_key(data: &[u8]) -> String {
    let mut bytes = vec![0x08, 0x02, 0x12, data.len() as u8];
    bytes.extend_from_slice(data);
    hex::encode(bytes)
}

impl State {
    fn resolve_write_target(
        &self,
        library_address: Option<&str>,
        capability_id: Option<&str>,
        kind: WriteKind,
    ) -> PeerResult<WriteTarget> {
        let address = match library_address {
            Some(address) => address.to_owned(),
            None => {
                let default = match kind {
                    WriteKind::Label => self.labels_library()?,
                    _ => self.default_write_target()?,
                };
                default.ok_or_else(|| {
                    invalid(if kind == WriteKind::Label {
                        "library_address is required: the identity has no active labels library"
                    } else {
                        "library_address is required: the identity has no single active own recordstore library"
                    })
                })?
            }
        };
        let oplog = self
            .libraries
            .get(&address)
            .ok_or_else(|| PeerError::NotFound(format!("library not open: {address}")))?;
        let library_type = oplog.chain().library_type();
        let takes = library_type == LibraryType::Recordstore
            || (library_type == LibraryType::Labels && kind != WriteKind::Track);
        if !takes {
            let what = match kind {
                WriteKind::Track => "this write".to_owned(),
                WriteKind::Label => "a label write".to_owned(),
                WriteKind::About => "a about write".to_owned(),
            };
            return Err(invalid(format!(
                "a {} library does not take {what}: {address}",
                library_type.as_str()
            )));
        }
        if self.find_own(&address)?.is_some_and(|own| own.retired) {
            return Err(PeerError::Conflict(format!("library is retired: {address}")));
        }
        if oplog.chain().is_writer(&self.public_key()) {
            return Ok(WriteTarget {
                address,
                capability_id: None,
            });
        }
        let Some(capability_id) = capability_id else {
            return Err(PeerError::Forbidden(format!(
                "not an owner of {address}, and no capability_id was given"
            )));
        };
        Ok(WriteTarget {
            address,
            capability_id: Some(capability_id.to_owned()),
        })
    }

    fn oplog(&self, address: &str) -> PeerResult<&Oplog> {
        self.libraries
            .get(address)
            .ok_or_else(|| PeerError::NotFound(format!("library not open: {address}")))
    }

    fn require_library(&self, address: &str) -> PeerResult<Value> {
        self.describe_library(address)?
            .ok_or_else(|| PeerError::NotFound(format!("unknown library: {address}")))
    }

    /// The candidate labels a target applies to a track: those the index
    /// lists and those the change names, kept when the oplog applies them.
    fn current_labels(&self, address: &str, track_id: &str, change: &LabelChange) -> PeerResult<BTreeSet<String>> {
        let oplog = self.oplog(address)?;
        let mut candidates: BTreeSet<String> = self
            .indexes
            .query
            .track_labels(track_id, &[address.to_owned()])?
            .into_iter()
            .collect();
        for label in [&change.add, &change.remove, &change.set]
            .into_iter()
            .flatten()
            .flatten()
        {
            candidates.insert(label.clone());
        }
        Ok(candidates
            .into_iter()
            .filter(|label| applied(oplog, &(track_id.to_owned(), label.clone())))
            .collect())
    }

    fn write_labels(
        &mut self,
        items: &[(String, LabelChange)],
        library_address: Option<&str>,
        capability_id: Option<&str>,
    ) -> PeerResult<(String, Vec<Value>)> {
        let target = self.resolve_write_target(library_address, capability_id, WriteKind::Label)?;
        let checked = target.capability_id.is_some() && items.len() > 1;
        let mut before: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut after: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut order: Vec<String> = Vec::new();
        let mut results = Vec::new();
        for (track_id, change) in items {
            let current = match after.get(track_id) {
                Some(current) => current.clone(),
                None => self.current_labels(&target.address, track_id, change)?,
            };
            if !before.contains_key(track_id) {
                before.insert(track_id.clone(), current.clone());
                order.push(track_id.clone());
            }
            let next = next_labels(&current, change);
            let diff = label_diff(track_id, &current, &next);
            if diff.set.is_empty() && diff.unset.is_empty() {
                after.insert(track_id.clone(), current.clone());
                results.push(json!({ "track_id": track_id, "status": "unchanged", "tags": current }));
                continue;
            }
            if checked {
                let payload = labels_payload(diff, target.capability_id.as_deref())?;
                let identity = self.identity()?;
                if let Err(error) = self.oplog(&target.address)?.sign_local_entry(payload, identity) {
                    after.insert(track_id.clone(), current);
                    let (code, message) = match write_refusal(error) {
                        PeerError::Forbidden(message) => ("FORBIDDEN", message),
                        PeerError::CapabilityExpired(message) => ("CAPABILITY_EXPIRED", message),
                        PeerError::CapabilityRevoked(message) => ("CAPABILITY_REVOKED", message),
                        other => ("VALIDATION_ERROR", other.to_string()),
                    };
                    results.push(json!({
                        "track_id": track_id, "status": "failed", "error": { "code": code, "message": message }
                    }));
                    continue;
                }
            }
            after.insert(track_id.clone(), next.clone());
            results.push(json!({ "track_id": track_id, "status": "updated", "tags": next }));
        }
        let mut diff = LabelDiff {
            set: Vec::new(),
            unset: Vec::new(),
        };
        for track_id in &order {
            let part = label_diff(track_id, &before[track_id], &after[track_id]);
            diff.set.extend(part.set);
            diff.unset.extend(part.unset);
        }
        if !diff.set.is_empty() || !diff.unset.is_empty() {
            let payload = labels_payload(diff, target.capability_id.as_deref())?;
            match self.append(&target.address, payload) {
                Ok(_) => {}
                Err(PeerError::Protocol(error)) if error.code == ErrorCode::SizeExceeded => {
                    return Err(invalid(format!(
                        "the label record is over the §2.8.3 entry bound: {}",
                        error.message
                    )))
                }
                Err(error) => return Err(error),
            }
        }
        Ok((target.address, results))
    }

    /// The response to a label write: the track when a shown library holds
    /// it, its labels otherwise.
    fn label_write_result(&self, track_id: &str, tags: &BTreeSet<String>) -> PeerResult<Value> {
        let own = self.own_recordstore_addresses()?;
        let visible = self.visible_addresses()?;
        let labels = self.default_label_libraries(None)?;
        let pins = self.pins()?;
        let track = self
            .indexes
            .query
            .get_track(track_id, &own, Some(&visible), Some(&labels))?
            .and_then(|track| track.to_api(&pins));
        Ok(track.unwrap_or_else(|| peer_track_labels(track_id, tags)))
    }

    fn library_track(&self, address: &str, track_id: &str) -> PeerResult<Value> {
        let own = self.own_recordstore_addresses()?;
        let scope = [address.to_owned()];
        let labels = self.default_label_libraries(Some(&scope))?;
        let pins = self.pins()?;
        self.indexes
            .query
            .get_track(track_id, &own, Some(&scope), Some(&labels))?
            .and_then(|track| track.to_api(&pins))
            .ok_or_else(|| PeerError::NotFound(format!("not in {address}: {track_id}")))
    }

    fn live_envelope(&self, address: &str, track_id: &str) -> PeerResult<Envelope> {
        match self.oplog(address)?.live_entry(track_id).map(|entry| &entry.operation) {
            Some(Operation::Track { envelope, .. }) => Ok(envelope.clone()),
            _ => Err(PeerError::NotFound(format!("not in {address}: {track_id}"))),
        }
    }

    fn stored_content(&self, envelope: &Envelope, track_id: &str) -> PeerResult<Ipld> {
        let bytes = self.store.blocks.get(&envelope.content)?.ok_or_else(|| {
            PeerError::Conflict(format!("the content payload of {track_id} is not stored on this node"))
        })?;
        let content = decode_payload(&bytes).map_err(PeerError::Protocol)?;
        validate_track_content(&content).map_err(PeerError::Protocol)?;
        Ok(content)
    }

    fn put_track_payload(&mut self, target: &WriteTarget, track_id: &str, content: &Ipld) -> PeerResult<()> {
        validate_track_content(content).map_err(PeerError::Protocol)?;
        let bytes = encode_ipld(content);
        record_core::bounds::assert_payload_size(&bytes).map_err(PeerError::Protocol)?;
        let content_cid = content_id_of_bytes(&bytes);
        self.store.blocks.put(&content_cid, &bytes)?;
        let envelope = Envelope::track(track_id, &content_cid, now_ms()).map_err(PeerError::Protocol)?;
        self.append(
            &target.address,
            put_payload(track_id, envelope.to_ipld(), target.capability_id.as_deref()),
        )?;
        Ok(())
    }
}

impl Peer {
    pub fn identity(&self) -> PeerResult<Value> {
        let state = self.lock();
        Ok(json!({
            "public_key": state.public_key(),
            "meta_log_address": state.identity_address,
            "own_library_address": state.default_own_library()?.unwrap_or_default(),
        }))
    }

    pub fn export_identity(&self) -> PeerResult<Value> {
        let state = self.lock();
        let path = state.store.paths().identity_key();
        let text = std::fs::read_to_string(&path).map_err(|error| PeerError::Internal(error.to_string()))?;
        let private_key = hex::decode(text.trim()).map_err(|error| PeerError::Internal(error.to_string()))?;
        let public_key = hex::decode(state.public_key()).unwrap_or_default();
        Ok(json!({ "public_key": marshal_key(&public_key), "private_key": marshal_key(&private_key) }))
    }

    /// Replace the identity with an imported key, or a new one when none is
    /// given, and open its identity library.
    pub fn import_identity(&self, private_key: Option<&str>) -> PeerResult<Value> {
        let created = private_key.is_none();
        let key = match private_key {
            None => identity_key::generate(),
            Some(text) => {
                let bytes = hex::decode(text).map_err(|_| invalid("private_key must be hex"))?;
                if bytes.len() != 36 || bytes[..4] != [0x08, 0x02, 0x12, 0x20] {
                    return Err(invalid("private_key must be a libp2p marshaled secp256k1 key"));
                }
                bytes[4..].to_vec()
            }
        };
        RecordIdentity::identity_from_private_key_bytes(&key).map_err(protocol_invalid)?;
        let mut state = self.lock();
        state.store.set_identity_key(&key)?;
        state.open_identity(created)?;
        let public_key = state.public_key();
        Ok(json!({
            "id": record_core::content_id::sha256_hex(public_key.as_bytes()),
            "public_key": marshal_key(&hex::decode(&public_key).unwrap_or_default()),
            "own_library_address": state.default_own_library()?.unwrap_or_default(),
            "meta_log_address": state.identity_address,
        }))
    }

    fn api_profile(public_key: String, profile: Option<&ProfileRecord>) -> Value {
        json!({
            "public_key": public_key,
            "name": profile.and_then(|profile| profile.name.clone()),
            "bio": profile.and_then(|profile| profile.bio.clone()),
            "avatar": profile.and_then(|profile| profile.avatar.clone()),
        })
    }

    pub fn profile(&self) -> PeerResult<Value> {
        let state = self.lock();
        let profile = state.identity_state()?.profile;
        Ok(Self::api_profile(state.public_key(), profile.as_ref()))
    }

    /// Replace the profile; a request equal to it appends nothing.
    pub fn set_profile(&self, name: Option<String>, bio: Option<String>, avatar: Option<String>) -> PeerResult<Value> {
        let avatar = avatar
            .map(|avatar| canonical_cid(&avatar).map_err(protocol_invalid))
            .transpose()?;
        let mut state = self.lock();
        let current = state.identity_state()?.profile;
        let same = current
            .as_ref()
            .is_some_and(|current| current.name == name && current.bio == bio && current.avatar == avatar);
        if !same {
            let record = IdentityRecord::Profile(ProfileRecord {
                timestamp: now_ms(),
                name,
                bio,
                avatar,
            });
            match state.append_identity(IdentityOperation::put(record)) {
                Ok(_) => {}
                Err(PeerError::Protocol(error))
                    if matches!(error.code, ErrorCode::InvalidShape | ErrorCode::InvalidCid) =>
                {
                    return Err(protocol_invalid(error))
                }
                Err(error) => return Err(error),
            }
        }
        let profile = state.identity_state()?.profile;
        Ok(Self::api_profile(state.public_key(), profile.as_ref()))
    }

    pub fn library_profile(&self, address: &str) -> PeerResult<Option<Value>> {
        let state = self.lock();
        if state.find_own(address)?.is_none() {
            return Ok(None);
        }
        let profile = state.identity_state()?.profile;
        Ok(Some(Self::api_profile(state.public_key(), profile.as_ref())))
    }

    pub fn own_libraries(&self) -> PeerResult<Value> {
        let state = self.lock();
        let mut libraries = Vec::new();
        for own in state.own_libraries()? {
            libraries.extend(state.describe_library(&own.address)?);
        }
        Ok(Value::Array(libraries))
    }

    pub fn create_own_library(&self, name: &str) -> PeerResult<Value> {
        let mut state = self.lock();
        let address = state.create_own_recordstore()?;
        let library = (|| {
            Self::write_about(&mut state, &address, name, None)?;
            state.require_library(&address)
        })()?;
        drop(state);
        self.emit("identity:library-created", json!({ "library": library }));
        Ok(library)
    }

    pub fn retire_own_library(&self, address: &str) -> PeerResult<()> {
        let mut state = self.lock();
        let own = state
            .find_own(address)?
            .ok_or_else(|| PeerError::NotFound(format!("not an own library: {address}")))?;
        if own.retired {
            return Ok(());
        }
        if Some(address) == state.listens_library()?.as_deref() || Some(address) == state.labels_library()?.as_deref() {
            return Err(PeerError::Conflict(format!(
                "the active {} library cannot be retired: {address}",
                own.library_type.as_str()
            )));
        }
        state.append_identity(IdentityOperation::Del {
            key: compute_log_id(address),
            record_type: IdentityRecordType::Library,
            timestamp: now_ms(),
        })?;
        drop(state);
        self.emit("identity:library-retired", json!({ "library_address": address }));
        Ok(())
    }

    pub fn held_capabilities(&self) -> PeerResult<Value> {
        let state = self.lock();
        let public_key = state.public_key();
        let mut held = Vec::new();
        for oplog in state.libraries.values() {
            for entry in capability_entries(oplog) {
                let grantee = entry
                    .operation
                    .access_record(AccessRecordType::Capability)
                    .and_then(|record| record.get("grantee"));
                if grantee_matches(grantee, &public_key) {
                    held.push(describe_capability(oplog, entry));
                }
            }
        }
        Ok(Value::Array(held))
    }

    pub fn meta_log(
        &self,
        offset: usize,
        limit: usize,
        record_type: Option<&str>,
        current_only: bool,
    ) -> PeerResult<Value> {
        let state = self.lock();
        let oplog = state.identity_oplog()?;
        let type_of = |entry: &record_core::oplog::VerifiedEntry| {
            as_map(&entry.hashed.entry.payload)
                .and_then(|payload| payload.get("value"))
                .and_then(as_map)
                .and_then(|value| str_field(value, "type"))
                .map(str::to_owned)
        };
        let mut entries: Vec<_> = oplog
            .entries()
            .filter(|entry| record_type.is_none_or(|wanted| type_of(entry).as_deref() == Some(wanted)))
            .filter(|entry| !current_only || State::is_current_identity_entry(oplog, entry))
            .collect();
        entries.sort_by(|a, b| {
            b.hashed
                .entry
                .clock
                .time
                .cmp(&a.hashed.entry.clock.time)
                .then_with(|| a.hash().cmp(b.hash()))
        });
        let total = entries.len();
        let items: Vec<Value> = entries
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|entry| state.meta_log_record(oplog, entry))
            .collect();
        let heads: Vec<&String> = oplog.heads().iter().collect();
        Ok(json!({ "address": state.identity_address, "heads": heads, "items": items, "total": total }))
    }

    pub fn list_libraries(&self) -> PeerResult<Value> {
        let state = self.lock();
        let mut addresses: Vec<String> = state.own_libraries()?.into_iter().map(|own| own.address).collect();
        for address in state.linked_addresses()? {
            if !addresses.contains(&address) {
                addresses.push(address);
            }
        }
        for (address, oplog) in &state.libraries {
            if oplog.chain().library_type() == LibraryType::Recordstore
                && !addresses.contains(address)
                && !state.held_capability_ids(address).is_empty()
            {
                addresses.push(address.clone());
            }
        }
        let mut libraries = Vec::new();
        for address in addresses {
            libraries.extend(state.describe_library(&address)?);
        }
        Ok(Value::Array(libraries))
    }

    pub fn get_library(&self, address: &str) -> PeerResult<Option<Value>> {
        self.lock().describe_library(address)
    }

    pub fn link_library(&self, address: &str, alias: Option<String>) -> PeerResult<Value> {
        parse_library_address(address).map_err(PeerError::Protocol)?;
        let mut state = self.lock();
        if state
            .describe_library(address)?
            .is_some_and(|library| library["is_linked"] == true)
        {
            return Err(PeerError::Conflict(format!("already linked: {address}")));
        }
        if address == state.identity_address || state.identity_state()?.libraries.contains_key(address) {
            return Err(PeerError::Conflict(format!(
                "a peer does not link its own library: {address}"
            )));
        }
        state.append_identity(IdentityOperation::put(IdentityRecord::Link {
            timestamp: now_ms(),
            address: address.to_owned(),
            alias,
        }))?;
        state.try_open_library(address)?;
        let library = state.require_library(address)?;
        let about = state.indexes.query.about_name(address)?;
        drop(state);
        let mut payload = json!({ "library_address": address });
        if let Some(name) = about {
            payload["about"] = json!({ "library_address": address, "name": name });
        }
        self.emit("library:linked", payload);
        Ok(library)
    }

    pub fn unlink_library(&self, address: &str) -> PeerResult<()> {
        let mut state = self.lock();
        if state.find_own(address)?.is_some() {
            return Err(PeerError::Conflict(format!(
                "an own library is retired, not unlinked: {address}"
            )));
        }
        state.unlink_address(address)?;
        drop(state);
        self.emit("library:unlinked", json!({ "library_address": address }));
        Ok(())
    }

    pub fn connect_library(&self, address: &str) -> PeerResult<()> {
        let mut state = self.lock();
        state.try_open_library(address)?;
        if let Some(paused) = &mut state.paused {
            paused.remove(address);
        }
        drop(state);
        self.emit("library:connected", json!({ "library_address": address }));
        Ok(())
    }

    pub fn disconnect_library(&self, address: &str) -> PeerResult<()> {
        let mut state = self.lock();
        if let Some(paused) = &mut state.paused {
            paused.insert(address.to_owned());
        }
        drop(state);
        self.emit("library:disconnected", json!({ "library_address": address }));
        Ok(())
    }

    pub fn replication_policy(&self, address: &str) -> PeerResult<Value> {
        let state = self.lock();
        let (mode, filter) = state
            .effective_policy(address)?
            .ok_or_else(|| PeerError::NotFound(format!("neither an own nor a linked library: {address}")))?;
        Ok(json!({ "mode": mode_name(mode), "filter": filter, "connected": state.connected(address) }))
    }

    pub fn set_replication_policy(&self, address: &str, mode: &str, filter: Option<&Value>) -> PeerResult<Value> {
        {
            let state = self.lock();
            if state.find_own(address)?.is_some() {
                return Err(PeerError::Conflict(format!(
                    "an own library is always replicated in full: {address}"
                )));
            }
            if state.effective_policy(address)?.is_none() {
                return Err(PeerError::NotFound(format!("not a linked library: {address}")));
            }
            let policy = match mode {
                "full" => StoredPolicy {
                    mode: ReplicationMode::Full,
                    filter: None,
                },
                "index_only" => StoredPolicy {
                    mode: ReplicationMode::IndexOnly,
                    filter: None,
                },
                _ => {
                    let Some(Value::Object(filter)) = filter else {
                        return Err(invalid("a selective policy requires a filter"));
                    };
                    match filter_shape(Some(&json_to_ipld(&Value::Object(filter.clone())))) {
                        Shape::Ok => {}
                        Shape::Unknown => {
                            return Err(invalid("the filter is of a type this node does not recognise (§3.5.7)"))
                        }
                        Shape::Malformed => return Err(invalid("the filter is malformed (§3.5.7)")),
                    }
                    StoredPolicy {
                        mode: ReplicationMode::Selective,
                        filter: Some(filter.clone()),
                    }
                }
            };
            state.store.libraries.save_policy(address, Some(policy))?;
        }
        let policy = self.replication_policy(address)?;
        self.emit(
            "library:replication-policy-changed",
            json!({ "library_address": address, "policy": policy }),
        );
        Ok(policy)
    }

    pub fn list_capabilities(&self, address: &str) -> PeerResult<Value> {
        let state = self.lock();
        let oplog = state
            .libraries
            .get(address)
            .ok_or_else(|| PeerError::NotFound(format!("unknown library: {address}")))?;
        Ok(Value::Array(
            capability_entries(oplog)
                .into_iter()
                .map(|entry| describe_capability(oplog, entry))
                .collect(),
        ))
    }

    pub fn issue_capability(
        &self,
        address: &str,
        grantee: &Value,
        actions: &[String],
        filter: Option<&Value>,
        conditions: &[Value],
        capability_id: Option<&str>,
    ) -> PeerResult<Value> {
        let mut state = self.lock();
        let target = state.resolve_write_target(Some(address), capability_id, WriteKind::Track)?;
        let actions: Vec<&str> = actions.iter().map(String::as_str).collect();
        let value = build_capability_record(
            now_ms(),
            json_to_ipld(grantee),
            &actions,
            filter.map(json_to_ipld),
            conditions.iter().map(json_to_ipld).collect(),
        );
        let Ipld::Map(record) = &value else {
            return Err(PeerError::Internal("a capability record is a map".to_owned()));
        };
        assert_issuable_capability(record).map_err(protocol_invalid)?;
        let entry = state.append(
            &target.address,
            put_payload(&record_key(&value), value.clone(), target.capability_id.as_deref()),
        )?;
        let capability = describe_capability(state.oplog(&target.address)?, &entry);
        drop(state);
        self.emit("capability:issued", json!({ "capability": capability }));
        Ok(capability)
    }

    pub fn revoke_capability(&self, address: &str, revokes: &str, capability_id: Option<&str>) -> PeerResult<()> {
        let mut state = self.lock();
        let target = state.resolve_write_target(Some(address), capability_id, WriteKind::Track)?;
        let oplog = state.oplog(&target.address)?;
        if target.capability_id.is_none() {
            if !is_protocol_cid(revokes) {
                return Err(PeerError::NotFound(format!("not a capability id: {revokes}")));
            }
            if revocation_of(oplog, revokes).is_some() {
                return Ok(());
            }
        } else if !capability_entries(oplog).iter().any(|entry| entry.hash() == revokes) {
            return Err(PeerError::NotFound(format!("no capability {revokes} in {address}")));
        }
        let value = build_revocation_record(now_ms(), revokes);
        state.append(
            &target.address,
            put_payload(&record_key(&value), value.clone(), target.capability_id.as_deref()),
        )?;
        let capability = state
            .oplog(&target.address)
            .ok()
            .and_then(|oplog| oplog.entry(revokes).map(|entry| describe_capability(oplog, entry)));
        drop(state);
        if let Some(capability) = capability {
            self.emit("capability:revoked", json!({ "capability": capability }));
        }
        Ok(())
    }

    pub fn about(&self, address: &str) -> PeerResult<Option<Value>> {
        let state = self.lock();
        let name = state.indexes.query.about_name(address)?;
        if name.is_none() && !state.libraries.contains_key(address) {
            return Ok(None);
        }
        Ok(Some(json!({ "library_address": address, "name": name })))
    }

    fn write_about(state: &mut State, address: &str, name: &str, capability_id: Option<&str>) -> PeerResult<()> {
        let target = state.resolve_write_target(Some(address), capability_id, WriteKind::About)?;
        if state.indexes.query.about_name(address)?.as_deref() == Some(name) {
            return Ok(());
        }
        let record = AboutRecord::new(name, now_ms()).map_err(protocol_invalid)?;
        state.append(
            &target.address,
            put_payload(&ABOUT_KEY, record.to_ipld(), target.capability_id.as_deref()),
        )?;
        Ok(())
    }

    pub fn set_about(&self, address: &str, name: &str, capability_id: Option<&str>) -> PeerResult<Value> {
        let mut state = self.lock();
        state.require_library(address)?;
        Self::write_about(&mut state, address, name, capability_id)?;
        let name = state.indexes.query.about_name(address)?;
        Ok(json!({ "library_address": address, "name": name }))
    }

    pub fn library_labels(&self, address: &str, offset: i64, limit: i64) -> PeerResult<Value> {
        let state = self.lock();
        state.oplog(address)?;
        let (items, total) = state.indexes.query.list_library_labels(address, offset, limit)?;
        Ok(json!({ "library_address": address, "items": items, "total": total }))
    }

    pub fn list_tags(
        &self,
        scope: Option<&[String]>,
        label_libraries: Option<&[String]>,
        prefix: Option<&str>,
        managed: &[String],
    ) -> PeerResult<Value> {
        let state = self.lock();
        let scope = match scope {
            Some(scope) => scope.to_vec(),
            None => state.visible_addresses()?,
        };
        let labels = match label_libraries {
            Some(libraries) => libraries.to_vec(),
            None => state.default_label_libraries(Some(&scope))?,
        };
        Ok(Value::Array(state.indexes.query.list_tags(
            Some(&scope),
            Some(&labels),
            prefix,
            managed,
        )?))
    }

    pub fn change_labels(
        &self,
        track_id: &str,
        change: &LabelChange,
        library_address: Option<&str>,
        capability_id: Option<&str>,
    ) -> PeerResult<Value> {
        let item = (checked_track_id(track_id)?, checked_label_change(change)?);
        let mut state = self.lock();
        let (address, results) = state.write_labels(std::slice::from_ref(&item), library_address, capability_id)?;
        let tags: BTreeSet<String> = results[0]["tags"]
            .as_array()
            .map(|tags| tags.iter().filter_map(Value::as_str).map(str::to_owned).collect())
            .unwrap_or_default();
        let result = state.label_write_result(track_id, &tags)?;
        drop(state);
        if results[0]["status"] == "updated" {
            self.emit(
                "library:labels-changed",
                json!({ "library_address": address, "track_ids": [track_id] }),
            );
        }
        Ok(result)
    }

    pub fn change_labels_batch(
        &self,
        items: &[(String, LabelChange)],
        library_address: Option<&str>,
        capability_id: Option<&str>,
    ) -> PeerResult<Value> {
        let checked = items
            .iter()
            .map(|(track_id, change)| Ok((checked_track_id(track_id)?, checked_label_change(change)?)))
            .collect::<PeerResult<Vec<_>>>()?;
        let mut state = self.lock();
        let (address, results) = state.write_labels(&checked, library_address, capability_id)?;
        drop(state);
        let changed: BTreeSet<&str> = results
            .iter()
            .filter(|result| result["status"] == "updated")
            .filter_map(|result| result["track_id"].as_str())
            .collect();
        if !changed.is_empty() {
            self.emit(
                "library:labels-changed",
                json!({ "library_address": address, "track_ids": changed }),
            );
        }
        Ok(json!({ "results": results }))
    }

    pub fn list_tracks(&self, query: &TrackQuery) -> PeerResult<Value> {
        let state = self.lock();
        let own = state.own_recordstore_addresses()?;
        let scope = match &query.library_addresses {
            Some(scope) => scope.clone(),
            None => state.visible_addresses()?,
        };
        let labels = match &query.label_libraries {
            Some(labels) => labels.clone(),
            None => state.default_label_libraries(query.library_addresses.as_deref())?,
        };
        let (tracks, total) = state.indexes.query.list_tracks(&ListTracks {
            own_library_addresses: &own,
            library_addresses: Some(&scope),
            label_libraries: Some(&labels),
            tags: &query.tags,
            tag_groups: &query.tag_groups,
            query: query.query.as_deref(),
            shuffle: query.shuffle,
            sort: &query.sort,
            descending: query.descending,
            offset: query.offset,
            limit: query.limit,
        })?;
        let pins = state.pins()?;
        let items: Vec<Value> = tracks.iter().filter_map(|track| track.to_api(&pins)).collect();
        Ok(json!({ "items": items, "total": total }))
    }

    /// Adopt a track by the CID of a content object this node stores
    /// (§6.4.3), with `tags` as its labels in the target.
    pub fn add_track(
        &self,
        content_cid: &str,
        tags: Option<&[String]>,
        library_address: Option<&str>,
        capability_id: Option<&str>,
    ) -> PeerResult<Value> {
        let change = tags
            .map(|tags| {
                checked_label_change(&LabelChange {
                    set: Some(tags.to_vec()),
                    ..LabelChange::default()
                })
            })
            .transpose()?;
        let mut state = self.lock();
        let target = state.resolve_write_target(library_address, capability_id, WriteKind::Track)?;
        record_core::content_id::parse_base58btc(content_cid)
            .map_err(|_| invalid(format!("not a content CID: {content_cid}")))?;
        let bytes = state
            .store
            .blocks
            .get(content_cid)?
            .ok_or_else(|| PeerError::NotFound(format!("content object not stored: {content_cid}")))?;
        let content = decode_payload(&bytes).map_err(PeerError::Protocol)?;
        validate_track_content(&content).map_err(PeerError::Protocol)?;
        let fingerprint = as_map(&content)
            .and_then(|content| content.get("tags"))
            .and_then(as_map)
            .and_then(|tags| str_field(tags, "acoustid_fingerprint"))
            .unwrap_or_default()
            .to_owned();
        let track_id = compute_track_id(&fingerprint).map_err(PeerError::Protocol)?;
        if state.live_envelope(&target.address, &track_id).is_err() {
            let envelope = Envelope::track(&track_id, content_cid, now_ms()).map_err(PeerError::Protocol)?;
            state.append(
                &target.address,
                put_payload(&track_id, envelope.to_ipld(), target.capability_id.as_deref()),
            )?;
        }
        if let Some(change) = change {
            let current = state.current_labels(&target.address, &track_id, &change)?;
            let diff = label_diff(&track_id, &current, &next_labels(&current, &change));
            if !diff.set.is_empty() || !diff.unset.is_empty() {
                let payload = labels_payload(diff, target.capability_id.as_deref())?;
                state.append(&target.address, payload)?;
            }
        }
        state.library_track(&target.address, &track_id)
    }

    /// Correct a track's `content.tags`, superseding its content object.
    pub fn update_track(
        &self,
        track_id: &str,
        tags: &Map<String, Value>,
        library_address: Option<&str>,
        capability_id: Option<&str>,
    ) -> PeerResult<Value> {
        let mut state = self.lock();
        let target = state.resolve_write_target(library_address, capability_id, WriteKind::Track)?;
        let envelope = state.live_envelope(&target.address, track_id)?;
        let content = state.stored_content(&envelope, track_id)?;
        let Ipld::Map(mut content) = content else {
            return Err(PeerError::Internal("track content is a map".to_owned()));
        };
        let mut current = match content.get("tags") {
            Some(Ipld::Map(tags)) => tags.clone(),
            _ => BTreeMap::new(),
        };
        if let Some(changed) = tags.get("acoustid_fingerprint") {
            if json_to_ipld(changed) != current.get("acoustid_fingerprint").cloned().unwrap_or(Ipld::Null) {
                return Err(invalid("acoustid_fingerprint derives the track id and cannot change"));
            }
        }
        for (name, value) in tags {
            if value.is_null() {
                current.remove(name);
            } else {
                current.insert(name.clone(), json_to_ipld(value));
            }
        }
        content.insert("tags".to_owned(), Ipld::Map(current));
        let content = Ipld::Map(content);
        if content_id_of_bytes(&encode_ipld(&content)) != envelope.content {
            state.put_track_payload(&target, track_id, &content)?;
        }
        state.library_track(&target.address, track_id)
    }

    /// Audio re-derivation (§6.4.4) needs the ingest toolchain, which this
    /// node does not run yet: a held track is answered with an internal
    /// error, as record-node answers it without a toolchain.
    pub fn rederive_track(
        &self,
        track_id: &str,
        library_address: Option<&str>,
        capability_id: Option<&str>,
    ) -> PeerResult<Value> {
        let state = self.lock();
        let target = state.resolve_write_target(library_address, capability_id, WriteKind::Track)?;
        let envelope = state.live_envelope(&target.address, track_id)?;
        let content = state.stored_content(&envelope, track_id)?;
        let hash = as_map(&content)
            .and_then(|content| str_field(content, "hash"))
            .unwrap_or_default();
        if !state.has_blob(hash) {
            return Err(PeerError::Conflict(format!(
                "the audio blob of {track_id} is not stored on this node"
            )));
        }
        Err(PeerError::Internal("ingest is unavailable on this node".to_owned()))
    }

    pub fn remove_track(&self, track_id: &str, library_address: Option<&str>) -> PeerResult<()> {
        let mut state = self.lock();
        let target = state.resolve_write_target(library_address, None, WriteKind::Track)?;
        state.live_envelope(&target.address, track_id)?;
        state.append(&target.address, track_del_payload(track_id, now_ms(), None))?;
        drop(state);
        self.emit(
            "track:removed",
            json!({ "library_address": target.address, "track_id": track_id }),
        );
        Ok(())
    }

    pub fn pin_track(&self, cid: &str) -> PeerResult<()> {
        let key = canonical_cid(cid).map_err(|_| invalid(format!("not a CID: {cid}")))?;
        let mut state = self.lock();
        if state.pins()?.contains(&key) {
            return Ok(());
        }
        state.append_identity(IdentityOperation::put(IdentityRecord::Pin {
            timestamp: now_ms(),
            cid: key.clone(),
        }))?;
        drop(state);
        self.emit("track:pinned", json!({ "cid": key }));
        Ok(())
    }

    pub fn unpin_track(&self, cid: &str) -> PeerResult<()> {
        let key = canonical_cid(cid).map_err(|_| invalid(format!("not a CID: {cid}")))?;
        let mut state = self.lock();
        if !state.pins()?.contains(&key) {
            return Err(PeerError::NotFound(format!("not pinned: {cid}")));
        }
        let record = IdentityRecord::Pin {
            timestamp: 0,
            cid: key.clone(),
        };
        state.append_identity(IdentityOperation::Del {
            key: record.key(),
            record_type: IdentityRecordType::Pin,
            timestamp: now_ms(),
        })?;
        drop(state);
        self.emit("track:unpinned", json!({ "cid": key }));
        Ok(())
    }

    pub fn list_listens(&self, offset: i64, limit: i64) -> PeerResult<Value> {
        let state = self.lock();
        let own = state.own_recordstore_addresses()?;
        let listens = state.listens_addresses()?;
        let labels = state.default_label_libraries(None)?;
        let pins = state.pins()?;
        let (groups, total) = state
            .indexes
            .query
            .list_listens(&own, &listens, Some(&labels), offset, limit)?;
        let items: Vec<Value> = groups
            .into_iter()
            .filter_map(|(_, timestamps, track)| {
                let mut track = track?.to_api(&pins)?;
                track["listen_count"] = Value::from(timestamps.len());
                track["listen_timestamps_ms"] = json!(timestamps);
                Some(track)
            })
            .collect();
        Ok(json!({ "items": items, "total": total }))
    }

    /// Record a listen in the identity's listens library (§2.7); a
    /// client_listen_id the node already holds appends nothing.
    pub fn record_listen(
        &self,
        track_id: &str,
        library_address: &str,
        listened_at_ms: Option<u64>,
        client_listen_id: Option<&str>,
    ) -> PeerResult<Value> {
        let mut state = self.lock();
        let held = match client_listen_id {
            Some(id) => state
                .indexes
                .query
                .has_client_listen_id(id, &state.listens_addresses()?)?,
            None => false,
        };
        if !held {
            let listens = state.ensure_listens_library()?;
            let payload = ListenPayload {
                track_id: track_id.to_owned(),
                address: library_address.to_owned(),
                timestamp: listened_at_ms.unwrap_or_else(now_ms),
                client_listen_id: client_listen_id.map(str::to_owned),
            };
            record_core::records::validate_listen_payload(&payload.to_ipld()).map_err(PeerError::Protocol)?;
            state.append(&listens, payload.to_ipld())?;
        }
        let timestamps = state
            .indexes
            .query
            .listen_timestamps(track_id, &state.listens_addresses()?)?;
        Ok(json!({ "track_id": track_id, "count": timestamps.len(), "timestamps_ms": timestamps }))
    }

    /// Store an image as one UnixFS file under the §5.5.1 profile, pinned
    /// recursively; its CID in base58btc.
    pub fn put_image(&self, bytes: &[u8]) -> PeerResult<String> {
        let imported = record_core::unixfs::import_file(bytes);
        let state = self.lock();
        for (cid, block) in &imported.blocks {
            state.store.blocks.put_cid(cid, block)?;
        }
        let root = to_base58btc(&imported.root);
        state.indexes.pins.pin(&state.store.blocks, &root, true)?;
        Ok(root)
    }

    /// A UnixFS file's bytes from the local blocks, at most `max_bytes`.
    pub fn read_file(&self, cid: &str, max_bytes: usize) -> Option<Vec<u8>> {
        let state = self.lock();
        crate::store::unixfs::read_file(&state.store.blocks, cid, max_bytes)
    }

    pub fn has_audio(&self, cid: &str) -> bool {
        self.lock().has_blob(cid)
    }

    /// A locally stored blob's size from its root block.
    pub fn blob_size(&self, cid: &str) -> Option<u64> {
        let state = self.lock();
        crate::store::unixfs::file_size(&state.store.blocks, cid)
    }

    pub fn read_range(&self, cid: &str, range: std::ops::Range<u64>) -> Option<Vec<u8>> {
        let state = self.lock();
        crate::store::unixfs::read_range(&state.store.blocks, cid, range)
    }

    /// Check the target and the URL an import names, as an import does
    /// before it is accepted.
    pub fn check_import_target(&self, library_address: Option<&str>, capability_id: Option<&str>) -> PeerResult<()> {
        self.lock()
            .resolve_write_target(library_address, capability_id, WriteKind::Track)
            .map(|_| ())
    }
}

impl State {
    /// Whether every block of a UnixFS file is stored locally.
    pub(crate) fn has_blob(&self, cid: &str) -> bool {
        crate::store::unixfs::has_file(&self.store.blocks, cid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn label_changes_normalise_and_refuse_conflicts() {
        let change = checked_label_change(&LabelChange {
            add: Some(vec!["cafe\u{301}".into(), "café".into()]),
            ..LabelChange::default()
        })
        .unwrap();
        assert_eq!(change.add, Some(vec!["café".to_owned()]));
        assert!(checked_label_change(&LabelChange::default()).is_err());
        assert!(checked_label_change(&LabelChange {
            add: Some(vec!["x".into()]),
            remove: Some(vec!["x".into()]),
            set: None,
        })
        .is_err());
        assert!(checked_label_change(&LabelChange {
            add: Some(vec!["tab\there".into()]),
            ..LabelChange::default()
        })
        .is_err());
    }

    #[test]
    fn next_labels_follow_set_add_and_remove() {
        let current: BTreeSet<String> = ["a", "b"].into_iter().map(str::to_owned).collect();
        let next = next_labels(
            &current,
            &LabelChange {
                add: Some(vec!["c".into()]),
                remove: Some(vec!["a".into()]),
                set: None,
            },
        );
        assert_eq!(next.into_iter().collect::<Vec<_>>(), vec!["b", "c"]);
    }
}
