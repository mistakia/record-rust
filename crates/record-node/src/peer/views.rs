//! The API shapes the peer answers with: Library, Capability, MetaLogRecord
//! and the replication policy (7-http-api.yaml), each with record-node's key
//! order, derived from the oplogs and the query index on every call.

use std::collections::BTreeSet;

use record_core::capability::{capability_chain, condition_shape, grantee_matches, AccessRecordType};
use record_core::filter::Shape;
use record_core::operation::Operation;
use record_core::oplog::{Oplog, VerifiedEntry};
use record_core::records::compute_log_id;
use record_core::value::{as_list, as_map, as_str, as_uint, str_field, IpldMap};
use serde_json::{json, Map, Value};

use super::json::ipld_to_json;
use super::{now_ms, PeerResult, State};
use crate::store::ReplicationMode;

fn access_record(entry: &VerifiedEntry, wanted: AccessRecordType) -> Option<&IpldMap> {
    entry.operation.access_record(wanted)
}

/// Every capability entry of a library, oldest first.
pub(crate) fn capability_entries(oplog: &Oplog) -> Vec<&VerifiedEntry> {
    let mut entries: Vec<&VerifiedEntry> = oplog
        .entries()
        .filter(|entry| access_record(entry, AccessRecordType::Capability).is_some())
        .collect();
    entries.sort_by(|a, b| {
        a.hashed
            .entry
            .clock
            .time
            .cmp(&b.hashed.entry.clock.time)
            .then_with(|| a.hash().cmp(b.hash()))
    });
    entries
}

/// The effective revocation naming a capability, if any (§3.5.10).
pub(crate) fn revocation_of(oplog: &Oplog, capability_id: &str) -> Option<String> {
    oplog
        .revocations()
        .filter(|revocation| oplog.is_effective(revocation.hash()))
        .find(|revocation| {
            access_record(revocation, AccessRecordType::Revocation).and_then(|record| str_field(record, "revokes"))
                == Some(capability_id)
        })
        .map(|revocation| revocation.hash().to_owned())
}

fn earliest_expiry(record: &IpldMap) -> Option<u64> {
    record
        .get("conditions")
        .and_then(as_list)
        .unwrap_or_default()
        .iter()
        .filter(|condition| condition_shape(condition) == Shape::Ok)
        .filter_map(|condition| as_map(condition).and_then(|map| map.get("at")).and_then(as_uint))
        .min()
}

pub(crate) fn describe_capability(oplog: &Oplog, entry: &VerifiedEntry) -> Value {
    let empty = IpldMap::new();
    let record = access_record(entry, AccessRecordType::Capability).unwrap_or(&empty);
    let chain = capability_chain(oplog, Some(entry.hash()));
    let revoked_by = chain.iter().find_map(|hash| revocation_of(oplog, hash));
    let expires_at_ms = chain
        .iter()
        .filter_map(|hash| oplog.entry(hash))
        .filter_map(|link| access_record(link, AccessRecordType::Capability))
        .filter_map(earliest_expiry)
        .min();
    let status = if revoked_by.is_some() {
        "revoked"
    } else if oplog.is_inert(entry.hash()) {
        "inert"
    } else if expires_at_ms.is_some_and(|at| now_ms() > at) {
        "expired"
    } else {
        "active"
    };
    let issuer = &entry.hashed.entry.key;
    let via = if oplog.chain().is_writer(issuer) {
        None
    } else {
        entry.operation.capability_id().map(str::to_owned)
    };
    let actions: Vec<&str> = record
        .get("actions")
        .and_then(as_list)
        .unwrap_or_default()
        .iter()
        .filter_map(as_str)
        .collect();
    json!({
        "capability_id": entry.hash(),
        "library_address": oplog.chain().address(),
        "issuer": issuer,
        "via_capability_id": via,
        "grantee": record.get("grantee").map(ipld_to_json).unwrap_or(Value::Null),
        "actions": actions,
        "filter": record.get("filter").map(ipld_to_json).unwrap_or(Value::Null),
        "conditions": record.get("conditions").map(ipld_to_json).unwrap_or(Value::Array(Vec::new())),
        "issued_at_ms": record.get("timestamp").map(ipld_to_json).unwrap_or(Value::Null),
        "expires_at_ms": expires_at_ms,
        "status": status,
        "revoked_by": revoked_by,
    })
}

impl State {
    /// Ids of the active capabilities the identity holds in a library.
    pub(crate) fn held_capability_ids(&self, address: &str) -> Vec<String> {
        let Some(oplog) = self.libraries.get(address) else {
            return Vec::new();
        };
        let public_key = self.public_key();
        capability_entries(oplog)
            .into_iter()
            .filter(|entry| {
                access_record(entry, AccessRecordType::Capability)
                    .is_some_and(|record| grantee_matches(record.get("grantee"), &public_key))
            })
            .map(|entry| describe_capability(oplog, entry))
            .filter(|capability| capability["status"] == "active")
            .filter_map(|capability| capability["capability_id"].as_str().map(str::to_owned))
            .collect()
    }

    /// The mode and filter a library replicates under (§4.6.1): full for an
    /// own library, the stored policy or full for a link, none otherwise.
    pub(crate) fn effective_policy(&self, address: &str) -> PeerResult<Option<(ReplicationMode, Value)>> {
        if self.find_own(address)?.is_some() {
            return Ok(Some((ReplicationMode::Full, Value::Null)));
        }
        if !self.identity_state()?.links.contains_key(address) {
            return Ok(None);
        }
        let stored = self.store.libraries.load().policies.get(address).cloned();
        Ok(Some(match stored {
            Some(policy) => {
                let filter = match (policy.mode, policy.filter) {
                    (ReplicationMode::Selective, Some(filter)) => Value::Object(filter),
                    _ => Value::Null,
                };
                (policy.mode, filter)
            }
            None => (ReplicationMode::Full, Value::Null),
        }))
    }

    pub(crate) fn connected(&self, address: &str) -> bool {
        self.paused.as_ref().is_none_or(|paused| !paused.contains(address))
    }

    /// The API Library, or `None` for a library that is neither own,
    /// linked, nor one the identity holds a capability in.
    pub(crate) fn describe_library(&self, address: &str) -> PeerResult<Option<Value>> {
        let own = self.find_own(address)?;
        let links = self.identity_state()?.links;
        let link = links.get(address);
        let held = self.held_capability_ids(address);
        if own.is_none() && link.is_none() && held.is_empty() {
            return Ok(None);
        }
        let oplog = self.libraries.get(address);
        let library_type = oplog
            .map(|oplog| oplog.chain().library_type().as_str())
            .or_else(|| own.as_ref().map(|own| own.library_type.as_str()))
            .unwrap_or("recordstore");
        let heads: Vec<String> = oplog
            .map(|oplog| oplog.heads().iter().cloned().collect())
            .unwrap_or_default();
        let totals = self.indexes.query.totals(address)?;
        let name = self.indexes.query.about_name(address)?;
        let length = oplog.map(Oplog::len).unwrap_or_default();
        let mode = self.effective_policy(address)?.map(|(mode, _)| mode);
        let mut library = Map::new();
        library.insert("id".into(), Value::from(compute_log_id(address)));
        library.insert("address".into(), Value::from(address));
        library.insert("library_type".into(), Value::from(library_type));
        library.insert("name".into(), json!(name));
        library.insert("alias".into(), json!(link.cloned().flatten()));
        library.insert("track_count".into(), Value::from(totals.track_count));
        library.insert("audio_size_bytes".into(), Value::from(totals.audio_size_bytes));
        library.insert("length".into(), Value::from(totals.put_count));
        library.insert("heads".into(), json!(heads));
        let progress = self.board.progress(address);
        let (done, total) = progress.map_or((length, length), |progress| (progress.progress, progress.total));
        library.insert("replication_status".into(), json!({ "progress": done, "total": total }));
        library.insert(
            "is_replicating".into(),
            Value::Bool(progress.is_some_and(|progress| progress.running && done < total)),
        );
        library.insert("connected".into(), Value::Bool(self.connected(address)));
        library.insert("is_loading_index".into(), Value::Bool(oplog.is_none()));
        library.insert("is_processing_index".into(), Value::Bool(false));
        library.insert("is_linked".into(), Value::Bool(link.is_some()));
        library.insert("is_own".into(), Value::Bool(own.is_some()));
        library.insert(
            "is_retired".into(),
            Value::Bool(own.as_ref().is_some_and(|own| own.retired)),
        );
        library.insert("held_capability_ids".into(), json!(held));
        library.insert("replication_mode".into(), json!(mode.map(mode_name)));
        library.insert("peer_ids".into(), json!(self.board.topic_peers(address)));
        Ok(Some(Value::Object(library)))
    }

    /// One identity-library entry as a MetaLogRecord.
    pub(crate) fn meta_log_record(&self, oplog: &Oplog, entry: &VerifiedEntry) -> Value {
        let payload = as_map(&entry.hashed.entry.payload);
        let field = |name: &str| payload.and_then(|payload| payload.get(name));
        let value = field("value").map(ipld_to_json).unwrap_or(Value::Null);
        let is_current = matches!(entry.operation, Operation::Identity(_))
            && entry
                .state_keys
                .iter()
                .any(|key| oplog.current(key).is_some_and(|current| current.hash() == entry.hash()));
        json!({
            "entry_hash": entry.hash(),
            "op": field("op").and_then(as_str),
            "type": value.get("type").map(|record_type| match record_type {
                Value::String(text) => text.clone(),
                other => other.to_string(),
            }).unwrap_or_else(|| "undefined".to_owned()),
            "key": field("key").and_then(as_str),
            "record": value,
            "clock_time": entry.hashed.entry.clock.time,
            "timestamp_ms": value.get("timestamp").and_then(Value::as_i64).unwrap_or(0),
            "is_current": is_current,
        })
    }

    pub(crate) fn is_current_identity_entry(oplog: &Oplog, entry: &VerifiedEntry) -> bool {
        matches!(entry.operation, Operation::Identity(_))
            && entry
                .state_keys
                .iter()
                .any(|key| oplog.current(key).is_some_and(|current| current.hash() == entry.hash()))
    }

    /// The pin set, as canonical CIDs.
    pub(crate) fn pins(&self) -> PeerResult<BTreeSet<String>> {
        Ok(self.identity_state()?.pins)
    }
}

pub(crate) fn mode_name(mode: ReplicationMode) -> &'static str {
    match mode {
        ReplicationMode::Full => "full",
        ReplicationMode::Selective => "selective",
        ReplicationMode::IndexOnly => "index_only",
    }
}
