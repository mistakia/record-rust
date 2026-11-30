//! Capabilities (§3.5.4 to §3.5.10): capability and revocation records and
//! their shapes, the grantee and condition checks, whether a capability
//! authorises an entry, judged over the entry's causal past alone, and which
//! revocations are effective, from which inertness follows. A write-list
//! signer is authorised by membership alone (§3.5.4). A record of a defined
//! type that breaks its shape rejects the entry; an unknown GranteeSpec,
//! filter node, condition or capability field merges but grants nothing.

use crate::access_control::LibraryType;
use crate::bounds::MAX_CHAIN_LENGTH;
use crate::entry::HashedEntry;
use crate::error::{ErrorCode, ProtocolError, ProtocolResult};
use crate::filter::{filter_matches, filter_shape, worst_shape, Shape};
use crate::operation::{Op, Operation};
use crate::oplog::{compare_bytes, in_causal_past, value_timestamp, Oplog, VerifiedEntry};
use crate::records::record_key;
use crate::signing::is_compressed_public_key_hex;
use crate::value::{as_list, as_map, as_str, as_uint, has_extra_fields, is_integer, str_field, uint_field, IpldMap};
use ipld_core::ipld::Ipld;
use std::cmp::Ordering;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AccessRecordType {
    Capability,
    Revocation,
}

pub const ACTIONS: [&str; 4] = [
    "library.append_track",
    "library.write_label",
    "library.update_about",
    "library.grant_capability",
];

const CAPABILITY_FIELDS: [&str; 7] = ["type", "v", "timestamp", "grantee", "actions", "filter", "conditions"];
const REVOCATION_FIELDS: [&str; 4] = ["type", "v", "timestamp", "revokes"];

pub fn grantee_shape(grantee: Option<&Ipld>) -> Shape {
    let Some(grantee) = grantee.and_then(as_map) else {
        return Shape::Malformed;
    };
    match str_field(grantee, "type") {
        None => Shape::Malformed,
        Some("key") => {
            if !str_field(grantee, "key").is_some_and(is_compressed_public_key_hex) {
                Shape::Malformed
            } else if has_extra_fields(grantee, &["type", "key"]) {
                Shape::Unknown
            } else {
                Shape::Ok
            }
        }
        Some("key_set") => {
            let well_formed = grantee.get("keys").and_then(as_list).is_some_and(|keys| {
                (1..=256).contains(&keys.len())
                    && keys
                        .iter()
                        .all(|key| as_str(key).is_some_and(is_compressed_public_key_hex))
            });
            if !well_formed {
                Shape::Malformed
            } else if has_extra_fields(grantee, &["type", "keys"]) {
                Shape::Unknown
            } else {
                Shape::Ok
            }
        }
        Some(_) => Shape::Unknown,
    }
}

pub fn condition_shape(condition: &Ipld) -> Shape {
    let Some(condition) = as_map(condition) else {
        return Shape::Malformed;
    };
    match str_field(condition, "type") {
        None => Shape::Malformed,
        Some("expires_at") => {
            if uint_field(condition, "at").is_none() {
                Shape::Malformed
            } else if has_extra_fields(condition, &["type", "at"]) {
                Shape::Unknown
            } else {
                Shape::Ok
            }
        }
        Some(_) => Shape::Unknown,
    }
}

/// `conditions ?? []`: absent or null is no conditions.
fn conditions_of(record: &IpldMap) -> Option<&Ipld> {
    record
        .get("conditions")
        .filter(|conditions| !matches!(conditions, Ipld::Null))
}

pub fn capability_shape(record: &IpldMap) -> Shape {
    let conditions = conditions_of(record);
    let condition_list = match conditions {
        None => Some(&[][..]),
        Some(conditions) => as_list(conditions),
    };
    let actions_ok = record.get("actions").and_then(as_list).is_some_and(|actions| {
        (1..=16).contains(&actions.len()) && actions.iter().all(|action| as_str(action).is_some())
    });
    let well_formed = record.get("v").is_some_and(|v| is_integer(v, 1))
        && uint_field(record, "timestamp").is_some()
        && actions_ok
        && condition_list.is_some_and(|conditions| conditions.len() <= 16);
    if !well_formed {
        return Shape::Malformed;
    }
    let mut shapes = vec![
        if has_extra_fields(record, &CAPABILITY_FIELDS) {
            Shape::Unknown
        } else {
            Shape::Ok
        },
        grantee_shape(record.get("grantee")),
    ];
    if record.contains_key("filter") {
        shapes.push(filter_shape(record.get("filter")));
    }
    shapes.extend(condition_list.unwrap_or_default().iter().map(condition_shape));
    worst_shape(shapes)
}

fn revocation_well_formed(record: &IpldMap) -> bool {
    record.get("v").is_some_and(|v| is_integer(v, 1))
        && uint_field(record, "timestamp").is_some()
        && str_field(record, "revokes").is_some()
        && !has_extra_fields(record, &REVOCATION_FIELDS)
}

/// Rejects a capability or revocation record that breaks its shape or whose
/// operation key is not derived from it.
pub fn validate_access_record(key: &str, record: &IpldMap) -> ProtocolResult<AccessRecordType> {
    let record_type = match str_field(record, "type") {
        Some("capability") => AccessRecordType::Capability,
        _ => AccessRecordType::Revocation,
    };
    if key != record_key(&Ipld::Map(record.clone())) {
        return Err(ProtocolError::shape(
            "an access record's key is the sha256 of its value",
        ));
    }
    let well_formed = match record_type {
        AccessRecordType::Capability => capability_shape(record) != Shape::Malformed,
        AccessRecordType::Revocation => revocation_well_formed(record),
    };
    if !well_formed {
        return Err(ProtocolError::shape("malformed access record"));
    }
    Ok(record_type)
}

pub fn grantee_matches(grantee: Option<&Ipld>, key: &str) -> bool {
    if grantee_shape(grantee) != Shape::Ok {
        return false;
    }
    let grantee = grantee.and_then(as_map).expect("an ok grantee is a map");
    match str_field(grantee, "type") {
        Some("key") => str_field(grantee, "key") == Some(key),
        _ => grantee
            .get("keys")
            .and_then(as_list)
            .is_some_and(|keys| keys.iter().any(|candidate| as_str(candidate) == Some(key))),
    }
}

/// A capability carrying a field this version does not define authorises
/// nothing.
pub fn capability_fails_closed(record: &IpldMap) -> bool {
    has_extra_fields(record, &CAPABILITY_FIELDS)
}

/// A capability a node issues must be one it can verify writes under: every
/// action, grantee, filter node and condition of a type this version defines.
pub fn assert_issuable_capability(record: &IpldMap) -> ProtocolResult<()> {
    if capability_shape(record) != Shape::Ok {
        return Err(ProtocolError::shape(
            "the capability holds a malformed or unrecognised grantee, filter, or condition",
        ));
    }
    let actions = record.get("actions").and_then(as_list).unwrap_or_default();
    if let Some(action) = actions
        .iter()
        .filter_map(as_str)
        .find(|action| !ACTIONS.contains(action))
    {
        return Err(ProtocolError::shape(format!("unrecognised action: {action}")));
    }
    Ok(())
}

pub fn build_capability_record(
    timestamp: u64,
    grantee: Ipld,
    actions: &[&str],
    filter: Option<Ipld>,
    conditions: Vec<Ipld>,
) -> Ipld {
    let mut map = BTreeMap::from([
        ("type".to_owned(), Ipld::String("capability".to_owned())),
        ("v".to_owned(), Ipld::Integer(1)),
        ("timestamp".to_owned(), Ipld::Integer(timestamp.into())),
        ("grantee".to_owned(), grantee),
        (
            "actions".to_owned(),
            Ipld::List(
                actions
                    .iter()
                    .map(|action| Ipld::String((*action).to_owned()))
                    .collect(),
            ),
        ),
    ]);
    if let Some(filter) = filter {
        map.insert("filter".to_owned(), filter);
    }
    if !conditions.is_empty() {
        map.insert("conditions".to_owned(), Ipld::List(conditions));
    }
    Ipld::Map(map)
}

pub fn build_revocation_record(timestamp: u64, revokes: &str) -> Ipld {
    Ipld::Map(BTreeMap::from([
        ("type".to_owned(), Ipld::String("revocation".to_owned())),
        ("v".to_owned(), Ipld::Integer(1)),
        ("timestamp".to_owned(), Ipld::Integer(timestamp.into())),
        ("revokes".to_owned(), Ipld::String(revokes.to_owned())),
    ]))
}

fn capability_record<'a>(oplog: &'a Oplog, hash: &str) -> Option<&'a IpldMap> {
    oplog
        .entry(hash)
        .and_then(|entry| entry.operation.access_record(AccessRecordType::Capability))
}

/// A capability's chain: itself while a write-list key signed it, otherwise
/// itself followed by the chain of the capability its entry cites.
pub fn capability_chain(oplog: &Oplog, capability_id: Option<&str>) -> Vec<String> {
    let mut chain = Vec::new();
    let mut next = capability_id.map(str::to_owned);
    while let Some(hash) = next {
        let Some(entry) = oplog.entry(&hash).filter(|_| capability_record(oplog, &hash).is_some()) else {
            return chain;
        };
        chain.push(hash);
        if oplog.chain().is_writer(&entry.hashed.entry.key) {
            return chain;
        }
        // Accepted entries cite only capabilities in their causal past, so
        // the walk ends; this cap only guards a caller's unverified oplog.
        if chain.len() > MAX_CHAIN_LENGTH * 64 {
            return chain;
        }
        next = entry.operation.capability_id().map(str::to_owned);
    }
    chain
}

/// The capabilities an entry depends on: the chain of the one it cites.
fn dependencies(oplog: &Oplog, entry: &VerifiedEntry) -> Vec<String> {
    if oplog.chain().is_writer(&entry.hashed.entry.key) {
        Vec::new()
    } else {
        capability_chain(oplog, entry.operation.capability_id())
    }
}

fn revoked_capability(revocation: &VerifiedEntry) -> &str {
    revocation
        .operation
        .access_record(AccessRecordType::Revocation)
        .and_then(|record| str_field(record, "revokes"))
        .unwrap_or_default()
}

/// Inert: the entry depends on a capability an effective revocation names,
/// and is not in that revocation's causal past.
pub fn inert_under(oplog: &Oplog, entry: &VerifiedEntry, effective: &[&VerifiedEntry]) -> bool {
    let chain = dependencies(oplog, entry);
    !chain.is_empty()
        && effective.iter().any(|revocation| {
            chain.iter().any(|hash| hash == revoked_capability(revocation))
                && !in_causal_past(oplog, &entry.hashed.hash, &revocation.hashed.entry.next)
        })
}

fn self_referential(oplog: &Oplog, revocation: &VerifiedEntry) -> bool {
    let revoked = revoked_capability(revocation);
    capability_chain(oplog, revocation.operation.capability_id())
        .iter()
        .any(|hash| hash == revoked)
}

/// The ordered effective-set procedure over accepted revocations (§3.5.10):
/// every write-list revocation, then the others by (clock.time, value
/// timestamp, hash bytes) ascending, each effective unless self-referential
/// or made inert by one found effective before it.
pub fn effective_revocations<'a>(oplog: &Oplog, revocations: Vec<&'a VerifiedEntry>) -> Vec<&'a VerifiedEntry> {
    let (mut effective, mut delegated): (Vec<_>, Vec<_>) = revocations
        .into_iter()
        .partition(|revocation| oplog.chain().is_writer(&revocation.hashed.entry.key));
    delegated.sort_by(|a, b| {
        a.hashed
            .entry
            .clock
            .time
            .cmp(&b.hashed.entry.clock.time)
            .then_with(|| {
                value_timestamp(&a.hashed)
                    .partial_cmp(&value_timestamp(&b.hashed))
                    .unwrap_or(Ordering::Equal)
            })
            .then_with(|| compare_bytes(&a.hashed.multihash, &b.hashed.multihash))
    });
    for revocation in delegated {
        if !self_referential(oplog, revocation) && !inert_under(oplog, revocation, &effective) {
            effective.push(revocation);
        }
    }
    effective
}

/// The action that authorises a PUT (§3.5.6), read from the value as signed.
fn covering_action(value: &IpldMap) -> Option<&'static str> {
    match str_field(value, "type")? {
        "track" => Some("library.append_track"),
        "labels" => Some("library.write_label"),
        "about" => Some("library.update_about"),
        "capability" => Some("library.grant_capability"),
        _ => None,
    }
}

/// What a capability's filter is evaluated against (§3.5.6): a track
/// envelope or About record as it appears in the value, and a label record
/// once per pair; none for a capability record.
fn filter_subjects(value: &IpldMap, operation: &Operation) -> Vec<Ipld> {
    match (str_field(value, "type"), operation) {
        (Some("track" | "about"), _) => vec![Ipld::Map(value.clone())],
        (Some("labels"), Operation::Labels { record, .. }) => {
            let subject = |op: &str, (track_id, label): &(String, String)| {
                Ipld::Map(BTreeMap::from([
                    ("type".to_owned(), Ipld::String("label".to_owned())),
                    ("op".to_owned(), Ipld::String(op.to_owned())),
                    ("track_id".to_owned(), Ipld::String(track_id.clone())),
                    ("label".to_owned(), Ipld::String(label.clone())),
                ]))
            };
            record
                .set
                .iter()
                .map(|pair| subject("set", pair))
                .chain(record.unset.iter().map(|pair| subject("unset", pair)))
                .collect()
        }
        _ => Vec::new(),
    }
}

enum ConditionFailure {
    Expired,
    Unrecognised,
}

/// Why a capability's conditions fail an operation, or none when they hold.
fn condition_failure(conditions: Option<&Ipld>, timestamp: u64) -> Option<ConditionFailure> {
    let list = conditions.and_then(as_list).unwrap_or_default();
    if list.iter().any(|condition| condition_shape(condition) != Shape::Ok) {
        return Some(ConditionFailure::Unrecognised);
    }
    list.iter()
        .any(|condition| {
            as_map(condition)
                .and_then(|condition| condition.get("at"))
                .and_then(as_uint)
                .is_some_and(|at| timestamp > at)
        })
        .then_some(ConditionFailure::Expired)
}

fn denied(code: ErrorCode, reason: String) -> ProtocolResult<()> {
    Err(ProtocolError::new(code, reason))
}

/// §3.5.9 and §3.5.10 for an entry about to join the oplog: its parents are
/// in the oplog, and the entry is not.
pub fn authorise_entry(oplog: &Oplog, hashed: &HashedEntry, operation: &Operation) -> ProtocolResult<()> {
    let entry = &hashed.entry;
    let key = entry.key.as_str();
    if oplog.chain().is_writer(key) {
        return Ok(());
    }
    if oplog.chain().library_type() != LibraryType::Recordstore {
        return denied(ErrorCode::UnauthorisedWriter, format!("{key} is not in the write list"));
    }
    // Step 1.
    let capability_id = match (operation.op(), operation.capability_id()) {
        (Some(Op::Put), Some(capability_id)) => capability_id,
        _ => {
            return denied(
                ErrorCode::UnauthorisedWriter,
                format!("{key} is not in the write list and cites no capability"),
            )
        }
    };
    // Steps 2 to 4.
    let Some(record) =
        capability_record(oplog, capability_id).filter(|_| in_causal_past(oplog, capability_id, &entry.next))
    else {
        return denied(
            ErrorCode::CapabilityDenied,
            format!("capability {capability_id} is not a capability in the entry's causal past"),
        );
    };
    if !grantee_matches(record.get("grantee"), key) {
        return denied(
            ErrorCode::CapabilityDenied,
            format!("capability {capability_id} is not granted to {key}"),
        );
    }
    let chain = capability_chain(oplog, Some(capability_id));
    if chain.len() > MAX_CHAIN_LENGTH {
        return denied(
            ErrorCode::CapabilityDenied,
            format!(
                "capability {capability_id} has a chain of {}, over {MAX_CHAIN_LENGTH}",
                chain.len()
            ),
        );
    }
    // Step 6: the effective set over the causal past alone.
    let past_revocations = oplog
        .revocations()
        .filter(|revocation| in_causal_past(oplog, &revocation.hashed.hash, &entry.next))
        .collect();
    if let Some(revoked) = effective_revocations(oplog, past_revocations)
        .into_iter()
        .find(|revocation| chain.iter().any(|hash| hash == revoked_capability(revocation)))
    {
        return denied(
            ErrorCode::CapabilityRevoked,
            format!(
                "capability {} is revoked by {} in the entry's causal past",
                revoked_capability(revoked),
                revoked.hashed.hash
            ),
        );
    }
    let value = as_map(&entry.payload)
        .and_then(|payload| payload.get("value"))
        .and_then(as_map)
        .expect("a PUT carries a map value");
    // A revocation is checked by scope, not by actions, filters or conditions.
    if str_field(value, "type") == Some("revocation") {
        let target = str_field(value, "revokes").unwrap_or_default();
        let in_scope = capability_record(oplog, target).is_some()
            && in_causal_past(oplog, target, &entry.next)
            && capability_chain(oplog, Some(target))
                .iter()
                .any(|hash| oplog.entry(hash).is_some_and(|issuer| issuer.hashed.entry.key == key));
        return if in_scope {
            Ok(())
        } else {
            denied(
                ErrorCode::CapabilityDenied,
                format!("{key} issued neither {target} nor a capability above it"),
            )
        };
    }
    // Step 5, against every capability in the chain.
    let action = covering_action(value);
    let subjects = filter_subjects(value, operation);
    let timestamp = uint_field(value, "timestamp").unwrap_or_default();
    for hash in &chain {
        let capability = capability_record(oplog, hash).expect("a chain holds capabilities");
        if capability_fails_closed(capability) {
            return denied(
                ErrorCode::CapabilityDenied,
                format!("capability {hash} carries a field this version does not define"),
            );
        }
        let grants = capability.get("actions").and_then(as_list).is_some_and(|actions| {
            action.is_some_and(|action| actions.iter().any(|granted| as_str(granted) == Some(action)))
        });
        if !grants {
            return denied(
                ErrorCode::CapabilityDenied,
                format!("capability {hash} grants no action that authorises this PUT"),
            );
        }
        if !subjects
            .iter()
            .all(|subject| filter_matches(capability.get("filter"), subject))
        {
            return denied(
                ErrorCode::CapabilityDenied,
                format!("capability {hash}'s filter does not match the write"),
            );
        }
        match condition_failure(conditions_of(capability), timestamp) {
            Some(ConditionFailure::Expired) => {
                return denied(
                    ErrorCode::CapabilityExpired,
                    format!("capability {hash} has expired for a write timestamped {timestamp}"),
                )
            }
            Some(ConditionFailure::Unrecognised) => {
                return denied(
                    ErrorCode::CapabilityDenied,
                    format!("capability {hash} holds a condition this version does not define"),
                )
            }
            None => {}
        }
    }
    Ok(())
}
