//! Network message bodies (§5.3.2 announcement, §5.4.1 heads) as UTF-8 JSON
//! codecs with the 256 KiB bound: encoders never produce a larger message,
//! and decoders drop one before parsing it. Publishing, coalescing and the
//! announcer's timing belong to the node. A received announcement is an
//! untrusted hint until its signed entries verify from the JSON alone, under
//! the §5.3.2 trust checks here.

use crate::access_control::LibraryType;
use crate::access_control::{identity_library_address, parse_library_address, resolve_ac_chain, ResolvedAcChain};
use crate::bounds::NETWORK_MESSAGE_MAX_BYTES;
use crate::content_id::is_cid_string;
use crate::entry::{signed_entry_from_json, HashedEntry, SignedEntry};
use crate::identity_record::{IdentityOperation, IdentityRecord, ProfileRecord, PROFILE_KEY};
use crate::operation::{validate_operation, Operation};
use crate::oplog::check_entry;
use crate::records::{AboutRecord, ABOUT_KEY};
use crate::signing::verify_entry_signature;
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// A heads message (§5.4.1). Every part of a split batch but the last
/// carries `incomplete: true`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadsMessage {
    pub heads: Vec<String>,
    pub incomplete: bool,
}

#[derive(Serialize)]
struct HeadsJson<'a> {
    #[serde(rename = "type")]
    message_type: &'static str,
    heads: &'a [String],
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    incomplete: bool,
}

pub fn encode_heads_message(heads: &[String], incomplete: bool) -> Vec<u8> {
    serde_json::to_vec(&HeadsJson {
        message_type: "heads",
        heads,
        incomplete,
    })
    .expect("a heads message encodes")
}

/// One trigger's heads as messages within the bound (§5.4.1), in the order
/// given. An empty set is one empty message.
pub fn encode_heads_batches(heads: &[String]) -> Vec<Vec<u8>> {
    encode_heads_batches_within(heads, NETWORK_MESSAGE_MAX_BYTES)
}

pub fn encode_heads_batches_within(heads: &[String], max_bytes: usize) -> Vec<Vec<u8>> {
    let overhead = encode_heads_message(&[], true).len();
    let mut batches: Vec<Vec<String>> = vec![Vec::new()];
    let mut size = overhead;
    for head in heads {
        let batch = batches.last_mut().expect("one batch at least");
        let quoted = serde_json::to_string(head).expect("a string encodes").len();
        let added = quoted + usize::from(!batch.is_empty());
        if !batch.is_empty() && size + added > max_bytes {
            batches.push(vec![head.clone()]);
            size = overhead + quoted;
        } else {
            batch.push(head.clone());
            size += added;
        }
    }
    let last = batches.len() - 1;
    batches
        .iter()
        .enumerate()
        .map(|(index, batch)| encode_heads_message(batch, index < last))
        .collect()
}

/// Oversized or unparseable bytes are dropped without processing.
fn parse_bounded(data: &[u8]) -> Option<Value> {
    if data.len() > NETWORK_MESSAGE_MAX_BYTES {
        return None;
    }
    serde_json::from_slice(data).ok()
}

/// A heads message whose every element is a CID string, or none.
pub fn decode_heads_message(data: &[u8]) -> Option<HeadsMessage> {
    let value = parse_bounded(data)?;
    let object = value.as_object()?;
    if object.get("type")?.as_str()? != "heads" {
        return None;
    }
    let heads = object
        .get("heads")?
        .as_array()?
        .iter()
        .map(|head| head.as_str().filter(|head| is_cid_string(head)).map(str::to_owned))
        .collect::<Option<Vec<_>>>()?;
    Some(HeadsMessage {
        heads,
        incomplete: object.get("incomplete") == Some(&Value::Bool(true)),
    })
}

const SIGNED_ENTRY_FIELDS: [&str; 8] = ["id", "payload", "next", "refs", "v", "clock", "key", "sig"];

/// A signed entry as an announcement carries it (§5.3.2): the §4.1.1 object
/// as JSON, in its field order, with no hash. A receiver re-encodes it to
/// recover the hash and the signed message.
pub fn announced_entry(entry: &Value) -> Value {
    let Some(object) = entry.as_object() else {
        return entry.clone();
    };
    let mut ordered = Map::new();
    for field in SIGNED_ENTRY_FIELDS {
        if let Some(value) = object.get(field) {
            ordered.insert(field.to_owned(), value.clone());
        }
    }
    Value::Object(ordered)
}

/// The JSON form of a signed entry this node holds.
pub fn signed_entry_json(entry: &SignedEntry) -> anyhow::Result<Value> {
    let mut object = Map::new();
    object.insert("id".to_owned(), Value::String(entry.id.clone()));
    object.insert("payload".to_owned(), crate::dag_cbor::ipld_to_json(&entry.payload)?);
    object.insert("next".to_owned(), serde_json::to_value(&entry.next)?);
    object.insert("refs".to_owned(), serde_json::to_value(&entry.refs)?);
    object.insert("v".to_owned(), Value::from(entry.v));
    let mut clock = Map::new();
    clock.insert("id".to_owned(), Value::String(entry.clock.id.clone()));
    clock.insert("time".to_owned(), Value::from(entry.clock.time));
    object.insert("clock".to_owned(), Value::Object(clock));
    object.insert("key".to_owned(), Value::String(entry.key.clone()));
    object.insert("sig".to_owned(), Value::String(entry.sig.clone()));
    Ok(Value::Object(object))
}

/// One announced library: its address and, when it has one, the signed
/// entry carrying its current About record.
#[derive(Clone, Debug, PartialEq)]
pub struct AnnouncedLibrary {
    pub address: String,
    pub about: Option<Value>,
}

/// An announcement (§5.3.2): libraries, and signed entries carrying owners'
/// profile records.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Announcement {
    pub libraries: Vec<AnnouncedLibrary>,
    pub profiles: Vec<Value>,
}

fn announcement_json(libraries: &[AnnouncedLibrary], profiles: &[&Value]) -> Vec<u8> {
    let libraries: Vec<Value> = libraries
        .iter()
        .map(|library| {
            let mut object = Map::new();
            object.insert("address".to_owned(), Value::String(library.address.clone()));
            if let Some(about) = &library.about {
                object.insert("about".to_owned(), about.clone());
            }
            Value::Object(object)
        })
        .collect();
    let mut object = Map::new();
    object.insert("libraries".to_owned(), Value::Array(libraries));
    object.insert(
        "profiles".to_owned(),
        Value::Array(profiles.iter().map(|profile| (*profile).clone()).collect()),
    );
    serde_json::to_vec(&Value::Object(object)).expect("an announcement encodes")
}

/// The announcement within the bound (§5.3.2): the first `own_count`
/// libraries are kept, and libraries after them are left out from the end,
/// each with the profile of an owner no kept library names, until the
/// message fits. `owners` gives each library's single write-list key, when
/// it has one; with none, every profile is kept. None when even the own
/// libraries do not fit.
pub fn encode_announcement(
    announcement: &Announcement,
    own_count: usize,
    owners: &BTreeMap<String, String>,
) -> Option<Vec<u8>> {
    let mut kept = announcement.libraries.clone();
    loop {
        let keys: BTreeSet<&str> = kept
            .iter()
            .filter_map(|library| owners.get(&library.address).map(String::as_str))
            .collect();
        let profiles: Vec<&Value> = announcement
            .profiles
            .iter()
            .filter(|profile| {
                owners.is_empty()
                    || profile
                        .get("key")
                        .and_then(Value::as_str)
                        .is_some_and(|key| keys.contains(key))
            })
            .collect();
        let bytes = announcement_json(&kept, &profiles);
        if bytes.len() <= NETWORK_MESSAGE_MAX_BYTES {
            return Some(bytes);
        }
        if kept.len() <= own_count {
            return None;
        }
        kept.pop();
    }
}

/// A map shaped as a signed entry; its fields are checked when it is
/// verified.
fn entry_like(value: Option<&Value>) -> Option<Value> {
    let object = value?.as_object()?;
    let shaped = object.get("payload").is_some_and(Value::is_object)
        && object.get("id").is_some_and(Value::is_string)
        && object.get("key").is_some_and(Value::is_string);
    shaped.then(|| Value::Object(object.clone()))
}

/// §5.3.4 steps 1 and 2: parse, keep each library whose address is a valid
/// library address, and each profile shaped as a signed entry. The entries
/// are untrusted until verified. None drops the message.
pub fn decode_announcement(data: &[u8]) -> Option<Announcement> {
    let value = parse_bounded(data)?;
    let object = value.as_object()?;
    let libraries = object
        .get("libraries")?
        .as_array()?
        .iter()
        .filter_map(|library| {
            let library = library.as_object()?;
            let address = library.get("address")?.as_str()?;
            parse_library_address(address).ok()?;
            Some(AnnouncedLibrary {
                address: address.to_owned(),
                about: entry_like(library.get("about")),
            })
        })
        .collect();
    let profiles = object
        .get("profiles")
        .and_then(Value::as_array)
        .map(|profiles| {
            profiles
                .iter()
                .filter_map(|profile| entry_like(Some(profile)))
                .collect()
        })
        .unwrap_or_default();
    Some(Announcement { libraries, profiles })
}

/// A signed entry from an announcement, re-encoded to its canonical bytes
/// and hash, with its signature verified; none when it is malformed or the
/// signature fails.
fn verified_entry(value: &Value) -> Option<HashedEntry> {
    let hashed = signed_entry_from_json(value).ok()?;
    verify_entry_signature(&hashed.entry).then_some(hashed)
}

/// One announced library once its chain resolved.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedLibrary {
    pub chain: ResolvedAcChain,
    /// The library's About record, when the announcement carried one that
    /// verified.
    pub about: Option<(HashedEntry, AboutRecord)>,
}

/// §5.3.2 and §5.3.4 step 2 for one announced library: its AC chain
/// resolves, and its about entry, if any, is kept only when it verifies,
/// names the library as its id, carries the About record, and is signed by a
/// key of the write list. A grantee's About would need its causal past to
/// verify (§3.5.9), which an announcement does not carry. None when the
/// chain does not resolve.
pub fn verify_announced_library(
    announced: &AnnouncedLibrary,
    get_block: impl FnMut(&str) -> Option<Vec<u8>>,
) -> Option<VerifiedLibrary> {
    let chain = resolve_ac_chain(&announced.address, get_block).ok()?;
    let about = announced
        .about
        .as_ref()
        .and_then(verified_entry)
        .filter(|hashed| hashed.entry.id == announced.address && chain.is_writer(&hashed.entry.key))
        .and_then(|hashed| match check_entry(&hashed, &chain) {
            Ok(Operation::About { key, record, .. }) if key == *ABOUT_KEY => Some((hashed, record)),
            _ => None,
        });
    Some(VerifiedLibrary { chain, about })
}

/// §5.3.2: a profile entry verifies when its signature holds, its id is the
/// identity library address of its own key, and it carries a profile record
/// this node defines. Whose profile it is follows from the key alone.
pub fn verify_announced_profile(value: &Value) -> Option<(HashedEntry, ProfileRecord)> {
    let hashed = verified_entry(value)?;
    if identity_library_address(&hashed.entry.key).ok()? != hashed.entry.id {
        return None;
    }
    match validate_operation(&hashed.entry.payload, LibraryType::Identity, true).ok()? {
        Operation::Identity(IdentityOperation::Put {
            key,
            record: IdentityRecord::Profile(profile),
        }) if key == *PROFILE_KEY => Some((hashed, profile)),
        _ => None,
    }
}
