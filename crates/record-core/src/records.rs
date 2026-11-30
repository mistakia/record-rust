//! The records a library's entries carry, besides identity and access
//! records: the track envelope (§2.2) and the payload it points at (§2.4),
//! label records (§2.5), the About record (§2.6) and listen writes (§2.7);
//! and the id derivations (§2.3). A record that breaks its shape, or whose
//! key is not derived from it, rejects the entry.

use crate::bounds::{assert_max, assert_payload_size, LABEL_MAX_BYTES};
use crate::content_id::{is_cid_string, is_protocol_cid, sha256_hex};
use crate::dag_cbor::{decode_ipld, encode_ipld};
use crate::error::{ErrorCode, ProtocolError, ProtocolResult};
use crate::value::{
    as_list, as_map, as_str, as_uint, has_extra_fields, is_integer, is_track_id, str_field, uint_field,
};
use ipld_core::ipld::Ipld;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::sync::LazyLock;
use unicode_normalization::is_nfc;

/// The track envelope's version (§2.2).
pub const ENVELOPE_VERSION: u64 = 1;
pub const ABOUT_NAME_MAX_BYTES: usize = 128;

/// The About record's one operation key, sha256("about") (§2.6).
pub static ABOUT_KEY: LazyLock<String> = LazyLock::new(|| sha256_hex(b"about"));

fn invalid(message: impl Into<String>) -> ProtocolError {
    ProtocolError::shape(message)
}

/// A track id: sha256 hex of the fingerprint string itself (§2.3, §6.1.4).
/// An empty fingerprint has none, so sha256("") never stands in for one.
pub fn compute_track_id(fingerprint: &str) -> ProtocolResult<String> {
    if fingerprint.is_empty() {
        return Err(ProtocolError::new(
            ErrorCode::InvalidFingerprint,
            "an empty fingerprint has no track id",
        ));
    }
    Ok(sha256_hex(fingerprint.as_bytes()))
}

/// A record keyed by a library keys it by the exact address string (§4.8.2).
pub fn compute_log_id(library_address: &str) -> String {
    sha256_hex(library_address.as_bytes())
}

/// The operation key of a label, capability or revocation record: sha256 hex
/// of its dag-cbor value.
pub fn record_key(value: &Ipld) -> String {
    sha256_hex(&encode_ipld(value))
}

/// The read view of a track envelope (§2.2): known fields only. Unknown
/// extras on a received envelope, such as a version 1 envelope's tags, are
/// ignored and never forwarded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub id: String,
    pub timestamp: u64,
    pub v: u64,
    #[serde(rename = "type")]
    pub envelope_type: String,
    /// Content ID of the payload object.
    pub content: String,
}

impl Envelope {
    /// Writers emit exactly the §2.2 fields.
    pub fn track(id: &str, content: &str, timestamp: u64) -> ProtocolResult<Self> {
        let envelope = Self {
            id: id.to_owned(),
            timestamp,
            v: ENVELOPE_VERSION,
            envelope_type: "track".to_owned(),
            content: content.to_owned(),
        };
        validate_envelope(&envelope.to_ipld())
    }

    pub fn to_ipld(&self) -> Ipld {
        Ipld::Map(BTreeMap::from([
            ("id".to_owned(), Ipld::String(self.id.clone())),
            ("timestamp".to_owned(), Ipld::Integer(self.timestamp.into())),
            ("v".to_owned(), Ipld::Integer(self.v.into())),
            ("type".to_owned(), Ipld::String(self.envelope_type.clone())),
            ("content".to_owned(), Ipld::String(self.content.clone())),
        ]))
    }
}

pub fn validate_envelope(value: &Ipld) -> ProtocolResult<Envelope> {
    let map = as_map(value).ok_or_else(|| invalid("an envelope must be a map"))?;
    let id = str_field(map, "id")
        .filter(|id| is_track_id(id))
        .ok_or_else(|| invalid("envelope id must be 64 lowercase hex chars"))?;
    let timestamp = uint_field(map, "timestamp")
        .ok_or_else(|| invalid("envelope timestamp must be unsigned integer milliseconds"))?;
    if !map.get("v").is_some_and(|v| is_integer(v, 1)) {
        return Err(invalid("envelope v must be 1"));
    }
    if str_field(map, "type") != Some("track") {
        return Err(invalid("envelope type must be track"));
    }
    let content = str_field(map, "content")
        .filter(|content| is_protocol_cid(content))
        .ok_or_else(|| invalid("envelope content must be a base58btc dag-cbor sha3-512 CID"))?;
    Ok(Envelope {
        id: id.to_owned(),
        timestamp,
        v: ENVELOPE_VERSION,
        envelope_type: "track".to_owned(),
        content: content.to_owned(),
    })
}

/// A track payload block: size before decode, then canonical form (§2.1,
/// §2.8.3).
pub fn decode_payload(bytes: &[u8]) -> ProtocolResult<Ipld> {
    assert_payload_size(bytes)?;
    decode_ipld(bytes)
}

/// The §2.4.1 required fields of track content. Optional tags and audio
/// fields pass through.
pub fn validate_track_content(value: &Ipld) -> ProtocolResult<()> {
    let map = as_map(value).ok_or_else(|| invalid("track content must be a map"))?;
    if !str_field(map, "hash").is_some_and(is_cid_string) {
        return Err(invalid("track content hash must be a CID"));
    }
    if uint_field(map, "size").is_none() {
        return Err(invalid("track content size must be an unsigned integer"));
    }
    let tags = map
        .get("tags")
        .and_then(as_map)
        .ok_or_else(|| invalid("track content tags must be a map"))?;
    if !str_field(tags, "acoustid_fingerprint").is_some_and(|fingerprint| !fingerprint.is_empty()) {
        return Err(invalid("track content requires tags.acoustid_fingerprint"));
    }
    if map.get("audio").and_then(as_map).is_none() {
        return Err(invalid("track content audio must be a map"));
    }
    let artwork_ok = map
        .get("artwork")
        .and_then(as_list)
        .is_some_and(|items| items.iter().all(|item| as_str(item).is_some_and(is_cid_string)));
    if !artwork_ok {
        return Err(invalid("track content artwork must be an array of CIDs"));
    }
    validate_resolver_entries(map.get("resolver"))
}

/// Resolver entries (§2.4.2): each (extractor, id) once, and never a
/// streaming url, which decays and leaks the ingest path.
fn validate_resolver_entries(value: Option<&Ipld>) -> ProtocolResult<()> {
    let items = value
        .and_then(as_list)
        .ok_or_else(|| invalid("track content resolver must be an array"))?;
    let mut seen = HashSet::new();
    for item in items {
        let entry = as_map(item).ok_or_else(|| invalid("a resolver entry must be a map"))?;
        let (Some(extractor), Some(id)) = (str_field(entry, "extractor"), str_field(entry, "id")) else {
            return Err(invalid("a resolver entry requires string extractor and id"));
        };
        if entry.contains_key("url") {
            return Err(invalid("a resolver entry must not carry a streaming url"));
        }
        if !seen.insert((extractor, id)) {
            return Err(invalid(format!(
                "resolver entries repeat the source pointer ({extractor}, {id})"
            )));
        }
    }
    Ok(())
}

/// A (track_id, label) pair of a label record (§2.5).
pub type LabelPair = (String, String);

/// A label record (§2.5), inline in a PUT keyed by the sha256 of its value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LabelsRecord {
    pub timestamp: u64,
    pub set: Vec<LabelPair>,
    pub unset: Vec<LabelPair>,
}

impl LabelsRecord {
    pub fn to_ipld(&self) -> Ipld {
        let pairs = |pairs: &[LabelPair]| {
            Ipld::List(
                pairs
                    .iter()
                    .map(|(track_id, label)| {
                        Ipld::List(vec![Ipld::String(track_id.clone()), Ipld::String(label.clone())])
                    })
                    .collect(),
            )
        };
        Ipld::Map(BTreeMap::from([
            ("type".to_owned(), Ipld::String("labels".to_owned())),
            ("v".to_owned(), Ipld::Integer(1)),
            ("timestamp".to_owned(), Ipld::Integer(self.timestamp.into())),
            ("set".to_owned(), pairs(&self.set)),
            ("unset".to_owned(), pairs(&self.unset)),
        ]))
    }

    /// Whether the record sets the pair, rather than unsetting it.
    pub fn applies(&self, pair: &LabelPair) -> bool {
        self.set.contains(pair)
    }

    pub fn pairs(&self) -> impl Iterator<Item = &LabelPair> {
        self.set.iter().chain(&self.unset)
    }
}

/// The state key one (track_id, label) pair resolves under (§2.5). A track
/// id is 64 hex characters, so the label after it needs no escaping.
pub fn label_state_key((track_id, label): &LabelPair) -> String {
    format!("label:{track_id}:{label}")
}

const LABEL_KEY_PREFIX: &str = "label:";

pub fn is_label_state_key(key: &str) -> bool {
    key.starts_with(LABEL_KEY_PREFIX)
}

/// The pair a label state key names.
pub fn label_pair_of(key: &str) -> Option<LabelPair> {
    let rest = key.strip_prefix(LABEL_KEY_PREFIX)?;
    let (track_id, label) = (rest.get(..64)?, rest.get(65..)?);
    Some((track_id.to_owned(), label.to_owned()))
}

/// §2.5: a string in NFC of 1 to 128 UTF-8 bytes with no control character.
pub fn assert_label(value: &Ipld) -> ProtocolResult<String> {
    let label = as_str(value)
        .filter(|label| !label.is_empty())
        .ok_or_else(|| invalid("a label must be a non-empty string"))?;
    if !is_nfc(label) {
        return Err(invalid("a label must be in Unicode Normalization Form C"));
    }
    if label.chars().any(char::is_control) {
        return Err(invalid("a label must not contain a control character"));
    }
    assert_max(label.len(), LABEL_MAX_BYTES, "label")?;
    Ok(label.to_owned())
}

fn validate_pair(value: &Ipld) -> ProtocolResult<LabelPair> {
    let pair = as_list(value)
        .filter(|pair| pair.len() == 2)
        .ok_or_else(|| invalid("a label pair is a [track_id, label] array"))?;
    let track_id = as_str(&pair[0])
        .filter(|track_id| is_track_id(track_id))
        .ok_or_else(|| invalid("a label pair track_id must be 64 lowercase hex chars"))?;
    Ok((track_id.to_owned(), assert_label(&pair[1])?))
}

fn validate_pairs(value: Option<&Ipld>, field: &str) -> ProtocolResult<Vec<LabelPair>> {
    value
        .and_then(as_list)
        .ok_or_else(|| invalid(format!("a label record's {field} must be an array")))?
        .iter()
        .map(validate_pair)
        .collect()
}

fn assert_fields(map: &crate::value::IpldMap, fields: &[&str], what: &str) -> ProtocolResult<()> {
    if has_extra_fields(map, fields) {
        return Err(invalid(format!("{what} carries fields this version does not define")));
    }
    Ok(())
}

/// §2.5: each pair once across set and unset, at least one pair, and the
/// key derived from the value.
pub fn validate_labels_record(key: &str, value: &Ipld) -> ProtocolResult<LabelsRecord> {
    let map = as_map(value)
        .filter(|map| str_field(map, "type") == Some("labels"))
        .ok_or_else(|| invalid("a label record must be a map of type labels"))?;
    assert_fields(map, &["type", "v", "timestamp", "set", "unset"], "a label record")?;
    if !map.get("v").is_some_and(|v| is_integer(v, 1)) {
        return Err(invalid("label record v must be 1"));
    }
    let timestamp = uint_field(map, "timestamp")
        .ok_or_else(|| invalid("label record timestamp must be unsigned integer milliseconds"))?;
    let set = validate_pairs(map.get("set"), "set")?;
    let unset = validate_pairs(map.get("unset"), "unset")?;
    if set.is_empty() && unset.is_empty() {
        return Err(invalid("a label record names at least one pair"));
    }
    let distinct: HashSet<&LabelPair> = set.iter().chain(&unset).collect();
    if distinct.len() != set.len() + unset.len() {
        return Err(invalid("a label record names a pair more than once"));
    }
    if key != record_key(value) {
        return Err(invalid("a label record's key is the sha256 of its value"));
    }
    Ok(LabelsRecord { timestamp, set, unset })
}

/// One label record carrying every given pair.
pub fn build_labels_record(set: Vec<LabelPair>, unset: Vec<LabelPair>, timestamp: u64) -> ProtocolResult<LabelsRecord> {
    let value = LabelsRecord { timestamp, set, unset }.to_ipld();
    validate_labels_record(&record_key(&value), &value)
}

/// The About record (§2.6), inline in a PUT keyed by sha256("about").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AboutRecord {
    pub timestamp: u64,
    pub name: String,
}

impl AboutRecord {
    pub fn new(name: &str, timestamp: u64) -> ProtocolResult<Self> {
        let record = Self {
            timestamp,
            name: name.to_owned(),
        };
        validate_about_record(&ABOUT_KEY, &record.to_ipld())
    }

    pub fn to_ipld(&self) -> Ipld {
        Ipld::Map(BTreeMap::from([
            ("type".to_owned(), Ipld::String("about".to_owned())),
            ("v".to_owned(), Ipld::Integer(1)),
            ("timestamp".to_owned(), Ipld::Integer(self.timestamp.into())),
            ("name".to_owned(), Ipld::String(self.name.clone())),
        ]))
    }
}

pub fn validate_about_record(key: &str, value: &Ipld) -> ProtocolResult<AboutRecord> {
    let map = as_map(value)
        .filter(|map| str_field(map, "type") == Some("about"))
        .ok_or_else(|| invalid("an About record must be a map of type about"))?;
    assert_fields(map, &["type", "v", "timestamp", "name"], "an About record")?;
    if !map.get("v").is_some_and(|v| is_integer(v, 1)) {
        return Err(invalid("About record v must be 1"));
    }
    let timestamp = uint_field(map, "timestamp")
        .ok_or_else(|| invalid("About record timestamp must be unsigned integer milliseconds"))?;
    let name = str_field(map, "name")
        .filter(|name| !name.is_empty() && name.len() <= ABOUT_NAME_MAX_BYTES)
        .ok_or_else(|| invalid(format!("an About name must be 1 to {ABOUT_NAME_MAX_BYTES} UTF-8 bytes")))?;
    if key != ABOUT_KEY.as_str() {
        return Err(invalid("an About record's key is sha256(\"about\")"));
    }
    Ok(AboutRecord {
        timestamp,
        name: name.to_owned(),
    })
}

/// A listens-library payload (§2.7, §6.5): the bare listen object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListenPayload {
    pub track_id: String,
    pub address: String,
    pub timestamp: u64,
    /// Listens sharing one are one listen within a listens library.
    pub client_listen_id: Option<String>,
}

/// §2.7: a clientListenId outside `[A-Za-z0-9._:-]{1,128}` is treated as
/// absent, never rejected.
fn is_client_listen_id(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
}

impl ListenPayload {
    pub fn to_ipld(&self) -> Ipld {
        let mut map = BTreeMap::from([
            ("trackId".to_owned(), Ipld::String(self.track_id.clone())),
            ("address".to_owned(), Ipld::String(self.address.clone())),
            ("timestamp".to_owned(), Ipld::Integer(self.timestamp.into())),
        ]);
        if let Some(id) = &self.client_listen_id {
            map.insert("clientListenId".to_owned(), Ipld::String(id.clone()));
        }
        Ipld::Map(map)
    }
}

pub fn validate_listen_payload(value: &Ipld) -> ProtocolResult<ListenPayload> {
    let map = as_map(value).ok_or_else(|| ProtocolError::operation("a listen payload must be a map"))?;
    if map.contains_key("op") {
        return Err(ProtocolError::operation(
            "a listens library accepts only listen writes, never PUT or DEL",
        ));
    }
    let track_id = str_field(map, "trackId")
        .filter(|id| !id.is_empty())
        .ok_or_else(|| ProtocolError::operation("a listen write requires trackId"))?;
    let address =
        str_field(map, "address").ok_or_else(|| ProtocolError::operation("a listen write requires address"))?;
    let timestamp = map
        .get("timestamp")
        .and_then(as_uint)
        .ok_or_else(|| ProtocolError::operation("a listen timestamp must be unsigned integer milliseconds"))?;
    let client_listen_id = str_field(map, "clientListenId")
        .filter(|id| is_client_listen_id(id))
        .map(str::to_owned);
    Ok(ListenPayload {
        track_id: track_id.to_owned(),
        address: address.to_owned(),
        timestamp,
        client_listen_id,
    })
}
