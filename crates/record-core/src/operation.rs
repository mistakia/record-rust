//! PUT and DEL operations (§2.8) and per-library-type payload validation:
//! track envelopes and label, About and access records in a recordstore
//! (§2.8.1, §3.5.5), label and About records in a labels library (§4.9),
//! listen writes in a listens library (§2.7), and records in an identity
//! library (§4.8.2).

use crate::access_control::LibraryType;
use crate::capability::{validate_access_record, AccessRecordType};
use crate::error::{ProtocolError, ProtocolResult};
use crate::identity_record::{validate_identity_operation, IdentityOperation, IdentityPayload};
use crate::records::{
    label_state_key, validate_about_record, validate_envelope, validate_labels_record, validate_listen_payload,
    AboutRecord, Envelope, LabelsRecord, ListenPayload,
};
use crate::value::{as_map, is_integer, is_track_id, str_field, uint_field, IpldMap};
use ipld_core::ipld::Ipld;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Put,
    Del,
}

/// A validated entry payload. `capability_id` names the capability a write
/// is made under (§2.8.1); it is carried only when it is a string.
#[derive(Clone, Debug, PartialEq)]
pub enum Operation {
    /// A track envelope PUT.
    Track {
        key: String,
        envelope: Envelope,
        capability_id: Option<String>,
    },
    /// A track tombstone: no other record is ever deleted (§2.8.2).
    TrackDel {
        key: String,
        timestamp: u64,
        capability_id: Option<String>,
    },
    Labels {
        key: String,
        record: LabelsRecord,
        capability_id: Option<String>,
    },
    About {
        key: String,
        record: AboutRecord,
        capability_id: Option<String>,
    },
    /// A capability or revocation record, kept as received (§3.5.5,
    /// §3.5.10): its fields are read through the capability shape checks.
    Access {
        key: String,
        record_type: AccessRecordType,
        value: IpldMap,
        capability_id: Option<String>,
    },
    /// A write-list operation of a record type this version does not
    /// define, or a version 1 Log or About entry: merged, with no state
    /// effect (§2.8.4, §4.4.1, §4.8.2).
    Opaque {
        op: Op,
        key: String,
        capability_id: Option<String>,
    },
    Identity(IdentityOperation),
    Listen(ListenPayload),
}

impl Operation {
    /// The capability the write cites.
    pub fn capability_id(&self) -> Option<&str> {
        match self {
            Self::Track { capability_id, .. }
            | Self::TrackDel { capability_id, .. }
            | Self::Labels { capability_id, .. }
            | Self::About { capability_id, .. }
            | Self::Access { capability_id, .. }
            | Self::Opaque { capability_id, .. } => capability_id.as_deref(),
            Self::Identity(_) | Self::Listen(_) => None,
        }
    }

    pub fn op(&self) -> Option<Op> {
        Some(match self {
            Self::Track { .. } | Self::Labels { .. } | Self::About { .. } | Self::Access { .. } => Op::Put,
            Self::TrackDel { .. } => Op::Del,
            Self::Opaque { op, .. } => *op,
            Self::Identity(IdentityOperation::Put { .. }) => Op::Put,
            Self::Identity(IdentityOperation::Del { .. }) => Op::Del,
            Self::Listen(_) => return None,
        })
    }

    /// The slots current-state resolution keys the entry under: one for a
    /// track, About or identity record, one per pair for a label record, and
    /// none for an entry with no state of its own (§2.5, §4.4.2, §4.8.2).
    pub fn state_keys(&self) -> Vec<String> {
        match self {
            Self::Track { key, .. } | Self::TrackDel { key, .. } | Self::About { key, .. } => vec![key.clone()],
            Self::Labels { record, .. } => record.pairs().map(label_state_key).collect(),
            Self::Identity(operation) => vec![format!("{}:{}", operation.record_type().as_str(), operation.key())],
            Self::Access { .. } | Self::Opaque { .. } | Self::Listen(_) => Vec::new(),
        }
    }

    pub fn access_record(&self, wanted: AccessRecordType) -> Option<&IpldMap> {
        match self {
            Self::Access { record_type, value, .. } if *record_type == wanted => Some(value),
            _ => None,
        }
    }
}

/// The payload of a PUT carrying `value` under `key`, citing a capability.
pub fn put_payload(key: &str, value: Ipld, capability_id: Option<&str>) -> Ipld {
    let mut map = BTreeMap::from([
        ("op".to_owned(), Ipld::String("PUT".to_owned())),
        ("key".to_owned(), Ipld::String(key.to_owned())),
        ("value".to_owned(), value),
    ]);
    if let Some(capability_id) = capability_id {
        map.insert("capability_id".to_owned(), Ipld::String(capability_id.to_owned()));
    }
    Ipld::Map(map)
}

/// A track tombstone: exactly {type: "track", timestamp} (§2.8.2).
pub fn track_del_payload(key: &str, timestamp: u64, capability_id: Option<&str>) -> Ipld {
    let mut map = BTreeMap::from([
        ("op".to_owned(), Ipld::String("DEL".to_owned())),
        ("key".to_owned(), Ipld::String(key.to_owned())),
        (
            "value".to_owned(),
            Ipld::Map(BTreeMap::from([
                ("type".to_owned(), Ipld::String("track".to_owned())),
                ("timestamp".to_owned(), Ipld::Integer(timestamp.into())),
            ])),
        ),
    ]);
    if let Some(capability_id) = capability_id {
        map.insert("capability_id".to_owned(), Ipld::String(capability_id.to_owned()));
    }
    Ipld::Map(map)
}

/// §2.8.4: the Log and About envelopes version 1 wrote, `{id, timestamp, v,
/// type, content}`, with unknown extras allowed as on any envelope.
fn is_v1_envelope(value: &IpldMap) -> bool {
    matches!(str_field(value, "type"), Some("log" | "about"))
        && str_field(value, "id").is_some()
        && str_field(value, "content").is_some()
        && value.get("v").is_some_and(|v| is_integer(v, 1))
        && uint_field(value, "timestamp").is_some()
}

fn validate_record_put(
    key: &str,
    value: &Ipld,
    map: &IpldMap,
    library_type: LibraryType,
    write_list_signer: bool,
    capability_id: Option<String>,
) -> ProtocolResult<Operation> {
    let key_owned = key.to_owned();
    let record_type = map.get("type");
    let type_text = str_field(map, "type");
    let opaque = |capability_id| Operation::Opaque {
        op: Op::Put,
        key: key.to_owned(),
        capability_id,
    };
    // A version 1 Log or About envelope from a write-list signer merges with
    // no effect, so the history after it still merges (§2.8.4). From anyone
    // else it is a malformed About record, or an undefined type no action
    // authorises.
    if library_type == LibraryType::Recordstore && write_list_signer && is_v1_envelope(map) {
        return Ok(opaque(capability_id));
    }
    let admitted: &[&str] = match library_type {
        LibraryType::Recordstore => &["track", "labels", "about", "capability", "revocation"],
        _ => &["labels", "about"],
    };
    let is_admitted = type_text.is_some_and(|text| admitted.contains(&text));
    // A recordstore merges a PUT of a type this version does not define with
    // no effect, but only from a write-list signer, which authorisation
    // checks (§4.4.1). A labels library admits its two record types and
    // nothing else.
    if library_type == LibraryType::Recordstore && !is_admitted {
        if type_text.is_none() {
            return Err(ProtocolError::shape("a PUT value must carry a string type"));
        }
        return Ok(opaque(capability_id));
    }
    if !is_admitted {
        let shown = record_type.map_or_else(|| "undefined".to_owned(), |value| format!("{value:?}"));
        return Err(ProtocolError::operation(format!(
            "a {} library does not admit a {shown} PUT",
            library_type.as_str()
        )));
    }
    Ok(match type_text.unwrap_or_default() {
        "labels" => Operation::Labels {
            record: validate_labels_record(key, value)?,
            key: key_owned,
            capability_id,
        },
        "about" => Operation::About {
            record: validate_about_record(key, value)?,
            key: key_owned,
            capability_id,
        },
        "capability" | "revocation" => {
            let record_type = validate_access_record(key, map)?;
            Operation::Access {
                key: key_owned,
                record_type,
                value: map.clone(),
                capability_id,
            }
        }
        _ => {
            let envelope = validate_envelope(value)?;
            if key != envelope.id {
                return Err(ProtocolError::operation("PUT key must equal the envelope id"));
            }
            Operation::Track {
                key: key_owned,
                envelope,
                capability_id,
            }
        }
    })
}

/// Exactly {type: "track", timestamp}: labels are unset, never deleted, an
/// About record is never deleted, and no content CID rides on a DEL (§2.8.2).
fn validate_del_value(value: Option<&Ipld>) -> ProtocolResult<u64> {
    let map = value
        .and_then(as_map)
        .ok_or_else(|| ProtocolError::operation("DEL value must be a map"))?;
    if !(map.len() == 2 && map.contains_key("type") && map.contains_key("timestamp")) {
        return Err(ProtocolError::operation(
            "DEL value carries exactly type and timestamp, and no content CID",
        ));
    }
    if str_field(map, "type") != Some("track") {
        return Err(ProtocolError::operation(
            "DEL value.type must be track; labels are unset and About records are never deleted",
        ));
    }
    uint_field(map, "timestamp")
        .ok_or_else(|| ProtocolError::operation("DEL timestamp must be unsigned integer milliseconds"))
}

fn validate_record_operation(
    payload: &Ipld,
    library_type: LibraryType,
    write_list_signer: bool,
) -> ProtocolResult<Operation> {
    let map = as_map(payload).ok_or_else(|| ProtocolError::operation("an operation must be a map"))?;
    let key = str_field(map, "key").ok_or_else(|| ProtocolError::operation("operation key must be a string"))?;
    // Capabilities exist only in a recordstore (§3.5.5).
    if library_type == LibraryType::Labels && map.contains_key("capability_id") {
        return Err(ProtocolError::operation(
            "a labels library entry never carries capability_id",
        ));
    }
    let capability_id = str_field(map, "capability_id").map(str::to_owned);
    let value = map.get("value");
    match str_field(map, "op") {
        Some("PUT") => {
            let value = value.ok_or_else(|| ProtocolError::shape("a PUT value must be a map"))?;
            let value_map = as_map(value).ok_or_else(|| ProtocolError::shape("a PUT value must be a map"))?;
            validate_record_put(key, value, value_map, library_type, write_list_signer, capability_id)
        }
        Some("DEL") => {
            if library_type == LibraryType::Labels {
                return Err(ProtocolError::operation("a labels library admits no DEL"));
            }
            // A version 1 Log DEL from a write-list signer merges with no
            // effect (§2.8.4).
            let is_log = value
                .and_then(as_map)
                .is_some_and(|value| str_field(value, "type") == Some("log"));
            if write_list_signer && is_log {
                return Ok(Operation::Opaque {
                    op: Op::Del,
                    key: key.to_owned(),
                    capability_id: None,
                });
            }
            // The key is the id of the track it tombstones (§2.2, §2.8.2).
            if !is_track_id(key) {
                return Err(ProtocolError::operation(
                    "a DEL key is a track id, 64 lowercase hex chars",
                ));
            }
            Ok(Operation::TrackDel {
                key: key.to_owned(),
                timestamp: validate_del_value(value)?,
                capability_id,
            })
        }
        _ => Err(ProtocolError::operation("unknown operation")),
    }
}

/// The operation check of append verification (§2.8.2, §3.5.4, §4.5).
/// `write_list_signer` admits the §2.8.4 version 1 entries, which only a
/// write-list key's entry may carry; a local write never does.
pub fn validate_operation(
    payload: &Ipld,
    library_type: LibraryType,
    write_list_signer: bool,
) -> ProtocolResult<Operation> {
    match library_type {
        LibraryType::Identity => Ok(match validate_identity_operation(payload)? {
            IdentityPayload::Defined(operation) => Operation::Identity(operation),
            IdentityPayload::Opaque => {
                let map = as_map(payload).expect("an identity payload is a map");
                Operation::Opaque {
                    op: if str_field(map, "op") == Some("DEL") {
                        Op::Del
                    } else {
                        Op::Put
                    },
                    key: str_field(map, "key").unwrap_or_default().to_owned(),
                    capability_id: None,
                }
            }
        }),
        LibraryType::Recordstore | LibraryType::Labels => {
            validate_record_operation(payload, library_type, write_list_signer)
        }
        LibraryType::Listens => {
            if as_map(payload).is_some_and(|map| map.contains_key("capability_id")) {
                return Err(ProtocolError::operation(
                    "a listens library entry never carries capability_id",
                ));
            }
            Ok(Operation::Listen(validate_listen_payload(payload)?))
        }
    }
}
