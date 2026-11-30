//! Identity-library records (§4.8.1, §4.8.2): library, link, pin and
//! profile, inline in a PUT or DEL with no envelope. A record of a defined
//! type that breaks its shape rejects the entry; a record type this version
//! does not define merges with no state effect. A profile is the exception to
//! the field rule: undefined fields are dropped, and a later version of it is
//! an unknown record, so the profile can grow without stalling replication.

use crate::access_control::is_library_address;
use crate::content_id::{canonical_cid, is_canonical_cid, sha256_hex};
use crate::error::{ProtocolError, ProtocolResult};
use crate::value::{as_map, as_safe_integer, has_extra_fields, is_integer, str_field, uint_field, IpldMap};
use ipld_core::ipld::Ipld;
use std::collections::BTreeMap;
use std::sync::LazyLock;

pub const ALIAS_MAX_BYTES: usize = 128;
pub const PROFILE_NAME_MAX_BYTES: usize = 128;
pub const PROFILE_BIO_MAX_BYTES: usize = 1024;

/// The one profile key, sha256("profile") (§4.8.2).
pub static PROFILE_KEY: LazyLock<String> = LazyLock::new(|| sha256_hex(b"profile"));

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IdentityRecordType {
    Library,
    Link,
    Pin,
    Profile,
}

impl IdentityRecordType {
    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "library" => Self::Library,
            "link" => Self::Link,
            "pin" => Self::Pin,
            "profile" => Self::Profile,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Library => "library",
            Self::Link => "link",
            Self::Pin => "pin",
            Self::Profile => "profile",
        }
    }
}

/// The identity's profile (§4.8.2): every field optional, avatar a
/// canonical CID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileRecord {
    pub timestamp: u64,
    pub name: Option<String>,
    pub bio: Option<String>,
    pub avatar: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityRecord {
    Library {
        timestamp: u64,
        address: String,
    },
    Link {
        timestamp: u64,
        address: String,
        alias: Option<String>,
    },
    Pin {
        timestamp: u64,
        cid: String,
    },
    Profile(ProfileRecord),
}

impl IdentityRecord {
    pub fn record_type(&self) -> IdentityRecordType {
        match self {
            Self::Library { .. } => IdentityRecordType::Library,
            Self::Link { .. } => IdentityRecordType::Link,
            Self::Pin { .. } => IdentityRecordType::Pin,
            Self::Profile(_) => IdentityRecordType::Profile,
        }
    }

    pub fn timestamp(&self) -> u64 {
        match self {
            Self::Library { timestamp, .. } | Self::Link { timestamp, .. } | Self::Pin { timestamp, .. } => *timestamp,
            Self::Profile(profile) => profile.timestamp,
        }
    }

    /// The key column of §4.8.2: sha256 of the address, of the canonical
    /// cid, or of "profile".
    pub fn key(&self) -> String {
        match self {
            Self::Library { address, .. } | Self::Link { address, .. } => sha256_hex(address.as_bytes()),
            Self::Pin { cid, .. } => sha256_hex(cid.as_bytes()),
            Self::Profile(_) => PROFILE_KEY.clone(),
        }
    }

    pub fn to_ipld(&self) -> Ipld {
        let mut map = BTreeMap::from([
            ("type".to_owned(), Ipld::String(self.record_type().as_str().to_owned())),
            ("v".to_owned(), Ipld::Integer(1)),
            ("timestamp".to_owned(), Ipld::Integer(self.timestamp().into())),
        ]);
        let mut put = |field: &str, value: &Option<String>| {
            if let Some(value) = value {
                map.insert(field.to_owned(), Ipld::String(value.clone()));
            }
        };
        match self {
            Self::Library { address, .. } => put("address", &Some(address.clone())),
            Self::Link { address, alias, .. } => {
                put("address", &Some(address.clone()));
                put("alias", alias);
            }
            Self::Pin { cid, .. } => put("cid", &Some(cid.clone())),
            Self::Profile(profile) => {
                put("name", &profile.name);
                put("bio", &profile.bio);
                put("avatar", &profile.avatar);
            }
        }
        Ipld::Map(map)
    }
}

/// An identity-library operation (§4.8.2). A profile is never deleted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityOperation {
    Put {
        key: String,
        record: IdentityRecord,
    },
    Del {
        key: String,
        record_type: IdentityRecordType,
        timestamp: u64,
    },
}

impl IdentityOperation {
    pub fn put(record: IdentityRecord) -> Self {
        Self::Put {
            key: record.key(),
            record,
        }
    }

    pub fn key(&self) -> &str {
        match self {
            Self::Put { key, .. } | Self::Del { key, .. } => key,
        }
    }

    pub fn record_type(&self) -> IdentityRecordType {
        match self {
            Self::Put { record, .. } => record.record_type(),
            Self::Del { record_type, .. } => *record_type,
        }
    }

    pub fn to_payload(&self) -> Ipld {
        let (op, key, value) = match self {
            Self::Put { key, record } => ("PUT", key, record.to_ipld()),
            Self::Del {
                key,
                record_type,
                timestamp,
            } => (
                "DEL",
                key,
                Ipld::Map(BTreeMap::from([
                    ("type".to_owned(), Ipld::String(record_type.as_str().to_owned())),
                    ("timestamp".to_owned(), Ipld::Integer((*timestamp).into())),
                ])),
            ),
        };
        Ipld::Map(BTreeMap::from([
            ("op".to_owned(), Ipld::String(op.to_owned())),
            ("key".to_owned(), Ipld::String(key.clone())),
            ("value".to_owned(), value),
        ]))
    }
}

fn invalid(message: impl Into<String>) -> ProtocolError {
    ProtocolError::shape(message)
}

fn bounded_string(map: &IpldMap, field: &str, min: usize, max: usize) -> Option<Result<String, ()>> {
    let value = map.get(field)?;
    Some(match value {
        Ipld::String(text) if (min..=max).contains(&text.len()) => Ok(text.clone()),
        _ => Err(()),
    })
}

/// A version 1 profile keeps the fields §4.8.2 defines and drops the rest.
fn validate_profile(map: &IpldMap) -> ProtocolResult<ProfileRecord> {
    let timestamp = uint_field(map, "timestamp")
        .ok_or_else(|| invalid("a profile record timestamp is unsigned integer milliseconds"))?;
    let name = bounded_string(map, "name", 1, PROFILE_NAME_MAX_BYTES)
        .transpose()
        .map_err(|_| invalid(format!("a profile name is 1 to {PROFILE_NAME_MAX_BYTES} UTF-8 bytes")))?;
    let bio = bounded_string(map, "bio", 0, PROFILE_BIO_MAX_BYTES)
        .transpose()
        .map_err(|_| invalid(format!("a profile bio is at most {PROFILE_BIO_MAX_BYTES} UTF-8 bytes")))?;
    let avatar = match map.get("avatar") {
        None => None,
        Some(Ipld::String(avatar)) if is_canonical_cid(avatar) => Some(avatar.clone()),
        Some(_) => {
            return Err(invalid(
                "a profile avatar is an image CID, CIDv1 in base32, never a URL",
            ))
        }
    };
    Ok(ProfileRecord {
        timestamp,
        name,
        bio,
        avatar,
    })
}

/// A profile whose v is a later version is an unknown record (§4.8.2).
fn is_later_profile(map: &IpldMap) -> bool {
    str_field(map, "type") == Some("profile") && map.get("v").and_then(as_safe_integer).is_some_and(|v| v > 1)
}

fn validate_record(record_type: IdentityRecordType, map: &IpldMap) -> ProtocolResult<IdentityRecord> {
    if record_type == IdentityRecordType::Profile {
        if !map.get("v").is_some_and(|v| is_integer(v, 1)) {
            return Err(invalid("a profile record has an integer v of 1 or more"));
        }
        return Ok(IdentityRecord::Profile(validate_profile(map)?));
    }
    let (required, optional): (&[&str], &[&str]) = match record_type {
        IdentityRecordType::Library => (&["type", "v", "timestamp", "address"], &[]),
        IdentityRecordType::Link => (&["type", "v", "timestamp", "address"], &["alias"]),
        _ => (&["type", "v", "timestamp", "cid"], &[]),
    };
    let allowed: Vec<&str> = required.iter().chain(optional).copied().collect();
    if !required.iter().all(|field| map.contains_key(*field)) || has_extra_fields(map, &allowed) {
        return Err(invalid(format!(
            "a {} record has the fields {}",
            record_type.as_str(),
            allowed.join(", ")
        )));
    }
    if !map.get("v").is_some_and(|v| is_integer(v, 1)) {
        return Err(invalid(format!("a {} record has v 1", record_type.as_str())));
    }
    let timestamp = uint_field(map, "timestamp").ok_or_else(|| {
        invalid(format!(
            "a {} record timestamp is unsigned integer milliseconds",
            record_type.as_str()
        ))
    })?;
    if record_type == IdentityRecordType::Pin {
        let cid = str_field(map, "cid").ok_or_else(|| invalid("a pin cid is a CIDv1 in base32"))?;
        if canonical_cid(cid)? != cid {
            return Err(invalid("a pin cid is a CIDv1 in base32"));
        }
        return Ok(IdentityRecord::Pin {
            timestamp,
            cid: cid.to_owned(),
        });
    }
    let address = str_field(map, "address")
        .filter(|address| is_library_address(address))
        .ok_or_else(|| {
            invalid(format!(
                "a {} record address is a library address",
                record_type.as_str()
            ))
        })?
        .to_owned();
    if record_type == IdentityRecordType::Library {
        return Ok(IdentityRecord::Library { timestamp, address });
    }
    let alias = match map.get("alias") {
        None => None,
        Some(Ipld::String(alias)) if alias.len() <= ALIAS_MAX_BYTES => Some(alias.clone()),
        Some(_) => {
            return Err(invalid(format!(
                "a link alias is a string of at most {ALIAS_MAX_BYTES} UTF-8 bytes"
            )))
        }
    };
    Ok(IdentityRecord::Link {
        timestamp,
        address,
        alias,
    })
}

/// What an identity-library payload is: a defined operation, or one this
/// version does not define, which merges with no state effect.
pub enum IdentityPayload {
    Defined(IdentityOperation),
    Opaque,
}

/// The operation check for an identity library (§4.8.1, §4.8.2).
pub fn validate_identity_operation(payload: &Ipld) -> ProtocolResult<IdentityPayload> {
    let map = as_map(payload).ok_or_else(|| ProtocolError::operation("an operation must be a map"))?;
    if map.contains_key("capability_id") {
        return Err(ProtocolError::operation(
            "an identity library entry never carries capability_id",
        ));
    }
    let key = str_field(map, "key").ok_or_else(|| ProtocolError::operation("operation key must be a string"))?;
    let value = map
        .get("value")
        .and_then(as_map)
        .filter(|value| str_field(value, "type").is_some())
        .ok_or_else(|| invalid("an identity library record is a map with a type"))?;
    let record_type = str_field(value, "type").and_then(IdentityRecordType::parse);
    match str_field(map, "op") {
        Some("PUT") => {
            let Some(record_type) = record_type.filter(|_| !is_later_profile(value)) else {
                return Ok(IdentityPayload::Opaque);
            };
            let record = validate_record(record_type, value)?;
            if key != record.key() {
                return Err(invalid(format!(
                    "a {} record key is derived as §4.8.2 states",
                    record_type.as_str()
                )));
            }
            Ok(IdentityPayload::Defined(IdentityOperation::Put {
                key: key.to_owned(),
                record,
            }))
        }
        Some("DEL") => {
            if value.len() != 2 || !value.contains_key("timestamp") {
                return Err(invalid("a DEL value is exactly {type, timestamp}"));
            }
            let timestamp = uint_field(value, "timestamp")
                .ok_or_else(|| invalid("a DEL timestamp is unsigned integer milliseconds"))?;
            let Some(record_type) = record_type else {
                return Ok(IdentityPayload::Opaque);
            };
            if record_type == IdentityRecordType::Profile {
                return Err(invalid("a profile is never deleted"));
            }
            Ok(IdentityPayload::Defined(IdentityOperation::Del {
                key: key.to_owned(),
                record_type,
                timestamp,
            }))
        }
        _ => Err(ProtocolError::operation("unknown operation")),
    }
}
