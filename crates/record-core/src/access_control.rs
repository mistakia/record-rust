//! Access-control chain (§3.5.1) and library addresses (§3.6, §3.7): a write
//! list, a static wrapper pointing at it, and a manifest pointing at the
//! wrapper. The address is `/record/<manifest content ID>/<name>`. Loading
//! accepts any CID in the manifest slot; creation always writes a §2.1 one.

use crate::content_id::{content_id_of_bytes, is_cid_string};
use crate::dag_cbor::{decode_ipld, encode};
use crate::error::{ErrorCode, ProtocolError, ProtocolResult};
use crate::signing::is_compressed_public_key_hex;
use crate::value::{as_list, as_map, as_str, has_exact_fields, str_field};
use serde::{Deserialize, Serialize};

pub const STATIC_ACCESS_CONTROLLER: &str = "static";
pub const IDENTITY_LIBRARY_NAME: &str = "identity";
pub const DISCRIMINATOR_MAX_LENGTH: usize = 64;
const ADDRESS_PREFIX: &str = "/record/";

/// Library types (§3.5.1, §4.8, §4.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LibraryType {
    Recordstore,
    Labels,
    Listens,
    Identity,
}

impl LibraryType {
    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "recordstore" => Self::Recordstore,
            "labels" => Self::Labels,
            "listens" => Self::Listens,
            "identity" => Self::Identity,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Recordstore => "recordstore",
            Self::Labels => "labels",
            Self::Listens => "listens",
            Self::Identity => "identity",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WriteList {
    pub write: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AccessControllerParams {
    pub address: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AccessControllerWrapper {
    pub params: AccessControllerParams,
    #[serde(rename = "type")]
    pub controller_type: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Manifest {
    pub name: String,
    #[serde(rename = "type")]
    pub library_type: String,
    #[serde(rename = "accessController")]
    pub access_controller: String,
}

/// One chain object: its content ID and canonical bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainObject {
    pub cid: String,
    pub bytes: Vec<u8>,
}

impl ChainObject {
    fn of<T: Serialize>(value: &T) -> Self {
        let bytes = encode(value).expect("a chain object encodes");
        Self {
            cid: content_id_of_bytes(&bytes),
            bytes,
        }
    }
}

/// The three chain objects of a static-AC library, and its address.
#[derive(Clone, Debug, PartialEq)]
pub struct AccessControlChain {
    pub write_list: WriteList,
    pub wrapper: AccessControllerWrapper,
    pub manifest: Manifest,
    pub write_list_object: ChainObject,
    pub wrapper_object: ChainObject,
    pub manifest_object: ChainObject,
    pub address: String,
}

impl AccessControlChain {
    pub fn objects(&self) -> [&ChainObject; 3] {
        [&self.write_list_object, &self.wrapper_object, &self.manifest_object]
    }
}

/// §3.7: a library name is `[0-9a-zA-Z-]*`.
pub fn validate_library_name(name: &str) -> ProtocolResult<&str> {
    if !name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-') {
        return Err(ProtocolError::new(
            ErrorCode::InvalidLibraryName,
            format!("library name must match [0-9a-zA-Z-]*: {name}"),
        ));
    }
    Ok(name)
}

/// A discriminator for a library being created: the §3.7 charset, 1 to 64
/// long.
pub fn validate_discriminator(name: &str) -> ProtocolResult<&str> {
    validate_library_name(name)?;
    if name.is_empty() || name.len() > DISCRIMINATOR_MAX_LENGTH {
        return Err(ProtocolError::new(
            ErrorCode::InvalidLibraryName,
            format!("a discriminator is 1 to {DISCRIMINATOR_MAX_LENGTH} characters: {name}"),
        ));
    }
    Ok(name)
}

/// Build the chain of a static-AC library (§3.5.1). Keys are refused unless
/// compressed (§3.1).
pub fn build_ac_chain(
    name: &str,
    library_type: LibraryType,
    write_keys: &[String],
) -> ProtocolResult<AccessControlChain> {
    validate_library_name(name)?;
    if let Some(key) = write_keys.iter().find(|key| !is_compressed_public_key_hex(key)) {
        return Err(ProtocolError::new(
            ErrorCode::InvalidPublicKey,
            format!("not a compressed secp256k1 pubkey hex: {key}"),
        ));
    }
    Ok(chain_of(name, library_type.as_str(), write_keys))
}

fn chain_of(name: &str, library_type: &str, write_keys: &[String]) -> AccessControlChain {
    let write_list = WriteList {
        write: write_keys.to_vec(),
    };
    let write_list_object = ChainObject::of(&write_list);
    let wrapper = AccessControllerWrapper {
        params: AccessControllerParams {
            address: write_list_object.cid.clone(),
        },
        controller_type: STATIC_ACCESS_CONTROLLER.to_owned(),
    };
    let wrapper_object = ChainObject::of(&wrapper);
    let manifest = Manifest {
        name: name.to_owned(),
        library_type: library_type.to_owned(),
        access_controller: wrapper_object.cid.clone(),
    };
    let manifest_object = ChainObject::of(&manifest);
    let address = format!("{ADDRESS_PREFIX}{}/{name}", manifest_object.cid);
    AccessControlChain {
        write_list,
        wrapper,
        manifest,
        write_list_object,
        wrapper_object,
        manifest_object,
        address,
    }
}

/// The chain objects exactly as given, any key encoding included: what a
/// malformed or foreign chain looks like to a receiver.
pub fn build_raw_ac_chain(name: &str, library_type: &str, write_keys: &[String]) -> AccessControlChain {
    chain_of(name, library_type, write_keys)
}

/// §3.6.1: a single-key library's address follows from the key, the type
/// and the discriminator alone.
pub fn derive_library(
    public_key_hex: &str,
    library_type: LibraryType,
    discriminator: &str,
) -> ProtocolResult<AccessControlChain> {
    build_ac_chain(discriminator, library_type, &[public_key_hex.to_owned()])
}

/// §3.6.2: the identity library's address follows from the key alone.
pub fn identity_library_address(public_key_hex: &str) -> ProtocolResult<String> {
    Ok(derive_library(public_key_hex, LibraryType::Identity, IDENTITY_LIBRARY_NAME)?.address)
}

/// A parsed library address. Addresses are opaque strings for transport and
/// comparison; parsing exists to reach the manifest CID and name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LibraryAddress {
    pub manifest_cid: String,
    pub name: String,
}

pub fn parse_library_address(address: &str) -> ProtocolResult<LibraryAddress> {
    let refuse = |why: &str| ProtocolError::new(ErrorCode::InvalidLibraryAddress, format!("{why}: {address}"));
    let (manifest_cid, name) = address
        .strip_prefix(ADDRESS_PREFIX)
        .and_then(|rest| rest.split_once('/'))
        .ok_or_else(|| refuse("not a /record/<manifest-cid>/<name> address"))?;
    if !is_cid_string(manifest_cid) {
        return Err(refuse("address manifest is not a CID"));
    }
    if name.contains('/') {
        return Err(refuse("address name contains a separator"));
    }
    Ok(LibraryAddress {
        manifest_cid: manifest_cid.to_owned(),
        name: name.to_owned(),
    })
}

pub fn is_library_address(address: &str) -> bool {
    parse_library_address(address).is_ok()
}

/// The content IDs of a resolved chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcChainCids {
    pub manifest: String,
    pub wrapper: String,
    pub write_list: String,
}

/// A verified AC chain. Constructible only by resolution, and an oplog takes
/// nothing else, so no library proceeds without one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedAcChain {
    address: String,
    name: String,
    library_type: LibraryType,
    write_list: Vec<String>,
    cids: AcChainCids,
}

impl ResolvedAcChain {
    pub fn address(&self) -> &str {
        &self.address
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn library_type(&self) -> LibraryType {
        self.library_type
    }

    pub fn write_list(&self) -> &[String] {
        &self.write_list
    }

    pub fn cids(&self) -> &AcChainCids {
        &self.cids
    }

    pub fn is_writer(&self, key: &str) -> bool {
        self.write_list.iter().any(|writer| writer == key)
    }
}

fn reject(message: impl Into<String>) -> ProtocolError {
    ProtocolError::new(ErrorCode::LibraryRejected, message)
}

fn decode_object(bytes: Option<Vec<u8>>, cid: &str, label: &str) -> ProtocolResult<ipld_core::ipld::Ipld> {
    let bytes = bytes.ok_or_else(|| {
        ProtocolError::new(
            ErrorCode::LibraryUnopenable,
            format!("{label} {cid} could not be fetched"),
        )
    })?;
    decode_ipld(&bytes).map_err(|_| reject(format!("{label} {cid} does not decode as canonical dag-cbor")))
}

/// Resolve a library's AC chain from its address (§3.5.1 procedure,
/// §3.5.2). `get` returns the block a content ID names, or none when it
/// cannot be fetched; a node fetching over the network fetches the three
/// blocks first, the manifest's CID from the address and each next from the
/// object before it.
pub fn resolve_ac_chain(
    library_address: &str,
    mut get: impl FnMut(&str) -> Option<Vec<u8>>,
) -> ProtocolResult<ResolvedAcChain> {
    let LibraryAddress { manifest_cid, name } = parse_library_address(library_address)?;

    let manifest = decode_object(get(&manifest_cid), &manifest_cid, "manifest")?;
    let manifest = as_map(&manifest)
        .filter(|map| has_exact_fields(map, &["name", "type", "accessController"]))
        .ok_or_else(|| reject("manifest does not match {name, type, accessController}"))?;
    let (Some(manifest_name), Some(library_type), Some(wrapper_cid)) = (
        str_field(manifest, "name"),
        str_field(manifest, "type").and_then(LibraryType::parse),
        str_field(manifest, "accessController"),
    ) else {
        return Err(reject("manifest does not match {name, type, accessController}"));
    };
    if manifest_name != name {
        return Err(reject(format!(
            "manifest name {manifest_name} differs from address name {name}"
        )));
    }

    let wrapper = decode_object(get(wrapper_cid), wrapper_cid, "AC wrapper")?;
    let wrapper = as_map(&wrapper)
        .filter(|map| has_exact_fields(map, &["params", "type"]))
        .ok_or_else(|| reject("AC wrapper does not match {params: {address}, type}"))?;
    let params = wrapper
        .get("params")
        .and_then(as_map)
        .filter(|params| has_exact_fields(params, &["address"]));
    let (Some(controller_type), Some(write_list_cid)) = (
        str_field(wrapper, "type"),
        params.and_then(|params| str_field(params, "address")),
    ) else {
        return Err(reject("AC wrapper does not match {params: {address}, type}"));
    };
    // Only "static" exists; anything else refuses open, replicate and append.
    if controller_type != STATIC_ACCESS_CONTROLLER {
        return Err(ProtocolError::new(
            ErrorCode::UnsupportedAcType,
            format!("unrecognised AC type {controller_type}"),
        ));
    }

    let write_list = decode_object(get(write_list_cid), write_list_cid, "write-list")?;
    let keys = as_map(&write_list)
        .filter(|map| has_exact_fields(map, &["write"]))
        .and_then(|map| map.get("write"))
        .and_then(as_list)
        .ok_or_else(|| reject("write-list does not match {write: [...]}"))?;
    let write_list = keys
        .iter()
        .map(|key| {
            as_str(key)
                .filter(|key| is_compressed_public_key_hex(key))
                .map(str::to_owned)
                .ok_or_else(|| reject("a write-list element is not a compressed pubkey hex"))
        })
        .collect::<ProtocolResult<Vec<_>>>()?;

    Ok(ResolvedAcChain {
        address: library_address.to_owned(),
        name,
        library_type,
        write_list,
        cids: AcChainCids {
            manifest: manifest_cid,
            wrapper: wrapper_cid.to_owned(),
            write_list: write_list_cid.to_owned(),
        },
    })
}
