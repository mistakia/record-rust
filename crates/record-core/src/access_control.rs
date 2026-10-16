//! Access-control chain (§3.5.1) and library addresses (§3.6): a write list,
//! a static wrapper pointing at it, and a manifest pointing at the wrapper.
//! The address is `/record/<manifest content ID>/<name>`.

use crate::content_id::content_id;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

pub const STATIC_ACCESS_CONTROLLER: &str = "static";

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

#[derive(Clone, Debug, PartialEq)]
pub struct AccessControlChain {
    pub write_list: WriteList,
    pub wrapper: AccessControllerWrapper,
    pub manifest: Manifest,
    pub write_list_cid: String,
    pub wrapper_cid: String,
    pub manifest_cid: String,
    pub address: String,
}

/// Derive the chain and address for a single-key library (§3.6.1).
pub fn derive_library(
    public_key_hex: &str,
    library_type: &str,
    discriminator: &str,
) -> Result<AccessControlChain> {
    let write_list = WriteList {
        write: vec![public_key_hex.to_owned()],
    };
    let write_list_cid = content_id(&write_list)?;
    let wrapper = AccessControllerWrapper {
        params: AccessControllerParams {
            address: write_list_cid.clone(),
        },
        controller_type: STATIC_ACCESS_CONTROLLER.to_owned(),
    };
    let wrapper_cid = content_id(&wrapper)?;
    let manifest = Manifest {
        name: discriminator.to_owned(),
        library_type: library_type.to_owned(),
        access_controller: wrapper_cid.clone(),
    };
    let manifest_cid = content_id(&manifest)?;
    let address = format!("/record/{manifest_cid}/{discriminator}");
    Ok(AccessControlChain {
        write_list,
        wrapper,
        manifest,
        write_list_cid,
        wrapper_cid,
        manifest_cid,
        address,
    })
}

/// Split a library address into its manifest content ID and name.
pub fn parse_library_address(address: &str) -> Result<(String, String)> {
    let Some(rest) = address.strip_prefix("/record/") else {
        bail!("library address {address} does not start with /record/");
    };
    let Some((manifest_cid, name)) = rest.split_once('/') else {
        bail!("library address {address} has no name");
    };
    if manifest_cid.is_empty() || name.is_empty() {
        bail!("library address {address} is incomplete");
    }
    Ok((manifest_cid.to_owned(), name.to_owned()))
}
