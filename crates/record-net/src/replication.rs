//! index_only replication of one library (§4.6.1): resolve the
//! access-control chain, take the heads from the node's heads exchange, and
//! walk the log through `next` and `refs`, fetching every signed entry and
//! each PUT envelope's payload block, but no audio, artwork or avatars.

use crate::session::Session;
use anyhow::{bail, Context, Result};
use libp2p::PeerId;
use record_core::access_control::{
    parse_library_address, AccessControllerWrapper, Manifest, WriteList,
};
use record_core::content_id::{cid_of_dag_cbor_bytes, parse_base58btc, to_base58btc};
use record_core::dag_cbor::decode_canonical;
use record_core::entry::SignedEntry;
use record_core::message::ReplicationMessage;
use record_core::signing::verify_entry;
use record_core::{Cid, Ipld};
use std::collections::{BTreeSet, HashSet};
use std::time::Duration;

/// Order of entries for one key (§4.4.2): clock time, then timestamp, then
/// the lower hash wins a tie.
type EntryOrder = (u64, u64, std::cmp::Reverse<String>);

/// Blocks requested from bitswap at once.
const FETCH_BATCH: usize = 128;

#[derive(Debug, Default)]
pub struct ReplicationReport {
    pub heads: Vec<String>,
    pub write_list: Vec<String>,
    pub entries_verified: usize,
    pub put_entries: usize,
    pub del_entries: usize,
    /// Distinct envelope payload blocks fetched.
    pub payloads_fetched: usize,
    pub signature_failures: usize,
    /// Entries signed by a key outside the write list: capability-delegated
    /// writes, which this spike does not resolve.
    pub entries_outside_write_list: usize,
    /// Distinct envelope keys whose newest entry is a PUT.
    pub live_keys: usize,
}

pub struct ReplicationOptions {
    pub entry_limit: Option<usize>,
    pub heads_timeout: Duration,
    pub fetch_timeout: Duration,
}

pub async fn replicate_index_only(
    session: &mut Session,
    node: &PeerId,
    library_address: &str,
    options: &ReplicationOptions,
) -> Result<ReplicationReport> {
    let mut report = ReplicationReport::default();

    let (manifest_cid, _) = parse_library_address(library_address)?;
    let manifest: Manifest = fetch_object(session, &manifest_cid, options.fetch_timeout)
        .await
        .context("manifest")?;
    let wrapper: AccessControllerWrapper =
        fetch_object(session, &manifest.access_controller, options.fetch_timeout)
            .await
            .context("access-control wrapper")?;
    let write_list: WriteList =
        fetch_object(session, &wrapper.params.address, options.fetch_timeout)
            .await
            .context("write list")?;
    report.write_list = write_list.write.clone();
    let writers: HashSet<&str> = write_list.write.iter().map(String::as_str).collect();

    let topic = session
        .join_peer_topic(library_address, node, options.heads_timeout)
        .await?;
    let mut heads = BTreeSet::new();
    loop {
        let message = session
            .next_message(&topic, options.heads_timeout)
            .await
            .context("heads message")?;
        match ReplicationMessage::from_json_bytes(&message.data) {
            Ok(ReplicationMessage::Heads {
                heads: part,
                incomplete,
            }) => {
                heads.extend(part);
                if incomplete != Some(true) {
                    break;
                }
            }
            Err(error) => {
                tracing::warn!(%error, "ignoring a non-heads message on the library topic")
            }
        }
    }
    report.heads = heads.iter().cloned().collect();

    let mut seen: HashSet<String> = heads.iter().cloned().collect();
    let mut fetched_payloads: HashSet<Cid> = HashSet::new();
    let mut frontier: Vec<String> = heads.into_iter().collect();
    // Newest entry per envelope key, by (clock time, timestamp, hash) per §4.4.2.
    let mut newest_by_key: std::collections::HashMap<String, (EntryOrder, bool)> =
        std::collections::HashMap::new();

    while !frontier.is_empty() {
        if let Some(limit) = options.entry_limit {
            let remaining = limit.saturating_sub(report.entries_verified);
            if remaining == 0 {
                break;
            }
            frontier.truncate(remaining);
        }
        let batch: Vec<String> = frontier.drain(..frontier.len().min(FETCH_BATCH)).collect();
        let cids = batch
            .iter()
            .map(|hash| parse_base58btc(hash))
            .collect::<Result<Vec<Cid>>>()?;
        let blocks = session.fetch_blocks(&cids, options.fetch_timeout).await?;
        let mut payload_cids = Vec::new();
        for (hash, cid) in batch.iter().zip(&cids) {
            let entry: SignedEntry =
                decode_canonical(&blocks[cid]).with_context(|| format!("entry {hash}"))?;
            if to_base58btc(&cid_of_dag_cbor_bytes(&blocks[cid])) != *hash {
                bail!("entry {hash} does not hash to its CID");
            }
            if !verify_entry(&entry)? {
                report.signature_failures += 1;
                continue;
            }
            if !writers.contains(entry.key.as_str()) {
                report.entries_outside_write_list += 1;
            }
            report.entries_verified += 1;
            let (operation, key, value) = entry_operation(&entry.payload);
            let is_put = operation == "PUT";
            if is_put {
                report.put_entries += 1;
                if let Some(content) = value.and_then(envelope_content) {
                    payload_cids.push(parse_base58btc(&content)?);
                }
            } else {
                report.del_entries += 1;
            }
            if let Some(key) = key {
                let order = (
                    entry.clock.time,
                    entry_timestamp(value),
                    std::cmp::Reverse(hash.clone()),
                );
                let newer = newest_by_key
                    .get(&key)
                    .is_none_or(|(existing, _)| order > *existing);
                if newer {
                    newest_by_key.insert(key, (order, is_put));
                }
            }
            for parent in entry.next.iter().chain(&entry.refs) {
                if seen.insert(parent.clone()) {
                    frontier.push(parent.clone());
                }
            }
        }
        payload_cids.sort();
        payload_cids.dedup();
        payload_cids.retain(|cid| fetched_payloads.insert(*cid));
        for chunk in payload_cids.chunks(FETCH_BATCH) {
            let payloads = session.fetch_blocks(chunk, options.fetch_timeout).await?;
            for (cid, bytes) in &payloads {
                decode_canonical::<Ipld>(bytes).with_context(|| format!("payload {cid}"))?;
            }
            report.payloads_fetched += payloads.len();
        }
    }
    report.live_keys = newest_by_key.values().filter(|(_, is_put)| *is_put).count();
    Ok(report)
}

async fn fetch_object<T: serde::de::DeserializeOwned + serde::Serialize>(
    session: &mut Session,
    content_id: &str,
    timeout: Duration,
) -> Result<T> {
    let cid = parse_base58btc(content_id)?;
    let bytes = session
        .fetch_blocks(&[cid], timeout)
        .await?
        .remove(&cid)
        .expect("fetched");
    decode_canonical(&bytes)
}

fn map_field<'a>(value: &'a Ipld, field: &str) -> Option<&'a Ipld> {
    match value {
        Ipld::Map(fields) => fields.get(field),
        _ => None,
    }
}

fn entry_operation(payload: &Ipld) -> (String, Option<String>, Option<&Ipld>) {
    let operation = match map_field(payload, "op") {
        Some(Ipld::String(operation)) => operation.clone(),
        _ => String::new(),
    };
    let key = match map_field(payload, "key") {
        Some(Ipld::String(key)) => Some(key.clone()),
        _ => None,
    };
    (operation, key, map_field(payload, "value"))
}

fn envelope_content(value: &Ipld) -> Option<String> {
    match map_field(value, "content") {
        Some(Ipld::String(content)) => Some(content.clone()),
        _ => None,
    }
}

fn entry_timestamp(value: Option<&Ipld>) -> u64 {
    match value.and_then(|value| map_field(value, "timestamp")) {
        Some(Ipld::Integer(timestamp)) => u64::try_from(*timestamp).unwrap_or(0),
        _ => 0,
    }
}
