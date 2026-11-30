//! index_only replication of one library (§4.6.1): resolve the
//! access-control chain, take the heads from the node's heads exchange, and
//! walk the log through `next` and `refs`, fetching every signed entry and
//! each PUT envelope's payload block, but no audio, artwork or avatars.

use crate::net::session::{Session, MAX_BLOCKS_PER_FETCH};
use anyhow::{bail, Context, Result};
use libp2p::PeerId;
use record_core::access_control::{parse_library_address, AccessControllerWrapper, Manifest, WriteList};
use record_core::content_id::{parse_base58btc, DAG_CBOR_CODEC};
use record_core::dag_cbor::decode_canonical;
use record_core::entry::SignedEntry;
use record_core::message::ReplicationMessage;
use record_core::signing::verify_entry_signature;
use record_core::{Cid, Ipld};
use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::time::Duration;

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
    /// Distinct envelope keys whose current entry (§4.4.2) is a PUT. Exact
    /// only for a complete walk.
    pub live_keys: usize,
    /// The entry limit stopped the walk before the whole log was fetched.
    pub stopped_at_entry_limit: bool,
}

pub struct ReplicationOptions {
    pub entry_limit: Option<usize>,
    pub heads_timeout: Duration,
    pub fetch_timeout: Duration,
}

/// The §4.4.2 current-state order of one key's entries, as record-node's
/// `compare_current_state`: higher clock time, then higher envelope
/// timestamp, then the lower multihash bytes.
struct EntryRank {
    clock_time: u64,
    timestamp: f64,
    multihash: Vec<u8>,
    is_put: bool,
}

impl EntryRank {
    fn outranks(&self, other: &EntryRank) -> bool {
        let order = self
            .clock_time
            .cmp(&other.clock_time)
            .then_with(|| self.timestamp.total_cmp(&other.timestamp))
            .then_with(|| other.multihash.cmp(&self.multihash));
        order == Ordering::Greater
    }
}

pub async fn replicate_index_only(
    session: &mut Session,
    node: &PeerId,
    library_address: &str,
    options: &ReplicationOptions,
) -> Result<ReplicationReport> {
    let mut report = ReplicationReport::default();

    let manifest_cid = parse_library_address(library_address)?.manifest_cid;
    let manifest: Manifest = fetch_object(session, &manifest_cid, options.fetch_timeout)
        .await
        .context("manifest")?;
    let wrapper: AccessControllerWrapper = fetch_object(session, &manifest.access_controller, options.fetch_timeout)
        .await
        .context("access-control wrapper")?;
    let write_list: WriteList = fetch_object(session, &wrapper.params.address, options.fetch_timeout)
        .await
        .context("write list")?;
    report.write_list = write_list.write.clone();
    let writers: HashSet<&str> = write_list.write.iter().map(String::as_str).collect();

    let heads = receive_heads(session, node, library_address, options.heads_timeout).await?;
    report.heads = heads.iter().cloned().collect();

    let mut seen: HashSet<String> = heads.iter().cloned().collect();
    let mut frontier: VecDeque<String> = heads.into_iter().collect();
    let mut fetched_payloads: HashSet<Cid> = HashSet::new();
    let mut current_by_key: HashMap<String, EntryRank> = HashMap::new();

    while !frontier.is_empty() {
        let mut batch_size = frontier.len().min(MAX_BLOCKS_PER_FETCH);
        if let Some(limit) = options.entry_limit {
            let remaining = limit.saturating_sub(report.entries_verified);
            if remaining == 0 {
                report.stopped_at_entry_limit = true;
                break;
            }
            batch_size = batch_size.min(remaining);
        }
        let batch: Vec<String> = frontier.drain(..batch_size).collect();
        let cids = batch
            .iter()
            .map(|hash| parse_base58btc(hash))
            .collect::<Result<Vec<Cid>>>()?;
        let blocks = session.fetch_blocks(&cids, options.fetch_timeout).await?;
        let mut payload_cids = Vec::new();
        for (hash, cid) in batch.iter().zip(&cids) {
            // beetswap has already checked the block against the CID's multihash.
            if cid.codec() != DAG_CBOR_CODEC {
                bail!("entry {hash} is not a dag-cbor CID");
            }
            let entry: SignedEntry = decode_canonical(&blocks[cid]).with_context(|| format!("entry {hash}"))?;
            if !verify_entry_signature(&entry) {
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
                let rank = EntryRank {
                    clock_time: entry.clock.time,
                    timestamp: envelope_timestamp(value),
                    multihash: cid.hash().to_bytes(),
                    is_put,
                };
                if current_by_key.get(&key).is_none_or(|current| rank.outranks(current)) {
                    current_by_key.insert(key, rank);
                }
            }
            for parent in entry.next.iter().chain(&entry.refs) {
                if seen.insert(parent.clone()) {
                    frontier.push_back(parent.clone());
                }
            }
        }
        payload_cids.sort();
        payload_cids.dedup();
        payload_cids.retain(|cid| fetched_payloads.insert(*cid));
        for chunk in payload_cids.chunks(MAX_BLOCKS_PER_FETCH) {
            let payloads = session.fetch_blocks(chunk, options.fetch_timeout).await?;
            for (cid, bytes) in &payloads {
                decode_canonical::<Ipld>(bytes).with_context(|| format!("payload {cid}"))?;
            }
            report.payloads_fetched += payloads.len();
        }
    }
    report.live_keys = current_by_key.values().filter(|rank| rank.is_put).count();
    Ok(report)
}

/// Join the library topic and assemble the node's heads, following its
/// `incomplete: true` parts until the last one.
async fn receive_heads(
    session: &mut Session,
    node: &PeerId,
    library_address: &str,
    timeout: Duration,
) -> Result<BTreeSet<String>> {
    let topic = session.join_peer_topic(library_address, node, timeout).await?;
    let mut heads = BTreeSet::new();
    loop {
        let message = session.next_message(&topic, timeout).await.context("heads message")?;
        if message.source != Some(*node) {
            continue;
        }
        match ReplicationMessage::from_json_bytes(&message.data) {
            Ok(ReplicationMessage::Heads {
                heads: part,
                incomplete,
            }) => {
                heads.extend(part);
                if incomplete != Some(true) {
                    return Ok(heads);
                }
            }
            Err(error) => {
                tracing::warn!(%error, "ignoring a non-heads message on the library topic")
            }
        }
    }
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

/// The envelope timestamp as a JavaScript number; anything else is 0, as in
/// record-node's `envelope_timestamp`.
fn envelope_timestamp(value: Option<&Ipld>) -> f64 {
    match value.and_then(|value| map_field(value, "timestamp")) {
        Some(Ipld::Integer(timestamp)) => *timestamp as f64,
        Some(Ipld::Float(timestamp)) => *timestamp,
        _ => 0.0,
    }
}
