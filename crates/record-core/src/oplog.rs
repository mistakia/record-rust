//! The append-only entry DAG of one library (§4.1, §4.3, §4.4), its access
//! state (§3.5.9, §3.5.10), append verification (§2.8.2, §2.8.3, §3.5.4,
//! §4.2, §4.5 step 1), merge (§4.5), current state (§4.4.2), and local
//! append. Merge is set union over verified entries plus total-order
//! resolution per key, so it is associative and commutative.

use crate::access_control::{LibraryType, ResolvedAcChain};
use crate::bounds::{assert_signed_entry_size, MAX_CITED_HEADS};
use crate::capability::{authorise_entry, effective_revocations, inert_under, AccessRecordType};
use crate::content_id::content_id_of_bytes;
use crate::entry::{decode_signed_entry, Clock, HashedEntry, UnsignedEntry, ENTRY_VERSION};
use crate::error::{ErrorCode, ProtocolError, ProtocolResult};
use crate::operation::{validate_operation, Op, Operation};
use crate::signing::{verify_entry_signature, RecordIdentity};
use crate::value::{as_map, as_number};
use ipld_core::ipld::Ipld;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// An entry that passed append verification against a library's oplog. The
/// oplog stores nothing else.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedEntry {
    pub hashed: HashedEntry,
    pub operation: Operation,
    pub state_keys: Vec<String>,
}

impl VerifiedEntry {
    fn new(hashed: HashedEntry, operation: Operation) -> Self {
        let state_keys = operation.state_keys();
        Self {
            hashed,
            operation,
            state_keys,
        }
    }

    pub fn hash(&self) -> &str {
        &self.hashed.hash
    }
}

pub fn compare_bytes(a: &[u8], b: &[u8]) -> Ordering {
    a.cmp(b)
}

/// A PUT carries the envelope or record timestamp and a DEL its own, all at
/// payload.value.timestamp; anything else orders as 0.
pub fn value_timestamp(hashed: &HashedEntry) -> f64 {
    as_map(&hashed.entry.payload)
        .and_then(|payload| payload.get("value"))
        .and_then(as_map)
        .and_then(|value| value.get("timestamp"))
        .and_then(as_number)
        .unwrap_or(0.0)
}

/// §4.4.2 order: clock.time DESC, value timestamp DESC, entry hash ASC on
/// raw multihash bytes, never the base58btc string. Less is more current.
pub fn compare_current_state(a: &HashedEntry, b: &HashedEntry) -> Ordering {
    b.entry
        .clock
        .time
        .cmp(&a.entry.clock.time)
        .then_with(|| {
            value_timestamp(b)
                .partial_cmp(&value_timestamp(a))
                .unwrap_or(Ordering::Equal)
        })
        .then_with(|| compare_bytes(&a.multihash, &b.multihash))
}

/// The current entry among those that touch one state key.
pub fn resolve_current_state<'a, T: AsRef<HashedEntry> + 'a>(
    entries: impl IntoIterator<Item = &'a T>,
) -> Option<&'a T> {
    entries
        .into_iter()
        .fold(None, |current: Option<&T>, entry| match current {
            Some(current) if compare_current_state(entry.as_ref(), current.as_ref()) != Ordering::Less => Some(current),
            _ => Some(entry),
        })
}

impl AsRef<HashedEntry> for HashedEntry {
    fn as_ref(&self) -> &HashedEntry {
        self
    }
}

impl AsRef<HashedEntry> for VerifiedEntry {
    fn as_ref(&self) -> &HashedEntry {
        &self.hashed
    }
}

/// What a batch changed in access state: entries that became inert, and the
/// state keys whose resolution moved either way.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccessChange {
    pub inert: Vec<String>,
    pub keys: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MergeResult {
    /// Hashes of the entries merged, in the order they joined.
    pub merged: Vec<String>,
    /// Each rejected block, named by the CID of its bytes as received.
    pub rejected: Vec<(String, ProtocolError)>,
    pub access: AccessChange,
}

pub struct Oplog {
    chain: ResolvedAcChain,
    entries: HashMap<String, VerifiedEntry>,
    heads: BTreeSet<String>,
    referenced: HashSet<String>,
    /// Entries per state key, and the current one of each (§2.5, §4.4.2).
    key_entries: HashMap<String, BTreeSet<String>>,
    current: BTreeMap<String, String>,
    /// Revocation records by entry hash (§4.4.1).
    revocations: BTreeSet<String>,
    /// Entries signed outside the write list: the only ones that can be inert.
    delegated: BTreeSet<String>,
    /// The effective revocations, and the entries they make inert (§3.5.10).
    effective: BTreeSet<String>,
    inert: BTreeSet<String>,
}

/// Causal past (§3.5.6): whether `ancestor` is reachable from `next`
/// through next, transitively. clock.time grows strictly along next (§4.2),
/// so the walk never descends past the ancestor's clock.
pub fn in_causal_past(oplog: &Oplog, ancestor: &str, next: &[String]) -> bool {
    let Some(floor) = oplog.entries.get(ancestor).map(|entry| entry.hashed.entry.clock.time) else {
        return false;
    };
    let mut seen = HashSet::new();
    let mut stack: Vec<&str> = next.iter().map(String::as_str).collect();
    while let Some(hash) = stack.pop() {
        if hash == ancestor {
            return true;
        }
        if !seen.insert(hash) {
            continue;
        }
        if let Some(entry) = oplog.entries.get(hash) {
            if entry.hashed.entry.clock.time > floor {
                stack.extend(entry.hashed.entry.next.iter().map(String::as_str));
            }
        }
    }
    false
}

/// What the entry alone decides (§2.8.2, §2.8.3, §3.4.4): size, shape and
/// fan-out, the operation for the library type, and the signature. In a
/// labels, listens or identity library only the write list may sign; a
/// recordstore grantee needs the causal past.
pub fn check_entry(hashed: &HashedEntry, chain: &ResolvedAcChain) -> ProtocolResult<Operation> {
    assert_signed_entry_size(&hashed.bytes)?;
    let write_list_signer = chain.is_writer(&hashed.entry.key);
    let operation = validate_operation(&hashed.entry.payload, chain.library_type(), write_list_signer)?;
    if !verify_entry_signature(&hashed.entry) {
        return Err(ProtocolError::new(
            ErrorCode::InvalidSignature,
            format!("entry {} failed append verification: invalid signature", hashed.hash),
        ));
    }
    if chain.library_type() != LibraryType::Recordstore && !write_list_signer {
        return Err(ProtocolError::new(
            ErrorCode::UnauthorisedWriter,
            format!(
                "entry {} failed append verification: {} is not in the write list",
                hashed.hash, hashed.entry.key
            ),
        ));
    }
    Ok(operation)
}

impl Oplog {
    /// An oplog exists only over a verified AC chain (§3.5.1).
    pub fn new(chain: ResolvedAcChain) -> Self {
        Self {
            chain,
            entries: HashMap::new(),
            heads: BTreeSet::new(),
            referenced: HashSet::new(),
            key_entries: HashMap::new(),
            current: BTreeMap::new(),
            revocations: BTreeSet::new(),
            delegated: BTreeSet::new(),
            effective: BTreeSet::new(),
            inert: BTreeSet::new(),
        }
    }

    pub fn chain(&self) -> &ResolvedAcChain {
        &self.chain
    }

    pub fn entry(&self, hash: &str) -> Option<&VerifiedEntry> {
        self.entries.get(hash)
    }

    pub fn contains(&self, hash: &str) -> bool {
        self.entries.contains_key(hash)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entries(&self) -> impl Iterator<Item = &VerifiedEntry> {
        self.entries.values()
    }

    /// Entries no other entry names in next (§4.3); refs never count.
    pub fn heads(&self) -> &BTreeSet<String> {
        &self.heads
    }

    pub fn is_inert(&self, hash: &str) -> bool {
        self.inert.contains(hash)
    }

    pub fn inert(&self) -> &BTreeSet<String> {
        &self.inert
    }

    pub fn is_effective(&self, hash: &str) -> bool {
        self.effective.contains(hash)
    }

    pub fn revocations(&self) -> impl Iterator<Item = &VerifiedEntry> {
        self.revocations.iter().filter_map(|hash| self.entries.get(hash))
    }

    /// Every state key and the hash of its current entry.
    pub fn current_state(&self) -> &BTreeMap<String, String> {
        &self.current
    }

    pub fn current(&self, key: &str) -> Option<&VerifiedEntry> {
        self.current.get(key).and_then(|hash| self.entries.get(hash))
    }

    /// Every entry, inert ones included, that touches a state key.
    pub fn entries_for_key(&self, key: &str) -> impl Iterator<Item = &VerifiedEntry> {
        self.key_entries
            .get(key)
            .into_iter()
            .flatten()
            .filter_map(|hash| self.entries.get(hash))
    }

    pub fn state_keys(&self) -> impl Iterator<Item = &String> {
        self.key_entries.keys()
    }

    /// The current entry for a key if it is a PUT; a current DEL tombstones
    /// the key.
    pub fn live_entry(&self, key: &str) -> Option<&VerifiedEntry> {
        self.current(key).filter(|entry| entry.operation.op() == Some(Op::Put))
    }

    fn expected_clock_time(&self, next: &[String]) -> Option<u64> {
        next.iter()
            .try_fold(0, |max, hash| {
                self.entries
                    .get(hash)
                    .map(|parent| max.max(parent.hashed.entry.clock.time))
            })
            .map(|max| max + 1)
    }

    /// §4.2: clock.time is one more than the greatest time in next, or 1
    /// with none.
    fn assert_clock(&self, hashed: &HashedEntry) -> ProtocolResult<()> {
        let Some(expected) = self.expected_clock_time(&hashed.entry.next) else {
            return Err(ProtocolError::new(
                ErrorCode::InvalidClock,
                format!("entry {} names a next entry the oplog does not hold", hashed.hash),
            ));
        };
        if hashed.entry.clock.time != expected {
            return Err(ProtocolError::new(
                ErrorCode::InvalidClock,
                format!(
                    "entry {} has clock.time {}, not {expected}",
                    hashed.hash, hashed.entry.clock.time
                ),
            ));
        }
        Ok(())
    }

    /// Full append verification of an entry whose next are in the oplog:
    /// check_entry, the clock, and the authorisation.
    pub fn verify_entry(&self, hashed: HashedEntry) -> ProtocolResult<VerifiedEntry> {
        let operation = check_entry(&hashed, &self.chain)?;
        self.assert_clock(&hashed)?;
        authorise_entry(self, &hashed, &operation).map_err(|error| {
            ProtocolError::new(
                error.code,
                format!("entry {} failed append verification: {}", hashed.hash, error.message),
            )
        })?;
        Ok(VerifiedEntry::new(hashed, operation))
    }

    /// An entry this implementation already verified into this oplog, read
    /// back from a local cache: the signature and the authorisation are not
    /// checked again, but the operation is parsed and the clock still
    /// rejects an entry whose next are missing.
    pub fn restore_entry(&self, hashed: HashedEntry) -> ProtocolResult<VerifiedEntry> {
        let write_list_signer = self.chain.is_writer(&hashed.entry.key);
        let operation = validate_operation(&hashed.entry.payload, self.chain.library_type(), write_list_signer)?;
        self.assert_clock(&hashed)?;
        Ok(VerifiedEntry::new(hashed, operation))
    }

    /// Idempotent: an entry whose hash is already present is a no-op (§4.5
    /// step 2). Heads stay equal to heads(all entries) whatever order
    /// entries arrive in.
    fn insert(&mut self, entry: VerifiedEntry) -> bool {
        let hash = entry.hashed.hash.clone();
        if self.entries.contains_key(&hash) {
            return false;
        }
        for parent in &entry.hashed.entry.next {
            self.referenced.insert(parent.clone());
            self.heads.remove(parent);
        }
        if !self.referenced.contains(&hash) {
            self.heads.insert(hash.clone());
        }
        for key in &entry.state_keys {
            self.key_entries.entry(key.clone()).or_default().insert(hash.clone());
        }
        if entry.operation.access_record(AccessRecordType::Revocation).is_some() {
            self.revocations.insert(hash.clone());
        }
        if !self.chain.is_writer(&entry.hashed.entry.key) {
            self.delegated.insert(hash.clone());
        }
        self.entries.insert(hash, entry);
        true
    }

    /// Re-resolves each key over every known entry for it, never only the
    /// new ones, and never an inert one (§4.4.2).
    fn refresh_current_state<'a>(&mut self, keys: impl IntoIterator<Item = &'a String>) {
        for key in keys {
            let current = self
                .key_entries
                .get(key)
                .into_iter()
                .flatten()
                .filter(|hash| !self.inert.contains(*hash))
                .filter_map(|hash| self.entries.get(hash))
                .fold(None::<&VerifiedEntry>, |current, entry| match current {
                    Some(current) if compare_current_state(&entry.hashed, &current.hashed) != Ordering::Less => {
                        Some(current)
                    }
                    _ => Some(entry),
                })
                .map(|entry| entry.hashed.hash.clone());
            match current {
                Some(hash) => self.current.insert(key.clone(), hash),
                None => self.current.remove(key),
            };
        }
    }

    /// Brings the effective set and the inert set up to date after
    /// inserting `added`. A new revocation can change the effective set in
    /// either direction, so every delegated entry is judged again; otherwise
    /// only the new ones are.
    fn refresh_access_state(&mut self, added: &[String]) -> AccessChange {
        let revocation_added = added.iter().any(|hash| self.revocations.contains(hash));
        if revocation_added {
            let effective: BTreeSet<String> = effective_revocations(self, self.revocations().collect())
                .into_iter()
                .map(|revocation| revocation.hashed.hash.clone())
                .collect();
            self.effective = effective;
        }
        if !revocation_added && self.effective.is_empty() && self.inert.is_empty() {
            return AccessChange::default();
        }
        let judged: Vec<String> = if revocation_added {
            self.delegated.iter().cloned().collect()
        } else {
            added
                .iter()
                .filter(|hash| self.delegated.contains(*hash))
                .cloned()
                .collect()
        };
        let mut change = AccessChange::default();
        let mut became_inert = Vec::new();
        let mut became_live = Vec::new();
        {
            let effective: Vec<&VerifiedEntry> = self
                .effective
                .iter()
                .filter_map(|hash| self.entries.get(hash))
                .collect();
            for hash in &judged {
                let entry = &self.entries[hash];
                // A revocation's own effect is decided only by the effective set.
                let is_inert = if self.revocations.contains(hash) {
                    !self.effective.contains(hash)
                } else {
                    inert_under(self, entry, &effective)
                };
                if is_inert == self.inert.contains(hash) {
                    continue;
                }
                if is_inert {
                    became_inert.push(hash.clone());
                } else {
                    became_live.push(hash.clone());
                }
                change.keys.extend(entry.state_keys.iter().cloned());
            }
        }
        for hash in &became_inert {
            self.inert.insert(hash.clone());
        }
        for hash in &became_live {
            self.inert.remove(hash);
        }
        change.inert = became_inert;
        change
    }

    fn settle(&mut self, merged: &[String]) -> AccessChange {
        let access = self.refresh_access_state(merged);
        let mut keys = access.keys.clone();
        for hash in merged {
            keys.extend(self.entries[hash].state_keys.iter().cloned());
        }
        self.refresh_current_state(&keys);
        access
    }

    /// Merge signed-entry blocks as fetched (§4.5), so size and
    /// canonical-form checks run before decoding is trusted and before any
    /// signature work. An entry is verified once its next are in the oplog
    /// (§5.4.2 item 5), so the batch is taken in clock order: a valid
    /// entry's clock exceeds its parents' (§4.2), and an entry whose parent
    /// is missing or was rejected is rejected too.
    pub fn merge(&mut self, blocks: &[Vec<u8>]) -> MergeResult {
        self.insert_blocks(blocks, Self::verify_entry)
    }

    /// The open's path for cached blocks this implementation already
    /// verified: the same insertion without re-verifying.
    pub fn restore(&mut self, blocks: &[Vec<u8>]) -> MergeResult {
        self.insert_blocks(blocks, Self::restore_entry)
    }

    fn insert_blocks(
        &mut self,
        blocks: &[Vec<u8>],
        admit: fn(&Self, HashedEntry) -> ProtocolResult<VerifiedEntry>,
    ) -> MergeResult {
        let mut rejected = Vec::new();
        let mut decoded = Vec::new();
        for bytes in blocks {
            match decode_signed_entry(bytes) {
                Ok(hashed) if !self.entries.contains_key(&hashed.hash) => decoded.push(hashed),
                Ok(_) => {}
                Err(error) => rejected.push((content_id_of_bytes(bytes), error)),
            }
        }
        decoded.sort_by(|a, b| {
            a.entry
                .clock
                .time
                .cmp(&b.entry.clock.time)
                .then_with(|| a.hash.cmp(&b.hash))
        });
        // Steps 1, 2 and 4: verify, then insert idempotently, which keeps
        // heads equal to heads(E_local ∪ E_remote). Step 3 advances no clock.
        let mut merged = Vec::new();
        for hashed in decoded {
            if self.entries.contains_key(&hashed.hash) {
                continue;
            }
            let hash = hashed.hash.clone();
            match admit(self, hashed) {
                Ok(entry) => {
                    self.insert(entry);
                    merged.push(hash);
                }
                Err(error) => rejected.push((hash, error)),
            }
        }
        // Step 5: re-resolve every touched key, and every key an entry made
        // inert holds, over all of its known entries.
        let access = self.settle(&merged);
        MergeResult {
            merged,
            rejected,
            access,
        }
    }

    fn clock_of(&self, hash: &str) -> u64 {
        self.entries.get(hash).map_or(0, |entry| entry.hashed.entry.clock.time)
    }

    /// §4.2: every head when there are at most 256, otherwise the 256 with
    /// the greatest clock.time. A write under a capability also keeps that
    /// capability in its causal past (§3.5.9 step 2).
    fn select_next(&self, capability_id: Option<&str>) -> Vec<String> {
        let mut heads: Vec<String> = self.heads.iter().cloned().collect();
        heads.sort_by(|a, b| self.clock_of(b).cmp(&self.clock_of(a)).then_with(|| a.cmp(b)));
        let mut next: Vec<String> = heads.iter().take(MAX_CITED_HEADS).cloned().collect();
        let reaches = |hash: &String| {
            capability_id.is_none_or(|capability_id| {
                hash == capability_id || in_causal_past(self, capability_id, std::slice::from_ref(hash))
            })
        };
        if heads.len() > MAX_CITED_HEADS && !next.iter().any(reaches) {
            if let Some(head) = heads[MAX_CITED_HEADS..].iter().find(|hash| reaches(hash)) {
                let last = next.len() - 1;
                next[last] = head.clone();
            }
        }
        next.sort();
        next
    }

    /// §2.10: a track PUT whose (library, envelope id, content) equals the
    /// live entry's is a duplicate and is refused before anything is signed.
    fn assert_not_duplicate(&self, operation: &Operation) -> ProtocolResult<()> {
        let Operation::Track { key, envelope, .. } = operation else {
            return Ok(());
        };
        if let Some(live) = self.live_entry(key) {
            if let Operation::Track { envelope: current, .. } = &live.operation {
                if current.id == envelope.id && current.content == envelope.content {
                    return Err(ProtocolError::new(
                        ErrorCode::DuplicateEntry,
                        format!("PUT {key} duplicates live entry {}", live.hashed.hash),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Sign a local operation against the current heads and verify it as a
    /// remote one would be, without appending: the entry `append` would add
    /// now, or the refusal it would meet.
    pub fn sign_local_entry(&self, payload: Ipld, identity: &RecordIdentity) -> ProtocolResult<VerifiedEntry> {
        if self.chain.library_type() == LibraryType::Recordstore {
            self.assert_not_duplicate(&validate_operation(&payload, LibraryType::Recordstore, false)?)?;
        }
        let capability_id = as_map(&payload)
            .and_then(|map| map.get("capability_id"))
            .and_then(crate::value::as_str)
            .map(str::to_owned);
        let next = self.select_next(capability_id.as_deref());
        let time = next.iter().map(|hash| self.clock_of(hash)).max().unwrap_or(0) + 1;
        let unsigned = UnsignedEntry {
            id: self.chain.address().to_owned(),
            payload,
            next,
            refs: Vec::new(),
            v: ENTRY_VERSION,
            clock: Clock {
                id: identity.public_key_hex(),
                time,
            },
        };
        self.verify_entry(HashedEntry::new(identity.sign(unsigned)))
    }

    /// Sign and append a local operation; it passes the same verification
    /// as a remote entry. Also reports what a revocation changed.
    pub fn append(
        &mut self,
        payload: Ipld,
        identity: &RecordIdentity,
    ) -> ProtocolResult<(VerifiedEntry, AccessChange)> {
        let entry = self.sign_local_entry(payload, identity)?;
        let hash = entry.hashed.hash.clone();
        self.insert(entry);
        let access = self.settle(std::slice::from_ref(&hash));
        Ok((self.entries[&hash].clone(), access))
    }
}
