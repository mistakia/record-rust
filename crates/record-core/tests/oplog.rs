//! Local append through the oplog, the path a node takes for its own
//! writes: next and clock follow §4.2, the entry passes the same
//! verification as a remote one, and a duplicate PUT is refused (§2.10).

use record_core::access_control::{build_ac_chain, resolve_ac_chain, LibraryType};
use record_core::capability::{build_capability_record, build_revocation_record};
use record_core::error::ErrorCode;
use record_core::operation::{put_payload, track_del_payload};
use record_core::oplog::Oplog;
use record_core::records::{build_labels_record, record_key, Envelope};
use record_core::signing::RecordIdentity;
use record_core::Ipld;
use std::collections::{BTreeMap, HashMap};

const TRACK: &str = "cd24f44d2ee1fb5dba99a6cac74f0398f5a909f3341688d19ea59926c8ef693f";
const CONTENT: &str = "zBwWX8s8jVcoQvakEsZzXaVeakz5eXiyaqb6jPBdQ4wYyz2LT8iKXYneYTrRWxqtEhcyyv8sMcL5ivsGosuE4saCCimeb";

fn test_key(k: u8) -> RecordIdentity {
    let mut bytes = [0u8; 32];
    bytes[31] = k;
    RecordIdentity::from_private_key_bytes(&bytes).unwrap()
}

fn library(owner: &RecordIdentity) -> Oplog {
    let chain = build_ac_chain("library", LibraryType::Recordstore, &[owner.public_key_hex()]).unwrap();
    let blocks: HashMap<String, Vec<u8>> = chain
        .objects()
        .into_iter()
        .map(|object| (object.cid.clone(), object.bytes.clone()))
        .collect();
    Oplog::new(resolve_ac_chain(&chain.address, |cid| blocks.get(cid).cloned()).unwrap())
}

fn track_put(timestamp: u64, capability_id: Option<&str>) -> Ipld {
    put_payload(
        TRACK,
        Envelope::track(TRACK, CONTENT, timestamp).unwrap().to_ipld(),
        capability_id,
    )
}

#[test]
fn appends_verify_and_replicate() {
    let owner = test_key(2);
    let mut oplog = library(&owner);
    let (first, _) = oplog.append(track_put(1, None), &owner).unwrap();
    assert_eq!(first.hashed.entry.clock.time, 1);
    assert!(first.hashed.entry.next.is_empty());
    let duplicate = oplog.append(track_put(2, None), &owner).unwrap_err();
    assert_eq!(duplicate.code, ErrorCode::DuplicateEntry);
    let (del, _) = oplog.append(track_del_payload(TRACK, 3, None), &owner).unwrap();
    assert_eq!(del.hashed.entry.next, vec![first.hash().to_owned()]);
    assert_eq!(del.hashed.entry.clock.time, 2);
    assert!(oplog.live_entry(TRACK).is_none());
    assert_eq!(oplog.heads().iter().collect::<Vec<_>>(), vec![del.hash()]);

    // A replica merging the blocks in any order reaches the same state.
    let mut replica = library(&owner);
    let result = replica.merge(&[del.hashed.bytes.clone(), first.hashed.bytes.clone()]);
    assert!(result.rejected.is_empty());
    assert_eq!(replica.current_state(), oplog.current_state());
    assert_eq!(replica.heads(), oplog.heads());
}

#[test]
fn a_revoked_grantee_write_is_refused() {
    let owner = test_key(2);
    let grantee = test_key(3);
    let mut oplog = library(&owner);
    let grantee_spec = Ipld::Map(BTreeMap::from([
        ("type".to_owned(), Ipld::String("key".to_owned())),
        ("key".to_owned(), Ipld::String(grantee.public_key_hex())),
    ]));
    let capability = build_capability_record(1, grantee_spec, &["library.write_label"], None, Vec::new());
    let (granted, _) = oplog
        .append(put_payload(&record_key(&capability), capability, None), &owner)
        .unwrap();
    let labels = build_labels_record(vec![(TRACK.to_owned(), "mix/a".to_owned())], Vec::new(), 2).unwrap();
    let write = put_payload(&record_key(&labels.to_ipld()), labels.to_ipld(), Some(granted.hash()));
    let (written, _) = oplog.append(write.clone(), &grantee).unwrap();
    assert!(!oplog.is_inert(written.hash()));

    let revocation = build_revocation_record(3, granted.hash());
    oplog
        .append(put_payload(&record_key(&revocation), revocation, None), &owner)
        .unwrap();
    // The earlier write is in the revocation's past and stays; a new one is refused.
    assert!(!oplog.is_inert(written.hash()));
    let labels = build_labels_record(vec![(TRACK.to_owned(), "mix/b".to_owned())], Vec::new(), 4).unwrap();
    let refused = oplog
        .append(
            put_payload(&record_key(&labels.to_ipld()), labels.to_ipld(), Some(granted.hash())),
            &grantee,
        )
        .unwrap_err();
    assert_eq!(refused.code, ErrorCode::CapabilityRevoked);
}

#[test]
fn the_test_vector_key_is_no_identity() {
    let mut bytes = [0u8; 32];
    bytes[31] = 1;
    let refused = RecordIdentity::identity_from_private_key_bytes(&bytes).err().unwrap();
    assert_eq!(refused.code, ErrorCode::TestKeyRefused);
}
