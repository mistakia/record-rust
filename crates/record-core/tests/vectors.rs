//! Byte-for-byte checks against record-docs' JSON vectors
//! (`spec/fixtures/vectors/*.json`). Set RECORD_DOCS_DIR to a record-docs
//! checkout; the default is the sibling `../record-docs`.

use record_core::access_control::derive_library;
use record_core::content_id::{content_id, to_base58btc};
use record_core::dag_cbor::{decode_canonical, encode, ipld_from_json};
use record_core::entry::{SignedEntry, UnsignedEntry};
use record_core::envelope::{envelope_id, Envelope, ENVELOPE_VERSION};
use record_core::message::ReplicationMessage;
use record_core::signing::{verify_entry, RecordIdentity};
use record_core::unixfs::import_file;
use serde_json::Value;
use std::path::PathBuf;

fn vector_cases(file_name: &str) -> Vec<Value> {
    let docs = std::env::var("RECORD_DOCS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../record-docs"));
    let path = docs.join("spec/fixtures/vectors").join(file_name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    let file: Value = serde_json::from_str(&text).unwrap();
    file["cases"].as_array().unwrap().clone()
}

fn case<'a>(cases: &'a [Value], name: &str) -> &'a Value {
    cases
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no case {name}"))
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn unsigned_entry(value: &Value) -> UnsignedEntry {
    let mut entry: UnsignedEntry = serde_json::from_value(value.clone()).unwrap();
    entry.payload = ipld_from_json(&value["payload"]).unwrap();
    entry
}

#[test]
fn content_cid_vector() {
    let cases = vector_cases("content-cid-vector.json");
    let c = case(&cases, "hello-world");
    let value = ipld_from_json(&c["inputs"]["value"]).unwrap();
    assert_eq!(hex::encode(encode(&value).unwrap()), text(&c["expected"]["cbor_hex"]));
    assert_eq!(content_id(&value).unwrap(), text(&c["expected"]["cid"]));
}

#[test]
fn signing_vectors() {
    let cases = vector_cases("signing-vector.json");

    let c = case(&cases, "signing");
    let identity = RecordIdentity::from_private_key_hex(text(&c["inputs"]["private_key_hex"])).unwrap();
    let unsigned = unsigned_entry(&c["inputs"]["unsigned_entry"]);
    assert_eq!(identity.public_key_hex(), text(&c["expected"]["public_key_hex"]));
    assert_eq!(
        hex::encode(encode(&unsigned).unwrap()),
        text(&c["expected"]["unsigned_cbor_hex"])
    );
    assert_eq!(
        identity.signature_der_hex(&unsigned).unwrap(),
        text(&c["expected"]["signature_der_hex"])
    );

    let c = case(&cases, "signed-entry");
    let signed = identity.sign(unsigned_entry(&c["inputs"]["unsigned_entry"])).unwrap();
    let signed_bytes = encode(&signed).unwrap();
    assert_eq!(hex::encode(&signed_bytes), text(&c["expected"]["signed_cbor_hex"]));
    assert_eq!(signed.hash().unwrap(), text(&c["expected"]["entry_hash"]));
    assert!(verify_entry(&signed));
    let mut tampered = signed.clone();
    tampered.sig = "00".to_owned();
    assert!(!verify_entry(&tampered));
    let decoded: SignedEntry = decode_canonical(&signed_bytes).unwrap();
    assert_eq!(decoded, signed);

    let c = case(&cases, "child-entry");
    let child = unsigned_entry(&c["inputs"]["unsigned_entry"]);
    assert_eq!(
        hex::encode(encode(&child).unwrap()),
        text(&c["expected"]["unsigned_cbor_hex"])
    );
    let signed_child = identity.sign(child).unwrap();
    assert_eq!(signed_child.sig, text(&c["expected"]["signature_der_hex"]));
    assert_eq!(
        hex::encode(encode(&signed_child).unwrap()),
        text(&c["expected"]["signed_cbor_hex"])
    );
    assert_eq!(signed_child.hash().unwrap(), text(&c["expected"]["entry_hash"]));
}

#[test]
#[ignore = "v1 envelope; rewritten to spec v2.2.4 in the protocol core phase"]
fn envelope_vectors() {
    for c in vector_cases("envelope-vector.json") {
        let inputs = &c["inputs"];
        let payload = ipld_from_json(&inputs["payload"]).unwrap();
        assert_eq!(
            hex::encode(encode(&payload).unwrap()),
            text(&c["expected"]["payload_cbor_hex"]),
            "{}",
            c["name"]
        );
        let content = content_id(&payload).unwrap();
        assert_eq!(content, text(&c["expected"]["content_cid"]));
        let tags = inputs["extras"]["tags"]
            .as_array()
            .map(|tags| tags.iter().map(|tag| text(tag).to_owned()).collect());
        let envelope = Envelope {
            id: envelope_id(text(&inputs["id_source"])),
            timestamp: inputs["timestamp"].as_u64().unwrap(),
            v: ENVELOPE_VERSION,
            envelope_type: text(&inputs["type"]).to_owned(),
            content,
            tags,
        };
        assert_eq!(envelope.id, text(&c["expected"]["envelope_id"]));
        assert_eq!(
            hex::encode(encode(&envelope).unwrap()),
            text(&c["expected"]["envelope_cbor_hex"]),
            "{}",
            c["name"]
        );
    }
}

#[test]
fn access_control_chain_vector() {
    let cases = vector_cases("ac-chain-vector.json");
    let c = case(&cases, "library");
    let inputs = &c["inputs"];
    let chain = derive_library(
        text(&inputs["public_key_hex"]),
        text(&inputs["library_type"]),
        text(&inputs["name"]),
    )
    .unwrap();
    let expected = &c["expected"];
    assert_eq!(
        hex::encode(encode(&chain.write_list).unwrap()),
        text(&expected["write_list_cbor_hex"])
    );
    assert_eq!(
        hex::encode(encode(&chain.wrapper).unwrap()),
        text(&expected["wrapper_cbor_hex"])
    );
    assert_eq!(
        hex::encode(encode(&chain.manifest).unwrap()),
        text(&expected["manifest_cbor_hex"])
    );
    assert_eq!(chain.write_list_cid, text(&expected["write_list_cid"]));
    assert_eq!(chain.wrapper_cid, text(&expected["wrapper_cid"]));
    assert_eq!(chain.manifest_cid, text(&expected["manifest_cid"]));
    assert_eq!(chain.address, text(&expected["address"]));
}

#[test]
#[ignore = "v2.2.4 adds negative cases; rewritten in the protocol core phase"]
fn library_address_vectors() {
    for c in vector_cases("library-address-vector.json") {
        let inputs = &c["inputs"];
        let chain = derive_library(
            text(&inputs["public_key_hex"]),
            text(&inputs["library_type"]),
            text(&inputs["discriminator"]),
        )
        .unwrap();
        assert_eq!(
            chain.manifest_cid,
            text(&c["expected"]["manifest_cid"]),
            "{}",
            c["name"]
        );
        assert_eq!(chain.address, text(&c["expected"]["address"]), "{}", c["name"]);
    }
}

#[test]
fn heads_message_vector() {
    let cases = vector_cases("network-message-vector.json");
    let c = case(&cases, "heads");
    let heads = c["inputs"]["message"]["heads"]
        .as_array()
        .unwrap()
        .iter()
        .map(|head| text(head).to_owned())
        .collect();
    let bytes = ReplicationMessage::heads(heads).to_json_bytes().unwrap();
    assert_eq!(String::from_utf8(bytes.clone()).unwrap(), text(&c["expected"]["json"]));
    assert_eq!(bytes.len() as u64, c["expected"]["byte_length"].as_u64().unwrap());
}

#[test]
fn unixfs_multi_block_vector() {
    let cases = vector_cases("unixfs-vector.json");
    let c = case(&cases, "multi-block");
    let length = c["inputs"]["byte_length"].as_u64().unwrap() as usize;
    let modulus = c["inputs"]["byte_modulus"].as_u64().unwrap() as usize;
    let input: Vec<u8> = (0..length).map(|i| (i % modulus) as u8).collect();
    let imported = import_file(&input);
    let leaves: Vec<String> = imported
        .blocks
        .iter()
        .filter(|(cid, _)| cid.codec() == 0x55)
        .map(|(cid, _)| to_base58btc(cid))
        .collect();
    let expected_leaves: Vec<String> = c["expected"]["leaf_cids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|leaf| text(leaf).to_owned())
        .collect();
    assert_eq!(leaves, expected_leaves, "leaf CIDs");
    let root_block = &imported.blocks.last().unwrap().1;
    assert_eq!(
        hex::encode(root_block),
        text(&c["expected"]["root_block_hex"]),
        "root block"
    );
    assert_eq!(to_base58btc(&imported.root), text(&c["expected"]["root_cid"]));
}
