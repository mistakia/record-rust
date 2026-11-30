//! Checks against record-docs' JSON vectors (`spec/fixtures/vectors/*.json`),
//! case by case. Set RECORD_DOCS_DIR to a record-docs checkout; the default
//! is the sibling `../record-docs`. Each file's test runs every case and
//! prints `<file>: <passed>/<total>`; it fails naming every failing case.

use record_core::access_control::{
    build_ac_chain, build_raw_ac_chain, derive_library, parse_library_address, resolve_ac_chain, LibraryType,
    ResolvedAcChain,
};
use record_core::bounds::NETWORK_MESSAGE_MAX_BYTES;
use record_core::content_id::{canonical_cid, content_id_of_bytes, is_protocol_cid, sha256_hex, to_base58btc};
use record_core::dag_cbor::{encode, encode_ipld, ipld_from_json};
use record_core::entry::{signed_entry_from_json, HashedEntry, UnsignedEntry};
use record_core::fingerprint::{decode_fingerprint, is_degenerate_fingerprint, most_common_count};
use record_core::identity_library::identity_library_state;
use record_core::identity_record::IdentityRecord;
use record_core::message::{
    announced_entry, encode_announcement, encode_heads_batches, verify_announced_library, verify_announced_profile,
    AnnouncedLibrary, Announcement,
};
use record_core::operation::{validate_operation, Op, Operation};
use record_core::oplog::{resolve_current_state, Oplog};
use record_core::records::{
    compute_track_id, decode_payload, label_pair_of, label_state_key, validate_track_content, AboutRecord, Envelope,
    ABOUT_KEY,
};
use record_core::signing::{signing_digest, verify_entry_signature, RecordIdentity};
use record_core::unixfs::import_file;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;

/// The published §3.4.5 test key k = 1, the owner of every vector library.
const OWNER: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

fn vectors_dir() -> PathBuf {
    std::env::var("RECORD_DOCS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../record-docs"))
        .join("spec/fixtures/vectors")
}

fn vector_cases(file_name: &str) -> Vec<Value> {
    let path = vectors_dir().join(file_name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    let file: Value = serde_json::from_str(&text).unwrap();
    file["cases"].as_array().unwrap().clone()
}

type Outcome = Result<(), String>;

/// Run every case of a file, print the tally, and fail naming each failing
/// case. A case may expand to several results.
fn check_file(file_name: &str, mut check: impl FnMut(&Value) -> Outcome) {
    let cases = vector_cases(file_name);
    assert!(!cases.is_empty(), "{file_name} has no cases");
    let failures: Vec<String> = cases
        .iter()
        .filter_map(|case| check(case).err().map(|why| format!("  {}: {why}", case["name"])))
        .collect();
    println!("{file_name}: {}/{}", cases.len() - failures.len(), cases.len());
    assert!(
        failures.is_empty(),
        "{file_name} failing cases:\n{}",
        failures.join("\n")
    );
}

fn expect_eq<T: PartialEq + std::fmt::Debug>(label: &str, actual: T, expected: T) -> Outcome {
    if actual == expected {
        Ok(())
    } else {
        Err(format!("{label}: expected {expected:?}, got {actual:?}"))
    }
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_else(|| panic!("not a string: {value}"))
}

fn bytes_of(value: &Value) -> Vec<u8> {
    hex::decode(text(value)).unwrap()
}

fn library_type_of(address: &str) -> LibraryType {
    match address.rsplit('/').next().unwrap() {
        "library" => LibraryType::Recordstore,
        kind => LibraryType::parse(kind).unwrap_or_else(|| panic!("no library type for {address}")),
    }
}

/// The single-key chain of a vector library, owned by k = 1 and resolved
/// from its own blocks, as a receiver holds it.
fn owner_chain(address: &str, library_type: LibraryType) -> ResolvedAcChain {
    let name = parse_library_address(address).unwrap().name;
    let chain = build_ac_chain(&name, library_type, &[OWNER.to_owned()]).unwrap();
    assert_eq!(chain.address, address, "the vector library is not k = 1's {name}");
    let blocks: HashMap<String, Vec<u8>> = chain
        .objects()
        .into_iter()
        .map(|object| (object.cid.clone(), object.bytes.clone()))
        .collect();
    resolve_ac_chain(address, |cid| blocks.get(cid).cloned()).unwrap()
}

fn signed(value: &Value) -> Result<HashedEntry, String> {
    signed_entry_from_json(value).map_err(|error| format!("signed entry: {error}"))
}

#[test]
fn every_vector_file_has_a_test() {
    let covered = [
        "ac-chain-vector.json",
        "capability-vector.json",
        "content-cid-vector.json",
        "current-state-vector.json",
        "entry-acceptance-vector.json",
        "envelope-vector.json",
        "fingerprint-vector.json",
        "label-vector.json",
        "library-address-vector.json",
        "meta-log-vector.json",
        "network-message-vector.json",
        "signing-vector.json",
        "unixfs-vector.json",
    ];
    // Needs ffmpeg and fpcalc, so record-node's tests/audio_pipeline.rs runs it.
    let elsewhere = ["audio-pipeline-smoke.json"];
    let present: BTreeSet<String> = std::fs::read_dir(vectors_dir())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".json"))
        .collect();
    let known: BTreeSet<String> = covered
        .iter()
        .chain(&elsewhere)
        .map(|name| (*name).to_owned())
        .collect();
    assert_eq!(present, known, "vector files and tests differ");
    for name in elsewhere {
        assert!(!vector_cases(name).is_empty());
    }
}

#[test]
fn ac_chain_vector() {
    check_file("ac-chain-vector.json", |c| {
        let inputs = &c["inputs"];
        let expected = &c["expected"];
        let chain = build_ac_chain(
            text(&inputs["name"]),
            LibraryType::parse(text(&inputs["library_type"])).unwrap(),
            &[text(&inputs["public_key_hex"]).to_owned()],
        )
        .map_err(|error| error.to_string())?;
        for (object, field) in [
            (&chain.write_list_object, "write_list"),
            (&chain.wrapper_object, "wrapper"),
            (&chain.manifest_object, "manifest"),
        ] {
            expect_eq(
                field,
                hex::encode(&object.bytes).as_str(),
                text(&expected[format!("{field}_cbor_hex")]),
            )?;
            expect_eq(field, object.cid.as_str(), text(&expected[format!("{field}_cid")]))?;
        }
        expect_eq("address", chain.address.as_str(), text(&expected["address"]))
    });
}

#[test]
fn content_cid_vector() {
    check_file("content-cid-vector.json", |c| {
        let inputs = &c["inputs"];
        let expected = &c["expected"];
        if inputs.get("value").is_some() {
            let bytes = encode_ipld(&ipld_from_json(&inputs["value"]).unwrap());
            let cid = record_core::content_id::cid_of_dag_cbor_bytes(&bytes);
            expect_eq("cbor", hex::encode(&bytes).as_str(), text(&expected["cbor_hex"]))?;
            expect_eq(
                "digest",
                hex::encode(cid.hash().digest()).as_str(),
                text(&expected["sha3_512_hex"]),
            )?;
            expect_eq("cid", to_base58btc(&cid).as_str(), text(&expected["cid"]))
        } else if inputs.get("utf8").is_some() {
            expect_eq(
                "sha256",
                sha256_hex(text(&inputs["utf8"]).as_bytes()).as_str(),
                text(&expected["sha256_hex"]),
            )
        } else {
            expect_eq(
                "valid_content_cid",
                is_protocol_cid(text(&inputs["cid"])),
                expected["valid_content_cid"].as_bool().unwrap(),
            )
        }
    });
}

fn unsigned_entry(value: &Value) -> UnsignedEntry {
    let ipld = ipld_from_json(value).unwrap();
    let mut entry: UnsignedEntry = serde_json::from_value(value.clone()).unwrap();
    if let record_core::Ipld::Map(map) = ipld {
        entry.payload = map["payload"].clone();
    }
    entry
}

#[test]
fn signing_vector() {
    check_file("signing-vector.json", |c| {
        let inputs = &c["inputs"];
        let expected = c["expected"].as_object().unwrap();
        if let Some(entry) = inputs.get("signed_entry") {
            let hashed = signed(entry)?;
            return expect_eq(
                "valid",
                verify_entry_signature(&hashed.entry),
                expected["valid"].as_bool().unwrap(),
            );
        }
        let unsigned = unsigned_entry(&inputs["unsigned_entry"]);
        let mut actual: BTreeMap<&str, String> = BTreeMap::from([
            ("unsigned_cbor_hex", hex::encode(encode(&unsigned).unwrap())),
            ("sha256_hex", hex::encode(signing_digest(&unsigned))),
        ]);
        if let Some(private_key) = inputs.get("private_key_hex") {
            let identity = RecordIdentity::from_private_key_hex(text(private_key)).unwrap();
            let hashed = HashedEntry::new(identity.sign(unsigned));
            actual.insert("public_key_hex", identity.public_key_hex());
            actual.insert("signature_der_hex", hashed.entry.sig.clone());
            actual.insert("signed_cbor_hex", hex::encode(&hashed.bytes));
            actual.insert("entry_hash", hashed.hash.clone());
            if !verify_entry_signature(&hashed.entry) {
                return Err("own signature does not verify".to_owned());
            }
        }
        for (field, value) in expected {
            let got = actual.get(field.as_str()).ok_or_else(|| format!("no actual {field}"))?;
            expect_eq(field, got.as_str(), text(value))?;
        }
        Ok(())
    });
}

#[test]
fn envelope_vector() {
    check_file("envelope-vector.json", |c| {
        let inputs = &c["inputs"];
        let expected = &c["expected"];
        if inputs.get("payload").is_some() {
            let payload = encode_ipld(&ipld_from_json(&inputs["payload"]).unwrap());
            let content = content_id_of_bytes(&payload);
            let id = compute_track_id(text(&inputs["id_source"])).unwrap();
            let envelope = Envelope::track(&id, &content, inputs["timestamp"].as_u64().unwrap())
                .map_err(|error| error.to_string())?;
            expect_eq(
                "payload",
                hex::encode(&payload).as_str(),
                text(&expected["payload_cbor_hex"]),
            )?;
            expect_eq("content", content.as_str(), text(&expected["content_cid"]))?;
            expect_eq("envelope id", id.as_str(), text(&expected["envelope_id"]))?;
            expect_eq(
                "envelope",
                hex::encode(encode_ipld(&envelope.to_ipld())).as_str(),
                text(&expected["envelope_cbor_hex"]),
            )
        } else if inputs.get("record").is_some() {
            let record = &inputs["record"];
            let about = AboutRecord::new(text(&record["name"]), record["timestamp"].as_u64().unwrap())
                .map_err(|error| error.to_string())?;
            expect_eq(
                "record",
                hex::encode(encode_ipld(&about.to_ipld())).as_str(),
                text(&expected["record_cbor_hex"]),
            )?;
            expect_eq("operation key", ABOUT_KEY.as_str(), text(&expected["operation_key"]))
        } else if inputs.get("payload_cbor_hex").is_some() {
            let valid = decode_payload(&bytes_of(&inputs["payload_cbor_hex"]))
                .and_then(|payload| validate_track_content(&payload))
                .is_ok();
            expect_eq("valid", valid, expected["valid"].as_bool().unwrap())
        } else {
            let length = inputs["blob_length"].as_u64().unwrap() as usize;
            let bytes = encode_ipld(&ipld_from_json(&json!({ "blob": "x".repeat(length) })).unwrap());
            expect_eq(
                "cbor length",
                bytes.len() as u64,
                expected["cbor_length"].as_u64().unwrap(),
            )?;
            expect_eq(
                "valid",
                record_core::bounds::assert_payload_size(&bytes).is_ok(),
                expected["valid"].as_bool().unwrap(),
            )
        }
    });
}

#[test]
fn library_address_vector() {
    check_file("library-address-vector.json", |c| {
        let inputs = &c["inputs"];
        let expected = &c["expected"];
        if inputs.get("library_type").is_some() {
            let chain = derive_library(
                text(&inputs["public_key_hex"]),
                LibraryType::parse(text(&inputs["library_type"])).unwrap(),
                text(&inputs["discriminator"]),
            )
            .map_err(|error| error.to_string())?;
            expect_eq(
                "write list",
                chain.write_list_object.cid.as_str(),
                text(&expected["write_list_cid"]),
            )?;
            expect_eq(
                "wrapper",
                chain.wrapper_object.cid.as_str(),
                text(&expected["wrapper_cid"]),
            )?;
            expect_eq(
                "manifest",
                chain.manifest_object.cid.as_str(),
                text(&expected["manifest_cid"]),
            )?;
            expect_eq("address", chain.address.as_str(), text(&expected["address"]))
        } else if inputs.get("public_key_hex").is_some() {
            // A chain naming the key, as another implementation might write
            // it, must not resolve.
            let chain = build_raw_ac_chain("library", "recordstore", &[text(&inputs["public_key_hex"]).to_owned()]);
            let blocks: HashMap<String, Vec<u8>> = chain
                .objects()
                .into_iter()
                .map(|object| (object.cid.clone(), object.bytes.clone()))
                .collect();
            let resolves = resolve_ac_chain(&chain.address, |cid| blocks.get(cid).cloned()).is_ok();
            expect_eq("valid", resolves, expected["valid"].as_bool().unwrap())
        } else {
            match parse_library_address(text(&inputs["address"])) {
                Ok(parsed) => {
                    expect_eq("valid", true, expected["valid"].as_bool().unwrap())?;
                    expect_eq(
                        "manifest",
                        parsed.manifest_cid.as_str(),
                        text(&expected["manifest_cid"]),
                    )?;
                    expect_eq("name", parsed.name.as_str(), text(&expected["name"]))
                }
                Err(_) => expect_eq("valid", false, expected["valid"].as_bool().unwrap()),
            }
        }
    });
}

#[test]
fn label_vector() {
    check_file("label-vector.json", |c| {
        let inputs = &c["inputs"];
        let expected = &c["expected"];
        let library = text(&inputs["library"]);
        let mut oplog = Oplog::new(owner_chain(library, library_type_of(library)));
        let entries = inputs["entries"].as_array().unwrap();
        let mut name_of = HashMap::new();
        let mut blocks = Vec::new();
        for entry in entries {
            let hashed = signed(&entry["signed"])?;
            expect_eq("entry hash", hashed.hash.as_str(), text(&entry["entry_hash"]))?;
            name_of.insert(hashed.hash.clone(), text(&entry["name"]).to_owned());
            blocks.push(hashed.bytes);
        }
        let result = oplog.merge(&blocks);
        if !result.rejected.is_empty() {
            return Err(format!("rejected {:?}", result.rejected));
        }
        let label_state: Vec<Value> = oplog
            .current_state()
            .iter()
            .filter_map(|(key, hash)| {
                let pair = label_pair_of(key)?;
                let Operation::Labels { record, .. } = &oplog.entry(hash)?.operation else {
                    return None;
                };
                Some(json!({ "track_id": pair.0, "label": pair.1, "applied": record.applies(&pair) }))
            })
            .collect();
        expect_eq("label state", &Value::Array(label_state), &expected["label_state"])?;
        let tie = expected["label_state"]
            .as_array()
            .unwrap()
            .iter()
            .find(|state| state["label"] == "y")
            .unwrap();
        let key = label_state_key(&(text(&tie["track_id"]).to_owned(), "y".to_owned()));
        let winner = oplog.current_state().get(&key).and_then(|hash| name_of.get(hash));
        expect_eq(
            "tie winner",
            winner.map(String::as_str),
            expected["tie_winner"].as_str(),
        )
    });
}

#[test]
fn current_state_vector() {
    check_file("current-state-vector.json", |c| {
        let inputs = &c["inputs"];
        let expected = &c["expected"];
        let state_key = &inputs["state_key"];
        let label_pair = state_key
            .get("label_pair")
            .map(|pair| (text(&pair[0]).to_owned(), text(&pair[1]).to_owned()));
        let target = match &label_pair {
            Some(pair) => label_state_key(pair),
            None => text(&state_key["envelope_key"]).to_owned(),
        };
        let mut touching = Vec::new();
        for entry in inputs["entries"].as_array().unwrap() {
            let hashed = signed(&entry["signed"])?;
            expect_eq("entry hash", hashed.hash.as_str(), text(&entry["entry_hash"]))?;
            let operation = validate_operation(
                &hashed.entry.payload,
                library_type_of(&hashed.entry.id),
                hashed.entry.key == OWNER,
            )
            .map_err(|error| format!("{}: {error}", entry["name"]))?;
            if operation.state_keys().contains(&target) {
                touching.push((hashed, operation));
            }
        }
        let hashed: Vec<&HashedEntry> = touching.iter().map(|(hashed, _)| hashed).collect();
        let winner = resolve_current_state(hashed.iter().copied()).ok_or("no entry touches the key")?;
        let (_, operation) = touching.iter().find(|(hashed, _)| hashed.hash == winner.hash).unwrap();
        let live = match (&label_pair, operation) {
            (Some(pair), Operation::Labels { record, .. }) => record.applies(pair),
            (Some(_), _) => false,
            (None, operation) => operation.op() == Some(Op::Put),
        };
        expect_eq("winner", winner.hash.as_str(), text(&expected["winner_entry_hash"]))?;
        expect_eq("live", live, expected["live"].as_bool().unwrap())
    });
}

#[test]
fn capability_vector() {
    // The union graph, delivered one entry at a time in case order, one
    // oplog per library.
    let cases = vector_cases("capability-vector.json");
    let mut oplogs: HashMap<String, Oplog> = HashMap::new();
    let mut hash_mismatches = Vec::new();
    for c in &cases {
        let inputs = &c["inputs"];
        // Some entries are malformed on purpose, so the object is encoded
        // as given and the receiver judges the bytes.
        let bytes = encode_ipld(&ipld_from_json(&inputs["signed"]).unwrap());
        if content_id_of_bytes(&bytes) != text(&inputs["entry_hash"]) {
            hash_mismatches.push(c["name"].to_string());
        }
        let address = text(&inputs["signed"]["id"]).to_owned();
        let library_type = LibraryType::parse(text(&inputs["library_type"])).unwrap();
        oplogs
            .entry(address.clone())
            .or_insert_with(|| Oplog::new(owner_chain(&address, library_type)))
            .merge(&[bytes]);
    }
    assert!(hash_mismatches.is_empty(), "entry hashes differ: {hash_mismatches:?}");
    check_file("capability-vector.json", |c| {
        let inputs = &c["inputs"];
        let expected = &c["expected"];
        let hash = text(&inputs["entry_hash"]);
        let oplog = &oplogs[inputs["signed"]["id"].as_str().unwrap()];
        let verdict = if !oplog.contains(hash) {
            "reject"
        } else if oplog.is_inert(hash) {
            "inert"
        } else {
            "accept"
        };
        expect_eq("verdict", verdict, text(&expected["verdict"]))?;
        if let Some(effective) = expected.get("effective") {
            expect_eq("effective", oplog.is_effective(hash), effective.as_bool().unwrap())?;
        }
        Ok(())
    });
}

fn sorted(hashes: impl IntoIterator<Item = String>) -> Value {
    let set: BTreeSet<String> = hashes.into_iter().collect();
    Value::Array(set.into_iter().map(Value::String).collect())
}

fn acceptance_run(run: &Value) -> Value {
    let blocks: HashMap<String, Vec<u8>> = run["chain_blocks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|block| {
            let bytes = bytes_of(block);
            (content_id_of_bytes(&bytes), bytes)
        })
        .collect();
    let Ok(chain) = resolve_ac_chain(text(&run["library_address"]), |cid| blocks.get(cid).cloned()) else {
        return json!({ "library": "refused" });
    };
    let mut oplog = Oplog::new(chain);
    let mut delivered = BTreeSet::new();
    for batch in run["entry_batches"].as_array().unwrap() {
        let blocks: Vec<Vec<u8>> = batch.as_array().unwrap().iter().map(bytes_of).collect();
        delivered.extend(blocks.iter().map(|block| content_id_of_bytes(block)));
        oplog.merge(&blocks);
    }
    let present: Vec<String> = oplog.entries().map(|entry| entry.hash().to_owned()).collect();
    let current_state: serde_json::Map<String, Value> = oplog
        .current_state()
        .iter()
        .map(|(key, hash)| (key.clone(), Value::String(hash.clone())))
        .collect();
    json!({
        "library": "opened",
        "accepted": sorted(present.iter().filter(|hash| !oplog.is_inert(hash)).cloned()),
        "inert": sorted(present.iter().filter(|hash| oplog.is_inert(hash)).cloned()),
        "rejected": sorted(delivered.into_iter().filter(|hash| !oplog.contains(hash))),
        "current_state": current_state,
    })
}

#[test]
fn entry_acceptance_vector() {
    check_file("entry-acceptance-vector.json", |c| {
        let runs = c["inputs"]["runs"].as_array().unwrap();
        let expected = c["expected"]["runs"].as_array().unwrap();
        expect_eq("run count", runs.len(), expected.len())?;
        for (index, (run, expected)) in runs.iter().zip(expected).enumerate() {
            let actual = acceptance_run(run);
            if &actual != expected {
                let differing: Vec<&String> = expected
                    .as_object()
                    .unwrap()
                    .keys()
                    .filter(|field| actual.get(field.as_str()) != expected.get(field.as_str()))
                    .collect();
                return Err(format!(
                    "run {index} differs in {differing:?}: expected {}, got {}",
                    shorten(expected),
                    shorten(&actual)
                ));
            }
        }
        Ok(())
    });
}

fn shorten(value: &Value) -> String {
    let text = value.to_string();
    if text.len() > 600 {
        format!("{}...", &text[..600])
    } else {
        text
    }
}

/// Reads the state of one (type, key) of a merged identity library.
type StateReader = Box<dyn Fn(&str, &str) -> String>;

#[test]
fn meta_log_vector() {
    // The state per (type, key) after merging entries one at a time: a
    // retired library reads "retired", otherwise the current operation.
    let identity_state = |library: &str, entries: &[Value]| -> Result<StateReader, String> {
        let mut oplog = Oplog::new(owner_chain(library, LibraryType::Identity));
        for entry in entries {
            let hashed = signed(&entry["signed"])?;
            let result = oplog.merge(&[hashed.bytes]);
            if let Some((hash, error)) = result.rejected.first() {
                return Err(format!("merge rejected {hash}: {error}"));
            }
        }
        let retired: BTreeSet<String> = identity_library_state(&oplog)
            .libraries
            .iter()
            .filter(|(_, library)| library.retired)
            .map(|(address, _)| {
                IdentityRecord::Library {
                    timestamp: 0,
                    address: address.clone(),
                }
                .key()
            })
            .collect();
        let current: BTreeMap<String, String> = oplog
            .current_state()
            .iter()
            .map(|(key, hash)| {
                let op = match oplog.entry(hash).unwrap().operation.op() {
                    Some(Op::Put) => "PUT",
                    Some(Op::Del) => "DEL",
                    None => "none",
                };
                (key.clone(), op.to_owned())
            })
            .collect();
        Ok(Box::new(move |record_type: &str, key: &str| {
            if record_type == "library" && retired.contains(key) {
                return "retired".to_owned();
            }
            current
                .get(&format!("{record_type}:{key}"))
                .cloned()
                .unwrap_or_else(|| "none".to_owned())
        }))
    };
    check_file("meta-log-vector.json", |c| {
        let inputs = &c["inputs"];
        let expected = &c["expected"];
        if let Some(entries) = inputs.get("entries").and_then(Value::as_array) {
            let library = text(&inputs["library"]);
            let after_all = identity_state(library, entries)?;
            let retiring = entries
                .iter()
                .rposition(|entry| {
                    let payload = &entry["signed"]["payload"];
                    payload["op"] == "DEL" && payload["value"]["type"] == "library"
                })
                .ok_or("no library DEL")?;
            let before = identity_state(library, &entries[..retiring])?;
            for (field, state) in [
                ("current_state", &after_all),
                ("state_before_second_library_retired", &before),
            ] {
                for row in expected[field].as_array().unwrap() {
                    let (record_type, key) = (text(&row["type"]), text(&row["key"]));
                    expect_eq(
                        &format!("{field} {record_type}:{key}"),
                        state(record_type, key).as_str(),
                        text(&row["state"]),
                    )?;
                }
            }
            Ok(())
        } else if let Some(cid) = inputs.get("cid") {
            let canonical = canonical_cid(text(cid)).map_err(|error| error.to_string())?;
            expect_eq("canonical", canonical.as_str(), text(&expected["canonical_cid"]))?;
            expect_eq(
                "pin key",
                IdentityRecord::Pin {
                    timestamp: 0,
                    cid: canonical,
                }
                .key()
                .as_str(),
                text(&expected["pin_key"]),
            )
        } else {
            let payload = ipld_from_json(&inputs["payload"]).unwrap();
            let well_formed = validate_operation(&payload, LibraryType::Identity, true).is_ok();
            expect_eq("well formed", well_formed, expected["well_formed"].as_bool().unwrap())
        }
    });
}

#[test]
fn network_message_vector() {
    check_file("network-message-vector.json", |c| {
        let inputs = &c["inputs"];
        let expected = &c["expected"];
        let message = inputs.get("message");
        if let Some(libraries) = message.and_then(|message| message.get("libraries")) {
            let announcement = Announcement {
                libraries: libraries
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|library| AnnouncedLibrary {
                        address: text(&library["address"]).to_owned(),
                        about: library.get("about").map(announced_entry),
                    })
                    .collect(),
                profiles: message.unwrap()["profiles"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(announced_entry)
                    .collect(),
            };
            let own_count = announcement.libraries.len();
            let bytes = encode_announcement(&announcement, own_count, &BTreeMap::new()).ok_or("does not fit")?;
            expect_eq("json", std::str::from_utf8(&bytes).unwrap(), text(&expected["json"]))?;
            expect_eq(
                "byte length",
                bytes.len() as u64,
                expected["byte_length"].as_u64().unwrap(),
            )?;
            let about = signed(&libraries[0]["about"])?;
            expect_eq("about hash", about.hash.as_str(), text(&expected["about_entry_hash"]))?;
            let profile = signed(&message.unwrap()["profiles"][0])?;
            expect_eq(
                "profile hash",
                profile.hash.as_str(),
                text(&expected["profile_entry_hash"]),
            )
        } else if message.is_some_and(|message| message["type"] == "heads") {
            let heads: Vec<String> = message.unwrap()["heads"]
                .as_array()
                .unwrap()
                .iter()
                .map(|head| text(head).to_owned())
                .collect();
            let batches = encode_heads_batches(&heads);
            expect_eq("message count", batches.len(), 1)?;
            expect_eq(
                "json",
                std::str::from_utf8(&batches[0]).unwrap(),
                text(&expected["json"]),
            )?;
            expect_eq(
                "byte length",
                batches[0].len() as u64,
                expected["byte_length"].as_u64().unwrap(),
            )
        } else if let Some(count) = inputs.get("head_count") {
            let heads: Vec<String> = (0..count.as_u64().unwrap())
                .map(|head| content_id_of_bytes(&encode_ipld(&ipld_from_json(&json!({ "head": head })).unwrap())))
                .collect();
            expect_eq(
                "first head",
                heads.first().unwrap().as_str(),
                text(&inputs["first_head"]),
            )?;
            expect_eq("last head", heads.last().unwrap().as_str(), text(&inputs["last_head"]))?;
            let batches = encode_heads_batches(&heads);
            let messages: Vec<Value> = batches
                .iter()
                .map(|bytes| serde_json::from_slice(bytes).unwrap())
                .collect();
            let one_message = serde_json::to_vec(&json!({ "type": "heads", "heads": heads }))
                .unwrap()
                .len();
            let minimum = one_message.div_ceil(NETWORK_MESSAGE_MAX_BYTES);
            let (last, rest) = messages.split_last().unwrap();
            let concatenated: Vec<String> = messages
                .iter()
                .flat_map(|message| {
                    message["heads"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|head| text(head).to_owned())
                })
                .collect();
            let actual = json!({
                "one_message_byte_length": one_message,
                "max_message_byte_length": NETWORK_MESSAGE_MAX_BYTES,
                "minimum_message_count": minimum,
                "incomplete_on_all_but_last": rest.iter().all(|message| message["incomplete"] == true)
                    && last.get("incomplete").is_none(),
                "concatenated_heads_equal_input": concatenated == heads,
            });
            expect_eq("split", &actual, expected)?;
            expect_eq(
                "every message within the bound",
                batches.iter().all(|bytes| bytes.len() <= NETWORK_MESSAGE_MAX_BYTES),
                true,
            )?;
            expect_eq(
                "message count at least the minimum",
                batches.len() >= minimum.max(2),
                true,
            )
        } else if inputs["kind"] == "about" {
            let address = text(&inputs["address"]);
            let write_list: Vec<String> = inputs["write_list"]
                .as_array()
                .unwrap()
                .iter()
                .map(|key| text(key).to_owned())
                .collect();
            let name = parse_library_address(address).unwrap().name;
            let chain = build_ac_chain(&name, library_type_of(address), &write_list).unwrap();
            expect_eq("derived address", chain.address.as_str(), address)?;
            let blocks: HashMap<String, Vec<u8>> = chain
                .objects()
                .into_iter()
                .map(|object| (object.cid.clone(), object.bytes.clone()))
                .collect();
            let announced = AnnouncedLibrary {
                address: address.to_owned(),
                about: Some(inputs["entry"].clone()),
            };
            let verified =
                verify_announced_library(&announced, |cid| blocks.get(cid).cloned()).ok_or("chain refused")?;
            expect_eq(
                "accepted",
                verified.about.is_some(),
                expected["accepted"].as_bool().unwrap(),
            )
        } else {
            expect_eq(
                "accepted",
                verify_announced_profile(&inputs["entry"]).is_some(),
                expected["accepted"].as_bool().unwrap(),
            )
        }
    });
}

#[test]
fn fingerprint_vector() {
    check_file("fingerprint-vector.json", |c| {
        let fingerprint = text(&c["inputs"]["fingerprint"]);
        let expected = &c["expected"];
        let values = decode_fingerprint(fingerprint)
            .map(|decoded| decoded.values)
            .unwrap_or_default();
        let distinct: BTreeSet<u32> = values.iter().copied().collect();
        let actual = json!({
            // A fingerprint that does not decode rejects the ingest.
            "degenerate": is_degenerate_fingerprint(fingerprint).unwrap_or(true),
            "track_id": compute_track_id(fingerprint).ok(),
            "value_count": values.len(),
            "distinct_count": distinct.len(),
            "most_common_count": most_common_count(&values),
        });
        expect_eq("fingerprint", &actual, expected)
    });
}

#[test]
fn unixfs_vector() {
    check_file("unixfs-vector.json", |c| {
        let inputs = &c["inputs"];
        let expected = &c["expected"];
        let length = inputs["byte_length"].as_u64().unwrap() as usize;
        let modulus = inputs["byte_modulus"].as_u64().unwrap() as usize;
        let input: Vec<u8> = (0..length).map(|i| (i % modulus) as u8).collect();
        let imported = import_file(&input);
        let leaves: Vec<String> = imported
            .blocks
            .iter()
            .filter(|(cid, _)| cid.codec() == record_core::content_id::RAW_CODEC)
            .map(|(cid, _)| to_base58btc(cid))
            .collect();
        let expected_leaves: Vec<String> = expected["leaf_cids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|leaf| text(leaf).to_owned())
            .collect();
        expect_eq("leaves", leaves, expected_leaves)?;
        expect_eq(
            "root block",
            hex::encode(&imported.blocks.last().unwrap().1).as_str(),
            text(&expected["root_block_hex"]),
        )?;
        expect_eq(
            "root",
            to_base58btc(&imported.root).as_str(),
            text(&expected["root_cid"]),
        )
    });
}
