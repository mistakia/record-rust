//! The audio pipeline smoke vector (`audio-pipeline-smoke.json`, F7, spec
//! §6.1.5, §6.2.4, §6.4.1) through this node's ingest steps, with the pinned
//! ffmpeg 9.1 and fpcalc 1.6.2 found on PATH (record-node's
//! `cli/fetch-toolchain.sh` installs them). As in the conformance suite, a
//! missing or unpinned tool fails the test rather than skipping it.
//! RECORD_DOCS_DIR names the record-docs checkout, as for record-core's
//! vector tests.

#![cfg(feature = "ingest")]

use std::path::PathBuf;

use record_core::content_id::to_base58btc;
use record_core::records::compute_track_id;
use record_core::unixfs::import_file;
use record_node::ingest::{compute_fingerprint, strip_tags, verify_toolchain, FPCALC_ARGS, STRIP_ARGS};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn record_docs_dir() -> PathBuf {
    std::env::var("RECORD_DOCS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../record-docs"))
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item.as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn audio_pipeline_smoke_vector() {
    let docs = record_docs_dir();
    let path = docs.join("spec/fixtures/vectors/audio-pipeline-smoke.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    let file: Value = serde_json::from_str(&text).unwrap();
    let cases = file["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    let toolchain = verify_toolchain("ffmpeg", "fpcalc")
        .await
        .unwrap_or_else(|error| panic!("the pinned ffmpeg 9.1 and fpcalc 1.6.2 must be on PATH: {error}"));
    for case in cases {
        let (inputs, expected) = (&case["inputs"], &case["expected"]);
        assert_eq!(inputs["toolchain"]["ffmpeg"], "9.1");
        assert_eq!(inputs["toolchain"]["fpcalc"], "1.6.2");
        // The node's flags are the vector's.
        assert_eq!(strings(&inputs["fpcalc_flags"]), FPCALC_ARGS.to_vec());
        let strip_flags = strings(&inputs["tag_strip_flags"]);
        assert!(strip_flags.ends_with(&STRIP_ARGS.map(str::to_owned)), "{strip_flags:?}");
        let source = docs.join("spec/fixtures").join(inputs["source_file"].as_str().unwrap());
        let source_bytes = std::fs::read(&source).unwrap();
        assert_eq!(sha256_hex(&source_bytes), expected["source_sha256"], "source");

        // ffmpeg with source_flags regenerates the committed source exactly.
        let temp = tempfile::tempdir().unwrap();
        let regenerated = temp.path().join("regenerated.flac");
        let status = std::process::Command::new(&toolchain.ffmpeg_path)
            .args(strings(&inputs["source_flags"]))
            .arg(&regenerated)
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(
            sha256_hex(&std::fs::read(&regenerated).unwrap()),
            expected["source_sha256"],
            "regenerated source"
        );

        // Steps 1-2: the fingerprint and track id.
        let fingerprint = compute_fingerprint(&source, &toolchain).await.unwrap();
        assert_eq!(fingerprint, expected["fingerprint"].as_str().unwrap(), "fingerprint");
        assert_eq!(
            compute_track_id(&fingerprint).unwrap(),
            expected["track_id"],
            "track id"
        );

        // Steps 6-7: the tag-stripped copy and its unixfs-v1-2025 CID.
        let stripped = temp.path().join("stripped.flac");
        strip_tags(&source, &stripped, &toolchain).await.unwrap();
        let stripped_bytes = std::fs::read(&stripped).unwrap();
        assert_eq!(
            sha256_hex(&stripped_bytes),
            expected["stripped_audio_sha256"],
            "stripped audio"
        );
        assert_eq!(
            to_base58btc(&import_file(&stripped_bytes).root),
            expected["audio_cid"].as_str().unwrap(),
            "audio cid"
        );
        println!("audio-pipeline-smoke.json: {} passed", case["name"]);
    }
}
