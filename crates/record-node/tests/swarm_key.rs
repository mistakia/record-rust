//! The compiled swarm key equals the key block in spec §5.5.1, read from the
//! record-docs checkout RECORD_DOCS_DIR names, as for record-core's vector tests.

use std::path::PathBuf;

use record_node::net::transport::{record_swarm_key, RECORD_SWARM_KEY};

fn record_docs_dir() -> PathBuf {
    std::env::var("RECORD_DOCS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../record-docs"))
}

/// The fenced block inside §5.5.1 whose first line is the key-file header,
/// with the list indentation removed.
fn spec_swarm_key() -> String {
    let path = record_docs_dir().join("spec/5-network-protocol.md");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    let section = text
        .split("\n### ")
        .find(|section| section.starts_with("5.5.1 "))
        .expect("spec chapter 5 has a §5.5.1");
    let mut lines = section.lines().map(str::trim);
    lines
        .by_ref()
        .find(|line| *line == "/key/swarm/psk/1.0.0/")
        .expect("§5.5.1 carries the swarm key block");
    let mut key = vec!["/key/swarm/psk/1.0.0/"];
    key.extend(lines.take_while(|line| !line.starts_with("```")));
    key.join("\n")
}

#[test]
fn compiled_swarm_key_equals_the_spec_key() {
    assert_eq!(RECORD_SWARM_KEY, spec_swarm_key());
    record_swarm_key();
}
