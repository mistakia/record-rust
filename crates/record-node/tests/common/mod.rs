//! Shared by the storage tests: the committed record-node 908a4fb fixture,
//! always copied to a temporary directory before it is opened.

#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};

use record_node::store::{DataDir, DataPaths};
use serde_json::Value;

pub fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/data-dir")
}

pub fn expected() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/data-dir.expected.json");
    serde_json::from_slice(&fs::read(path).expect("expected values")).expect("expected values parse")
}

pub fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// A temporary copy of the fixture data directory; the copy lives as long as
/// the returned guard.
pub fn fixture_copy() -> (tempfile::TempDir, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path().join("data");
    copy_dir(&fixture_dir(), &data_dir);
    (temp, data_dir)
}

pub fn open(data_dir: &Path, index_dir: Option<PathBuf>) -> DataDir {
    DataDir::open(DataPaths::new(data_dir, index_dir)).expect("the fixture opens")
}

pub fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item.as_str().unwrap().to_owned())
        .collect()
}
