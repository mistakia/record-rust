//! record-resolver `test/format.test.ts`, against the recorded yt-dlp output
//! in `testdata/yt-dlp/`.

use std::collections::HashSet;

use serde_json::{json, Map, Value};

use super::load_fixture;
use crate::resolver::{format_entry, to_resolver_entry, SPEC_FIELDS};

fn format_fixture(name: &str) -> Vec<Option<Map<String, Value>>> {
    load_fixture(name).iter().map(format_entry).collect()
}

fn object(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

fn base() -> Value {
    json!({ "extractor": "youtube", "id": "abc", "url": "https://media.invalid/a.m4a" })
}

fn with(fields: Value) -> Value {
    let mut out = base();
    for (key, value) in fields.as_object().unwrap() {
        out[key] = value.clone();
    }
    out
}

#[test]
fn soundcloud_track_maps_every_field() {
    assert_eq!(
        format_fixture("soundcloud-track"),
        vec![Some(object(json!({
            "extractor": "soundcloud",
            "id": "21792171",
            "url": "https://media.invalid/soundcloud/21792171.mp3",
            "fulltitle": "WITH YOU, FRIENDS (LONG DRIVE)",
            "thumbnail": "https://i1.sndcdn.com/artworks-000008793437-pgni6l-original.jpg",
            "artist": "Skrillex",
            "alt_title": "WITH YOU, FRIENDS (LONG DRIVE)",
            "upload_date": "20110824",
            "webpage_url": "https://soundcloud.com/skrillex/with-you-friends-long-drive",
            "duration": 389.07,
            "ext": "mp3",
            "http_headers": { "User-Agent": "record-resolver-fixture", "Accept": "*/*" }
        })))]
    );
}

#[test]
fn youtube_video_falls_back_to_the_uploader_for_artist_and_omits_alt_title() {
    let entry = format_fixture("youtube-video").remove(0).unwrap();
    for (key, value) in [
        ("extractor", json!("youtube")),
        ("id", json!("iODdvJGpfIA")),
        ("artist", json!("jaleckmichdochfett")),
        ("upload_date", json!("20081031")),
        ("duration", json!(262)),
        ("ext", json!("m4a")),
    ] {
        assert_eq!(entry.get(key), Some(&value), "{key}");
    }
    assert!(!entry.contains_key("alt_title"));
}

#[test]
fn bandcamp_lowercases_the_extractor_and_keeps_unicode_titles_intact() {
    let entry = format_fixture("bandcamp-track").remove(0).unwrap();
    assert_eq!(entry["extractor"], "bandcamp");
    assert_eq!(entry["id"], "1812978515");
    assert_eq!(
        entry["alt_title"],
        "youtube-dl \"'/\\ä↭ - youtube-dl test song \"'/\\ä↭"
    );
}

#[test]
fn mixcloud_trims_a_trailing_space_from_artist() {
    let entry = format_fixture("mixcloud-show").remove(0).unwrap();
    assert_eq!(entry["extractor"], "mixcloud");
    assert_eq!(
        entry["artist"],
        "Freeform Five feat. feat. R, Omid 16B, Miyagi, Gardens Of God, BLAMMA! BLAMMA! FEAT. KRISTINA TRAIN"
    );
}

#[test]
fn every_recorded_entry_has_a_unique_extractor_and_id_and_a_url() {
    let entries: Vec<Map<String, Value>> = [
        "youtube-video",
        "soundcloud-track",
        "bandcamp-track",
        "mixcloud-show",
        "bandcamp-album",
    ]
    .iter()
    .flat_map(|name| format_fixture(name))
    .map(|entry| entry.expect("formats"))
    .collect();
    assert_eq!(entries.len(), 26);
    for entry in &entries {
        assert!(entry["url"].as_str().unwrap().starts_with("https://"));
    }
    let keys: HashSet<String> = entries
        .iter()
        .map(|entry| format!("{}\0{}", entry["extractor"], entry["id"]))
        .collect();
    assert_eq!(keys.len(), entries.len());
}

#[test]
fn omits_absent_null_and_empty_optional_fields() {
    let entry = format_entry(&with(
        json!({ "title": null, "thumbnail": "", "artist": "   ", "duration": null }),
    ))
    .unwrap();
    assert_eq!(entry, object(base()));
    let mut keys: Vec<&String> = entry.keys().collect();
    keys.sort();
    assert_eq!(keys, ["extractor", "id", "url"]);
}

#[test]
fn falls_back_from_extractor_to_extractor_key_lowercased() {
    let url = base()["url"].clone();
    assert_eq!(
        format_entry(&json!({ "extractor_key": "Bandcamp", "id": "1", "url": url })).unwrap()["extractor"],
        "bandcamp"
    );
    assert_eq!(
        format_entry(&json!({ "extractor": "SoundCloud", "extractor_key": "Other", "id": "1", "url": url })).unwrap()
            ["extractor"],
        "soundcloud"
    );
}

#[test]
fn coerces_a_numeric_id_to_a_string() {
    assert_eq!(format_entry(&with(json!({ "id": 12345 }))).unwrap()["id"], "12345");
}

#[test]
fn prefers_fulltitle_over_title_and_alt_title_over_track() {
    let entry = format_entry(&with(
        json!({ "fulltitle": "Full", "title": "Short", "track": "Track" }),
    ))
    .unwrap();
    assert_eq!(
        (&entry["fulltitle"], &entry["alt_title"]),
        (&json!("Full"), &json!("Track"))
    );
    let entry = format_entry(&with(json!({ "title": "Short", "alt_title": "Alt", "track": "Track" }))).unwrap();
    assert_eq!(
        (&entry["fulltitle"], &entry["alt_title"]),
        (&json!("Short"), &json!("Alt"))
    );
}

#[test]
fn derives_artist_from_artist_then_artists_then_creator_then_uploader() {
    let artist = |fields: Value| format_entry(&with(fields)).unwrap()["artist"].clone();
    assert_eq!(artist(json!({ "artists": ["A", "B"], "uploader": "U" })), "A, B");
    assert_eq!(artist(json!({ "creator": "C", "uploader": "U" })), "C");
    assert_eq!(artist(json!({ "uploader": "U" })), "U");
}

#[test]
fn keeps_only_a_finite_non_negative_numeric_duration() {
    assert_eq!(format_entry(&with(json!({ "duration": 0 }))).unwrap()["duration"], 0);
    assert!(!format_entry(&with(json!({ "duration": "12" })))
        .unwrap()
        .contains_key("duration"));
    assert!(!format_entry(&with(json!({ "duration": -1 })))
        .unwrap()
        .contains_key("duration"));
    // JSON has no NaN; serde_json turns a non-finite f64 into null.
    assert!(!format_entry(&with(json!({ "duration": f64::NAN })))
        .unwrap()
        .contains_key("duration"));
}

#[test]
fn keeps_only_string_valued_http_headers() {
    assert_eq!(
        format_entry(&with(json!({ "http_headers": { "A": "x", "B": 2 } }))).unwrap()["http_headers"],
        json!({ "A": "x" })
    );
    assert!(!format_entry(&with(json!({ "http_headers": { "B": 2 } })))
        .unwrap()
        .contains_key("http_headers"));
}

#[test]
fn rejects_an_entry_missing_extractor_id_or_url() {
    let url = base()["url"].clone();
    assert!(format_entry(&json!({ "id": "abc", "url": url })).is_none());
    assert!(format_entry(&json!({ "extractor": "youtube", "url": url })).is_none());
    assert!(format_entry(&json!({ "extractor": "youtube", "id": "abc" })).is_none());
    assert!(format_entry(&with(json!({ "id": "" }))).is_none());
}

#[test]
fn rejects_a_non_object() {
    assert!(format_entry(&Value::Null).is_none());
    assert!(format_entry(&json!("x")).is_none());
    assert!(format_entry(&json!([base()])).is_none());
}

#[test]
fn to_resolver_entry_strips_url_ext_and_http_headers_and_keeps_every_spec_field() {
    let resolved = format_fixture("soundcloud-track").remove(0).unwrap();
    let persisted = to_resolver_entry(&resolved);
    for key in ["url", "ext", "http_headers"] {
        assert!(!persisted.contains_key(key), "{key}");
    }
    assert_eq!(
        persisted,
        object(json!({
            "extractor": "soundcloud",
            "id": "21792171",
            "fulltitle": "WITH YOU, FRIENDS (LONG DRIVE)",
            "thumbnail": "https://i1.sndcdn.com/artworks-000008793437-pgni6l-original.jpg",
            "artist": "Skrillex",
            "alt_title": "WITH YOU, FRIENDS (LONG DRIVE)",
            "upload_date": "20110824",
            "webpage_url": "https://soundcloud.com/skrillex/with-you-friends-long-drive",
            "duration": 389.07
        }))
    );
}

#[test]
fn to_resolver_entry_drops_keys_outside_the_spec_shape() {
    let carrying_extra = object(
        json!({ "extractor": "youtube", "id": "abc", "url": "https://x.invalid", "formats": [], "cookies": "secret" }),
    );
    let persisted = to_resolver_entry(&carrying_extra);
    assert!(persisted.keys().all(|key| SPEC_FIELDS.contains(&key.as_str())));
    assert_eq!(persisted, object(json!({ "extractor": "youtube", "id": "abc" })));
}

#[test]
fn every_recorded_entry_persists_with_spec_keys_only() {
    for resolved in format_fixture("bandcamp-album") {
        let persisted = to_resolver_entry(&resolved.expect("formats"));
        assert!(persisted.keys().all(|key| SPEC_FIELDS.contains(&key.as_str())));
    }
}
