//! Metadata extraction (§6.3, §6.4.1 steps 4-5) through the pinned ffmpeg:
//! its `ffmetadata` dump for the tags, and a stream copy of each attached
//! picture for the artwork, whose bytes come out exactly as embedded.
//!
//! Only the fields §6.3.1 names are persisted. Passthrough of other tags is
//! permitted (MAY) but left out, so the content CID does not depend on what
//! else a file happens to carry.

use std::path::Path;

use serde_json::{json, Map, Value};

use super::decode::{lossless, DecodedAudio};
use super::tools::run_tool;
use super::{IngestCode, IngestError, IngestResult, Toolchain};

/// Every `key=value` of an `ffmetadata` dump, global section first and each
/// `[STREAM]` section after it, with ffmpeg's escapes (`\=`, `\;`, `\#`,
/// `\\`, and a backslash before a newline) undone. Keys are lowercased.
/// A section's `(key, value)` pairs, in order.
pub type Tags = Vec<(String, String)>;

pub fn parse_ffmetadata(text: &str) -> (Tags, Vec<Tags>) {
    let mut global = Vec::new();
    let mut streams: Vec<Vec<(String, String)>> = Vec::new();
    // Section: None global, Some(i) stream i, or a chapter (skipped).
    let mut section: Option<Option<usize>> = Some(None);
    let mut chars = text.chars().peekable();
    let mut line = String::new();
    let mut key: Option<String> = None;
    let mut at_line_start = true;
    fn finish(
        line: &mut String,
        key: &mut Option<String>,
        section: &Option<Option<usize>>,
        global: &mut Tags,
        streams: &mut [Tags],
    ) {
        if let Some(key) = key.take() {
            let pair = (key.to_lowercase(), std::mem::take(line));
            match section {
                Some(None) => global.push(pair),
                Some(Some(index)) => streams[*index].push(pair),
                None => {}
            }
        }
        line.clear();
    }
    while let Some(c) = chars.next() {
        if at_line_start {
            at_line_start = false;
            if c == ';' || c == '#' {
                for skipped in chars.by_ref() {
                    if skipped == '\n' {
                        break;
                    }
                }
                at_line_start = true;
                continue;
            }
            if c == '[' {
                let mut header = String::new();
                for next in chars.by_ref() {
                    if next == '\n' {
                        break;
                    }
                    header.push(next);
                }
                section = if header.trim_end() == "STREAM]" {
                    streams.push(Vec::new());
                    Some(Some(streams.len() - 1))
                } else {
                    None
                };
                at_line_start = true;
                continue;
            }
        }
        match c {
            '\\' => {
                if let Some(escaped) = chars.next() {
                    line.push(escaped);
                }
            }
            '=' if key.is_none() => key = Some(std::mem::take(&mut line)),
            '\n' => {
                finish(&mut line, &mut key, &section, &mut global, &mut streams);
                at_line_start = true;
            }
            _ => line.push(c),
        }
    }
    finish(&mut line, &mut key, &section, &mut global, &mut streams);
    (global, streams)
}

fn text(value: &str) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// `3/12`, `3` or `/12` as `{no, of}`, each null when absent.
fn position(value: &str) -> Option<Value> {
    let (no, of) = value.split_once('/').unwrap_or((value, ""));
    let number = |part: &str| part.trim().parse::<u64>().ok().filter(|n| *n > 0);
    let (no, of) = (number(no), number(of));
    (no.is_some() || of.is_some()).then(|| json!({ "no": no, "of": of }))
}

fn list(value: &str) -> Vec<String> {
    value.split(';').filter_map(text).collect()
}

/// The persisted tags of §6.3.1 from the file's tags (global first, then
/// the first stream's, as Ogg and Opus carry them), with the fingerprint.
pub fn map_tags(global: &[(String, String)], stream: &[(String, String)], fingerprint: &str) -> Map<String, Value> {
    let find = |names: &[&str]| {
        names.iter().find_map(|name| {
            global
                .iter()
                .chain(stream.iter())
                .find(|(key, value)| key == name && text(value).is_some())
                .map(|(_, value)| value.clone())
        })
    };
    let mut tags = Map::new();
    tags.insert("acoustid_fingerprint".into(), Value::from(fingerprint));
    for (field, names) in [
        ("title", &["title"][..]),
        ("artist", &["artist"][..]),
        ("albumartist", &["album_artist", "albumartist", "album artist"][..]),
        ("album", &["album"][..]),
        ("remixer", &["remixer", "remixed_by", "mixartist"][..]),
    ] {
        if let Some(value) = find(names).as_deref().and_then(text) {
            tags.insert(field.into(), Value::from(value));
        }
    }
    let artists = find(&["artists"])
        .map(|value| list(&value))
        .or_else(|| find(&["artist"]).map(|value| list(&value)))
        .filter(|artists| !artists.is_empty());
    if let Some(artists) = artists {
        tags.insert("artists".into(), json!(artists));
    }
    if let Some(bpm) = find(&["bpm", "tbpm"])
        .and_then(|value| value.trim().parse::<f64>().ok())
        .filter(|bpm| bpm.is_finite() && *bpm > 0.0)
    {
        tags.insert("bpm".into(), crate::index::reads::js_number(bpm));
    }
    if let Some(genre) = find(&["genre"])
        .map(|value| list(&value))
        .filter(|genre| !genre.is_empty())
    {
        tags.insert("genre".into(), json!(genre));
    }
    if let Some(track) = find(&["track", "tracknumber"]).and_then(|value| position(&value)) {
        tags.insert("track".into(), track);
    }
    if let Some(disk) = find(&["disc", "disk", "discnumber"]).and_then(|value| position(&value)) {
        tags.insert("disk".into(), disk);
    }
    tags
}

/// The §6.3.2 format fields the listing names; the decoded fields are added
/// once the blob is measured.
pub fn map_audio(decoded: &DecodedAudio) -> Map<String, Value> {
    let info = &decoded.info;
    let mut audio = Map::new();
    if let Some(codec) = &info.codec {
        audio.insert("codec".into(), Value::from(codec.clone()));
        if let Some(lossless) = lossless(codec) {
            audio.insert("lossless".into(), Value::from(lossless));
        }
    }
    if let Some(container) = &info.container {
        audio.insert("container".into(), Value::from(container.clone()));
    }
    if let Some(profile) = &info.codec_profile {
        audio.insert("codecProfile".into(), Value::from(profile.clone()));
    }
    if let Some(rate) = info.sample_rate {
        audio.insert("sampleRate".into(), Value::from(rate));
    }
    if let Some(channels) = info.channels.filter(|channels| *channels > 0) {
        audio.insert("numberOfChannels".into(), Value::from(channels));
    }
    audio
}

/// The decoded fields of §6.3.2 for a blob of `size` bytes.
pub fn decoded_fields(decoded: &DecodedAudio, size: u64) -> Map<String, Value> {
    let duration = decoded.seconds();
    let mut fields = Map::new();
    fields.insert("duration".into(), crate::index::reads::js_number(duration));
    fields.insert("numberOfSamples".into(), Value::from(decoded.samples));
    fields.insert(
        "bitrate".into(),
        crate::index::reads::js_number((size as f64 * 8.0 / duration).round()),
    );
    fields
}

/// The file's tags as `ffmetadata` prints them.
pub async fn read_tags(file_path: &Path, toolchain: &Toolchain) -> IngestResult<(Tags, Vec<Tags>)> {
    let mut args: Vec<&std::ffi::OsStr> = ["-nostdin", "-loglevel", "error", "-i"]
        .iter()
        .map(std::ffi::OsStr::new)
        .collect();
    args.push(file_path.as_os_str());
    args.extend(["-f", "ffmetadata", "-"].iter().map(std::ffi::OsStr::new));
    let output = run_tool(&toolchain.ffmpeg_path, &args).await?;
    if output.exit_code != 0 {
        return Err(IngestError::new(
            IngestCode::NoAudio,
            format!(
                "cannot read audio metadata from {}: {}",
                file_path.display(),
                output.stderr.trim()
            ),
        ));
    }
    Ok(parse_ffmetadata(&String::from_utf8_lossy(&output.stdout)))
}

/// Each attached picture's bytes, in source order (§6.3.3), copied out of
/// the container without re-encoding.
pub async fn read_pictures(file_path: &Path, pictures: &[usize], toolchain: &Toolchain) -> IngestResult<Vec<Vec<u8>>> {
    let mut images = Vec::with_capacity(pictures.len());
    for index in pictures {
        let map = format!("0:v:{index}");
        let mut args: Vec<&std::ffi::OsStr> = ["-nostdin", "-loglevel", "error", "-i"]
            .iter()
            .map(std::ffi::OsStr::new)
            .collect();
        args.push(file_path.as_os_str());
        let copy = ["-map", map.as_str(), "-c", "copy", "-f", "data", "-"];
        args.extend(copy.iter().map(std::ffi::OsStr::new));
        let output = run_tool(&toolchain.ffmpeg_path, &args).await?;
        if output.exit_code != 0 || output.stdout.is_empty() {
            return Err(IngestError::new(
                IngestCode::ToolFailed,
                format!(
                    "ffmpeg could not copy picture {index} of {}: {}",
                    file_path.display(),
                    output.stderr.trim()
                ),
            ));
        }
        images.push(output.stdout);
    }
    Ok(images)
}

fn resolver_text(source: &Map<String, Value>, field: &str) -> Option<String> {
    source.get(field).and_then(Value::as_str).and_then(text)
}

/// `Artist - Title` split at the first hyphen, en dash or em dash between
/// whitespace.
fn split_artist_title(full: &str) -> Option<(String, String)> {
    let chars: Vec<(usize, char)> = full.char_indices().collect();
    for (position, (index, c)) in chars.iter().enumerate() {
        if !matches!(c, '-' | '\u{2013}' | '\u{2014}') || position == 0 {
            continue;
        }
        let before_space = chars[position - 1].1.is_whitespace();
        let after_space = chars.get(position + 1).is_some_and(|(_, next)| next.is_whitespace());
        if !before_space || !after_space {
            continue;
        }
        let artist = full[..*index].trim();
        let title = full[index + c.len_utf8()..].trim();
        if !artist.is_empty() && !title.is_empty() {
            return Some((artist.to_owned(), title.to_owned()));
        }
    }
    None
}

/// §6.4.2 step 5: the first resolver record fills a missing title and
/// artist; the file's tags win.
pub fn with_resolver_tags(mut tags: Map<String, Value>, resolver: &[Map<String, Value>]) -> Map<String, Value> {
    let Some(source) = resolver.first() else {
        return tags;
    };
    let artist = resolver_text(source, "artist");
    let (title, artist) = if let Some(alt_title) = resolver_text(source, "alt_title") {
        (Some(alt_title), artist)
    } else {
        let full = resolver_text(source, "fulltitle");
        match full.as_deref().and_then(split_artist_title) {
            Some((split_artist, title)) => (Some(title), Some(split_artist)),
            None => (full, artist),
        }
    };
    if !tags.contains_key("title") {
        if let Some(title) = title {
            tags.insert("title".into(), Value::from(title));
        }
    }
    if !tags.contains_key("artist") {
        if let Some(artist) = artist {
            tags.insert("artist".into(), Value::from(artist));
        }
    }
    tags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ffmetadata_with_escapes_and_streams() {
        let text = ";FFMETADATA1\ntitle=A \\= B\\;\nartist=Art\nTRACK=3/12\nBPM=120\ncomment=two\\\nlines\n[STREAM]\ngenre=Rock;Pop\n[CHAPTER]\ntitle=skipped\n";
        let (global, streams) = parse_ffmetadata(text);
        assert_eq!(
            global,
            vec![
                ("title".into(), "A = B;".into()),
                ("artist".into(), "Art".into()),
                ("track".into(), "3/12".into()),
                ("bpm".into(), "120".into()),
                ("comment".into(), "two\nlines".into()),
            ]
        );
        assert_eq!(streams, vec![vec![("genre".to_owned(), "Rock;Pop".to_owned())]]);
        let tags = map_tags(&global, &streams[0], "FP");
        assert_eq!(
            Value::Object(tags),
            json!({
                "acoustid_fingerprint": "FP", "title": "A = B;", "artist": "Art", "artists": ["Art"],
                "bpm": 120, "genre": ["Rock", "Pop"], "track": { "no": 3, "of": 12 }
            })
        );
        assert_eq!(
            Value::Object(map_tags(&[], &[], "FP")),
            json!({ "acoustid_fingerprint": "FP" })
        );
    }

    #[test]
    fn resolver_records_fill_missing_title_and_artist() {
        let record = |value: Value| value.as_object().unwrap().clone();
        let empty = Map::new();
        let filled = with_resolver_tags(
            empty.clone(),
            &[record(
                json!({ "fulltitle": "Some Artist \u{2013} Some Title", "artist": "Channel" }),
            )],
        );
        assert_eq!(
            Value::Object(filled),
            json!({ "artist": "Some Artist", "title": "Some Title" })
        );
        let alt = with_resolver_tags(
            empty.clone(),
            &[record(
                json!({ "alt_title": "Alt", "fulltitle": "A - B", "artist": "Channel" }),
            )],
        );
        assert_eq!(Value::Object(alt), json!({ "title": "Alt", "artist": "Channel" }));
        let plain = with_resolver_tags(empty, &[record(json!({ "fulltitle": "No-split here", "artist": "U" }))]);
        assert_eq!(Value::Object(plain), json!({ "title": "No-split here", "artist": "U" }));
        let kept = with_resolver_tags(
            record(json!({ "title": "Mine" })),
            &[record(json!({ "fulltitle": "X - Y" }))],
        );
        assert_eq!(Value::Object(kept), json!({ "title": "Mine", "artist": "X" }));
    }
}
