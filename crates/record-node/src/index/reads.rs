//! Chapter 7 reads over the query index: track lists and single tracks with
//! their labels, resolvers and listens, label counts, a library's label
//! state, and listen history. The statements are record-node 908a4fb's
//! (`src/query-db/queries.ts`) over the same schema, without its count cache
//! and its index-walk planning, which change speed and not answers.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::types::Value as SqlValue;
use rusqlite::{params_from_iter, Connection, OptionalExtension, Row};
use serde_json::{json, Map, Value};

use super::QueryIndex;
use crate::store::StoreResult;

pub const DEFAULT_LIMIT: i64 = 100;
pub const MAX_LIMIT: i64 = 500;
pub const TRACK_SORTS: [&str; 8] = [
    "title",
    "artist",
    "album",
    "bpm",
    "duration",
    "bitrate",
    "listen_count",
    "added_at",
];
/// A trigram index matches a substring of at least three characters; a
/// shorter query falls back to a LIKE scan.
const TRIGRAM: usize = 3;

/// The sort key over the candidate row `t`, and the column whose nulls sort
/// last in both directions.
fn sort_key(sort: &str) -> (&'static str, Option<&'static str>) {
    match sort {
        "title" => ("t.title COLLATE NOCASE", Some("t.title")),
        "artist" => ("t.artist COLLATE NOCASE", Some("t.artist")),
        "album" => ("t.album COLLATE NOCASE", Some("t.album")),
        "bpm" => ("t.bpm", Some("t.bpm")),
        "duration" => ("t.duration_seconds", Some("t.duration_seconds")),
        "bitrate" => ("t.bitrate", Some("t.bitrate")),
        "listen_count" => ("t.listen_count", None),
        _ => ("t.added_at_ms", None),
    }
}

/// Positional statement parameters, handed out as `?N`.
#[derive(Default)]
struct Parameters(Vec<SqlValue>);

impl Parameters {
    fn push(&mut self, value: impl Into<SqlValue>) -> String {
        self.0.push(value.into());
        format!("?{}", self.0.len())
    }

    fn json(&mut self, value: &impl serde::Serialize) -> String {
        self.push(serde_json::to_string(value).expect("json serialises"))
    }
}

/// A track as GET /tracks lists it, before the node's pin set is applied.
#[derive(Clone, Debug, PartialEq)]
pub struct TrackView {
    pub id: String,
    /// Fields in the reference node's order, `audio_cid` and
    /// `audio_size_bytes` last; `None` while the content payload is missing.
    pub fields: Map<String, Value>,
    pub audio_cid: Option<String>,
    pub audio_size_bytes: Option<i64>,
    pub resolvers: Vec<Value>,
}

impl TrackView {
    /// The API Track (7-http-api.yaml), or `None` while its content payload
    /// is not stored.
    pub fn to_api(&self, pins: &BTreeSet<String>) -> Option<Value> {
        let audio_cid = self.audio_cid.as_ref()?;
        let audio_size_bytes = self.audio_size_bytes?;
        let mut track = self.fields.clone();
        let canonical = record_core::content_id::canonical_cid(audio_cid).ok();
        let is_pinned = !pins.is_empty() && canonical.is_some_and(|cid| pins.contains(&cid));
        track.insert("audio_cid".into(), Value::from(audio_cid.clone()));
        track.insert("audio_size_bytes".into(), Value::from(audio_size_bytes));
        track.insert("is_pinned".into(), Value::Bool(is_pinned));
        track.insert("resolvers".into(), Value::Array(self.resolvers.clone()));
        Some(Value::Object(track))
    }
}

/// A JavaScript number as JSON: an integral value prints without a fraction.
pub fn js_number(number: f64) -> Value {
    if number.fract() == 0.0 && number.abs() < 9_007_199_254_740_992.0 {
        Value::from(number as i64)
    } else {
        Value::from(number)
    }
}

fn nullable_number(row: &Row, column: &str) -> rusqlite::Result<Value> {
    Ok(match row.get::<_, Option<f64>>(column)? {
        Some(number) => js_number(number),
        None => Value::Null,
    })
}

fn nullable_text(row: &Row, column: &str) -> rusqlite::Result<Value> {
    Ok(row
        .get::<_, Option<String>>(column)?
        .map(Value::from)
        .unwrap_or(Value::Null))
}

fn json_strings(row: &Row, column: &str) -> rusqlite::Result<Value> {
    let text: String = row.get(column)?;
    Ok(serde_json::from_str(&text).unwrap_or(Value::Array(Vec::new())))
}

struct RawTrack {
    library_address: String,
    track_id: String,
    columns: Vec<(&'static str, Value)>,
    audio_cid: Option<String>,
    audio_size_bytes: Option<i64>,
    added_at_ms: i64,
}

const TRACK_COLUMNS: &str = "library_address, track_id, content_cid, audio_cid, audio_size_bytes, title, artist, artists, \
     album, album_artist, remixer, genre, bpm, duration_seconds, bitrate, codec, sample_rate, lossless, artwork, added_at_ms";

fn raw_track(row: &Row) -> rusqlite::Result<RawTrack> {
    let lossless = match row.get::<_, Option<i64>>("lossless")? {
        Some(flag) => Value::Bool(flag != 0),
        None => Value::Null,
    };
    Ok(RawTrack {
        library_address: row.get("library_address")?,
        track_id: row.get("track_id")?,
        audio_cid: row.get("audio_cid")?,
        audio_size_bytes: row.get("audio_size_bytes")?,
        added_at_ms: row.get("added_at_ms")?,
        columns: vec![
            ("content_cid", Value::from(row.get::<_, String>("content_cid")?)),
            ("title", nullable_text(row, "title")?),
            ("artist", nullable_text(row, "artist")?),
            ("artists", json_strings(row, "artists")?),
            ("album", nullable_text(row, "album")?),
            ("album_artist", nullable_text(row, "album_artist")?),
            ("remixer", nullable_text(row, "remixer")?),
            ("genre", json_strings(row, "genre")?),
            ("bpm", nullable_number(row, "bpm")?),
            ("duration_seconds", nullable_number(row, "duration_seconds")?),
            ("bitrate", nullable_number(row, "bitrate")?),
            ("codec", nullable_text(row, "codec")?),
            ("sample_rate", nullable_number(row, "sample_rate")?),
            ("lossless", lossless),
            ("artwork", json_strings(row, "artwork")?),
        ],
    })
}

/// The libraries whose labels count, as a subquery: the given ones, or
/// every library the index holds.
fn label_scope(parameters: &mut Parameters, label_libraries: Option<&[String]>) -> String {
    match label_libraries {
        None => "SELECT library_address FROM library_heads UNION SELECT library_address FROM library_totals".to_owned(),
        Some(libraries) => format!("SELECT value FROM json_each({})", parameters.json(&libraries)),
    }
}

/// Whether `t` represents its track id across the scoped libraries: the
/// requestor's own library first, then the lowest address.
fn representative(parameters: &mut Parameters, own: &[String], scope: Option<&[String]>) -> String {
    let own = parameters.json(&own);
    let scope = scope.map(|scope| parameters.json(&scope));
    let in_scope = |alias: &str| {
        scope
            .as_ref()
            .map(|scope| format!("AND {alias}.library_address IN (SELECT value FROM json_each({scope}))"))
            .unwrap_or_default()
    };
    let rank = |alias: &str| {
        format!("(NOT {alias}.library_address IN (SELECT value FROM json_each({own})), {alias}.library_address)")
    };
    format!(
        "TRUE {} AND NOT EXISTS (SELECT 1 FROM tracks AS o WHERE o.track_id = t.track_id {} AND {} < {})",
        in_scope("t"),
        in_scope("o"),
        rank("o"),
        rank("t")
    )
}

fn query_raw(connection: &Connection, sql: &str, parameters: Parameters) -> rusqlite::Result<Vec<RawTrack>> {
    let mut statement = connection.prepare(sql)?;
    let rows = statement
        .query_map(params_from_iter(parameters.0), raw_track)?
        .collect();
    rows
}

/// One listened track id: its listen timestamps, newest first, and the
/// track when an indexed library holds it.
pub type ListenGroup = (String, Vec<i64>, Option<TrackView>);

pub struct ListTracks<'a> {
    pub own_library_addresses: &'a [String],
    pub library_addresses: Option<&'a [String]>,
    pub label_libraries: Option<&'a [String]>,
    pub tags: &'a [String],
    pub tag_groups: &'a [Vec<String>],
    pub query: Option<&'a str>,
    pub shuffle: bool,
    pub sort: &'a str,
    pub descending: bool,
    pub offset: i64,
    pub limit: i64,
}

fn like_pattern(query: &str) -> String {
    let mut escaped = String::with_capacity(query.len() + 2);
    escaped.push('%');
    for character in query.chars() {
        if matches!(character, '\\' | '%' | '_') {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped.push('%');
    escaped
}

impl QueryIndex {
    /// Labels, resolvers, listens and ownership for a page of rows.
    fn hydrate(
        &self,
        rows: Vec<RawTrack>,
        own: &[String],
        scope: Option<&[String]>,
        label_libraries: Option<&[String]>,
        with_timestamps: bool,
    ) -> StoreResult<Vec<TrackView>> {
        let connection = self.connection();
        let ids: Vec<&str> = rows.iter().map(|row| row.track_id.as_str()).collect();
        let mut parameters = Parameters::default();
        let ids_json = parameters.json(&ids);
        let labels_from = label_scope(&mut parameters, label_libraries);
        let mut tags: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        {
            let mut statement = connection.prepare(&format!(
                "SELECT track_id, library_address, tag FROM tags
                 WHERE track_id IN (SELECT value FROM json_each({ids_json})) AND library_address IN ({labels_from})
                 ORDER BY track_id, library_address, tag"
            ))?;
            let mut query = statement.query(params_from_iter(parameters.0))?;
            while let Some(row) = query.next()? {
                tags.entry(row.get(0)?)
                    .or_default()
                    .push(json!({ "library_address": row.get::<_, String>(1)?, "tag": row.get::<_, String>(2)? }));
            }
        }
        let keys: Vec<[&str; 2]> = rows
            .iter()
            .map(|row| [row.library_address.as_str(), row.track_id.as_str()])
            .collect();
        let mut resolvers: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        {
            let mut statement = connection.prepare(
                "SELECT track_id, extractor, id, fulltitle, thumbnail, artist, alt_title, upload_date, webpage_url, duration_seconds
                 FROM resolvers WHERE (library_address, track_id) IN (SELECT value ->> 0, value ->> 1 FROM json_each(?1))
                 ORDER BY extractor, id",
            )?;
            let mut query = statement.query([serde_json::to_string(&keys).expect("json")])?;
            while let Some(row) = query.next()? {
                let mut entry = Map::new();
                entry.insert("extractor".into(), Value::from(row.get::<_, String>(1)?));
                entry.insert("id".into(), Value::from(row.get::<_, String>(2)?));
                for (index, field) in [
                    "fulltitle",
                    "thumbnail",
                    "artist",
                    "alt_title",
                    "upload_date",
                    "webpage_url",
                ]
                .iter()
                .enumerate()
                {
                    if let Some(text) = row.get::<_, Option<String>>(index + 3)? {
                        entry.insert((*field).into(), Value::from(text));
                    }
                }
                if let Some(duration) = row.get::<_, Option<f64>>(9)? {
                    entry.insert("duration".into(), js_number(duration));
                }
                resolvers.entry(row.get(0)?).or_default().push(Value::Object(entry));
            }
        }
        let ids_text = serde_json::to_string(&ids).expect("json");
        let mut listens: BTreeMap<String, Vec<i64>> = BTreeMap::new();
        {
            let mut statement = connection.prepare(
                "SELECT track_id, timestamp FROM listens WHERE track_id IN (SELECT value FROM json_each(?1))
                 ORDER BY timestamp DESC, entry_hash",
            )?;
            let mut query = statement.query([&ids_text])?;
            while let Some(row) = query.next()? {
                listens.entry(row.get(0)?).or_default().push(row.get(1)?);
            }
        }
        let mut holders: BTreeMap<String, Vec<String>> = BTreeMap::new();
        {
            let scope_json = scope.map(|scope| serde_json::to_string(scope).expect("json"));
            let sql = format!(
                "SELECT track_id, library_address FROM tracks WHERE track_id IN (SELECT value FROM json_each(?1)) {}
                 ORDER BY track_id, library_address",
                if scope_json.is_some() {
                    "AND library_address IN (SELECT value FROM json_each(?2))"
                } else {
                    ""
                }
            );
            let mut statement = connection.prepare(&sql)?;
            let values: Vec<&str> = std::iter::once(ids_text.as_str())
                .chain(scope_json.as_deref())
                .collect();
            let mut query = statement.query(params_from_iter(values))?;
            while let Some(row) = query.next()? {
                holders.entry(row.get(0)?).or_default().push(row.get(1)?);
            }
        }
        let mut owned = BTreeSet::new();
        {
            let mut statement = connection.prepare(
                "SELECT track_id FROM tracks WHERE library_address IN (SELECT value FROM json_each(?1))
                 AND track_id IN (SELECT value FROM json_each(?2))",
            )?;
            let mut query = statement.query([serde_json::to_string(own).expect("json"), ids_text.clone()])?;
            while let Some(row) = query.next()? {
                owned.insert(row.get::<_, String>(0)?);
            }
        }
        Ok(rows
            .into_iter()
            .map(|row| {
                let id = row.track_id.clone();
                let timestamps = listens.remove(&id).unwrap_or_default();
                let mut fields = Map::new();
                fields.insert("id".into(), Value::from(id.clone()));
                fields.insert(
                    "library_addresses".into(),
                    json!(holders.get(&id).cloned().unwrap_or_default()),
                );
                for (name, value) in row.columns {
                    fields.insert(name.into(), value);
                }
                fields.insert("tags".into(), Value::Array(tags.remove(&id).unwrap_or_default()));
                fields.insert("listen_count".into(), Value::from(timestamps.len()));
                if with_timestamps {
                    fields.insert("listen_timestamps_ms".into(), json!(timestamps));
                }
                fields.insert("have_track".into(), Value::Bool(owned.contains(&id)));
                fields.insert("added_at_ms".into(), Value::from(row.added_at_ms));
                TrackView {
                    id: id.clone(),
                    fields,
                    audio_cid: row.audio_cid,
                    audio_size_bytes: row.audio_size_bytes,
                    resolvers: resolvers.remove(&id).unwrap_or_default(),
                }
            })
            .collect())
    }

    /// GET /tracks: one item per track id in scope, with the unpaged total.
    pub fn list_tracks(&self, input: &ListTracks<'_>) -> StoreResult<(Vec<TrackView>, i64)> {
        let connection = self.connection();
        let query = input.query.filter(|query| !query.is_empty());
        let indexed = query.is_some_and(|query| query.chars().count() >= TRIGRAM);
        let mut groups: Vec<Vec<String>> = Vec::new();
        for tag in input.tags.iter().collect::<BTreeSet<_>>() {
            groups.push(vec![tag.clone()]);
        }
        for group in input.tag_groups {
            groups.push(group.iter().cloned().collect::<BTreeSet<_>>().into_iter().collect());
        }
        let mut parameters = Parameters::default();
        let mut filters = vec![representative(
            &mut parameters,
            input.own_library_addresses,
            input.library_addresses,
        )];
        if let Some(query) = query {
            if indexed {
                let phrase = parameters.push(format!("\"{}\"", query.replace('"', "\"\"")));
                filters.push(format!(
                    "(t.library_address, t.track_id) IN (SELECT k.library_address, k.track_id FROM track_search AS s
                       JOIN track_search_keys AS k ON k.id = s.rowid WHERE track_search MATCH {phrase})"
                ));
            } else {
                let pattern = parameters.push(like_pattern(query));
                filters.push(format!(
                    "(t.title LIKE {pattern} ESCAPE '\\' OR t.artist LIKE {pattern} ESCAPE '\\' \
                     OR t.album LIKE {pattern} ESCAPE '\\' OR t.remixer LIKE {pattern} ESCAPE '\\')"
                ));
            }
        }
        for group in &groups {
            let labels_from = label_scope(&mut parameters, input.label_libraries);
            let group = parameters.json(group);
            filters.push(format!(
                "t.track_id IN (SELECT track_id FROM tags WHERE library_address IN ({labels_from})
                   AND tag IN (SELECT value FROM json_each({group})))"
            ));
        }
        let filter = filters.join(" AND ");
        let total: i64 = {
            let mut statement = connection.prepare(&format!("SELECT count(*) FROM tracks AS t WHERE {filter}"))?;
            statement.query_row(params_from_iter(parameters.0.clone()), |row| row.get(0))?
        };
        let direction = if input.descending { "DESC" } else { "ASC" };
        let order = if input.shuffle {
            "random()".to_owned()
        } else {
            let (key, nullable) = sort_key(input.sort);
            match nullable {
                // Non-null keys first, then the null-key rows by track id.
                Some(column) => format!("({column} IS NULL), {key} {direction}, t.track_id {direction}"),
                None => format!("{key} {direction}, t.track_id {direction}"),
            }
        };
        let limit = parameters.push(input.limit);
        let offset = parameters.push(input.offset);
        let rows = query_raw(
            connection,
            &format!(
                "SELECT {} FROM tracks AS t WHERE {filter} ORDER BY {order} LIMIT {limit} OFFSET {offset}",
                TRACK_COLUMNS
                    .split(", ")
                    .map(|column| format!("t.{}", column.trim()))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            parameters,
        )?;
        let tracks = self.hydrate(
            rows,
            input.own_library_addresses,
            input.library_addresses,
            input.label_libraries,
            false,
        )?;
        Ok((tracks, total))
    }

    /// One track by id with its listen timestamps, when a scoped library
    /// holds it.
    pub fn get_track(
        &self,
        track_id: &str,
        own: &[String],
        scope: Option<&[String]>,
        label_libraries: Option<&[String]>,
    ) -> StoreResult<Option<TrackView>> {
        let mut parameters = Parameters::default();
        let id = parameters.push(track_id.to_owned());
        let filter = representative(&mut parameters, own, scope);
        let rows = query_raw(
            self.connection(),
            &format!(
                "SELECT {} FROM tracks AS t WHERE t.track_id = {id} AND {filter}",
                TRACK_COLUMNS
                    .split(", ")
                    .map(|column| format!("t.{}", column.trim()))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            parameters,
        )?;
        Ok(self
            .hydrate(rows, own, scope, label_libraries, true)?
            .into_iter()
            .next())
    }

    /// GET /tags: each label a library in `label_libraries` applies to a
    /// live track in scope, by the number of such tracks, most first.
    pub fn list_tags(
        &self,
        scope: Option<&[String]>,
        label_libraries: Option<&[String]>,
        prefix: Option<&str>,
        managed: &[String],
    ) -> StoreResult<Vec<Value>> {
        let mut parameters = Parameters::default();
        let managed = parameters.json(&managed);
        let labels_from = label_scope(&mut parameters, label_libraries);
        let prefix_filter = match prefix {
            Some(prefix) => {
                let prefix = parameters.push(prefix.to_owned());
                format!("AND g.tag >= {prefix} AND g.tag < {prefix} || CAST(x'ff' AS TEXT)")
            }
            None => String::new(),
        };
        let scope_filter = match scope {
            Some(scope) => format!(
                "AND t.library_address IN (SELECT value FROM json_each({}))",
                parameters.json(&scope)
            ),
            None => String::new(),
        };
        let mut statement = self.connection().prepare(&format!(
            "SELECT g.tag, count(DISTINCT g.track_id), max(g.library_address IN (SELECT value FROM json_each({managed})))
             FROM tags AS g WHERE g.library_address IN ({labels_from}) {prefix_filter}
               AND EXISTS (SELECT 1 FROM tracks AS t WHERE t.track_id = g.track_id {scope_filter})
             GROUP BY g.tag ORDER BY 2 DESC, g.tag ASC"
        ))?;
        let rows = statement
            .query_map(params_from_iter(parameters.0), |row| {
                Ok(json!({
                    "tag": row.get::<_, String>(0)?,
                    "count": row.get::<_, i64>(1)?,
                    "managed": row.get::<_, i64>(2)? == 1,
                }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// The labels the given libraries apply to one track id, sorted.
    pub fn track_labels(&self, track_id: &str, label_libraries: &[String]) -> StoreResult<Vec<String>> {
        let mut statement = self.connection().prepare_cached(
            "SELECT DISTINCT tag FROM tags WHERE track_id = ?1
             AND library_address IN (SELECT value FROM json_each(?2)) ORDER BY tag",
        )?;
        let rows = statement
            .query_map(
                rusqlite::params![track_id, serde_json::to_string(label_libraries).expect("json")],
                |row| row.get(0),
            )?
            .collect::<rusqlite::Result<Vec<String>>>()?;
        Ok(rows)
    }

    /// GET /libraries/{address}/labels: every track id the library labels,
    /// by track id, with its labels, and the unpaged total.
    pub fn list_library_labels(&self, library: &str, offset: i64, limit: i64) -> StoreResult<(Vec<Value>, i64)> {
        let connection = self.connection();
        let total: i64 = connection.query_row(
            "SELECT count(*) FROM (SELECT DISTINCT track_id FROM tags WHERE library_address = ?1)",
            [library],
            |row| row.get(0),
        )?;
        let mut statement = connection.prepare_cached(
            "SELECT track_id, json_group_array(tag ORDER BY tag) FROM tags WHERE library_address = ?1
             GROUP BY track_id ORDER BY track_id LIMIT ?2 OFFSET ?3",
        )?;
        let items = statement
            .query_map(rusqlite::params![library, limit, offset], |row| {
                let tags: String = row.get(1)?;
                Ok(json!({
                    "track_id": row.get::<_, String>(0)?,
                    "tags": serde_json::from_str::<Value>(&tags).unwrap_or(Value::Array(Vec::new())),
                }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok((items, total))
    }

    /// Every listen of a track id in the given listens libraries, newest
    /// first.
    pub fn listen_timestamps(&self, track_id: &str, listens_libraries: &[String]) -> StoreResult<Vec<i64>> {
        let mut statement = self.connection().prepare_cached(
            "SELECT timestamp FROM listens WHERE track_id = ?1
             AND library_address IN (SELECT value FROM json_each(?2)) ORDER BY timestamp DESC, entry_hash",
        )?;
        let rows = statement
            .query_map(
                rusqlite::params![track_id, serde_json::to_string(listens_libraries).expect("json")],
                |row| row.get(0),
            )?
            .collect::<rusqlite::Result<Vec<i64>>>()?;
        Ok(rows)
    }

    /// Whether a listens library holds a listen under this clientListenId.
    pub fn has_client_listen_id(&self, client_listen_id: &str, listens_libraries: &[String]) -> StoreResult<bool> {
        Ok(self
            .connection()
            .query_row(
                "SELECT 1 FROM listens WHERE client_listen_id = ?1
                 AND library_address IN (SELECT value FROM json_each(?2)) LIMIT 1",
                rusqlite::params![
                    client_listen_id,
                    serde_json::to_string(listens_libraries).expect("json")
                ],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// GET /listens: listened tracks by most recent listen, each with its
    /// listen timestamps and, when an indexed library holds it, the track.
    pub fn list_listens(
        &self,
        own: &[String],
        listens_libraries: &[String],
        label_libraries: Option<&[String]>,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<ListenGroup>, i64)> {
        let connection = self.connection();
        let scope = serde_json::to_string(listens_libraries).expect("json");
        let total: i64 = connection.query_row(
            "SELECT count(DISTINCT track_id) FROM listens WHERE library_address IN (SELECT value FROM json_each(?1))",
            [&scope],
            |row| row.get(0),
        )?;
        let mut statement = connection.prepare_cached(
            "SELECT track_id, json_group_array(timestamp ORDER BY timestamp DESC, entry_hash), max(timestamp) AS last
             FROM listens WHERE library_address IN (SELECT value FROM json_each(?1))
             GROUP BY track_id ORDER BY last DESC, track_id ASC LIMIT ?2 OFFSET ?3",
        )?;
        let groups = statement
            .query_map(rusqlite::params![scope, limit, offset], |row| {
                let timestamps: String = row.get(1)?;
                Ok((
                    row.get::<_, String>(0)?,
                    serde_json::from_str::<Vec<i64>>(&timestamps).unwrap_or_default(),
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let ids: Vec<&str> = groups.iter().map(|(id, _)| id.as_str()).collect();
        let mut parameters = Parameters::default();
        let ids = parameters.json(&ids);
        let filter = representative(&mut parameters, own, None);
        let rows = query_raw(
            connection,
            &format!(
                "SELECT {} FROM tracks AS t WHERE t.track_id IN (SELECT value FROM json_each({ids})) AND {filter}",
                TRACK_COLUMNS
                    .split(", ")
                    .map(|column| format!("t.{}", column.trim()))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            parameters,
        )?;
        let mut tracks: BTreeMap<String, TrackView> = self
            .hydrate(rows, own, None, label_libraries, false)?
            .into_iter()
            .map(|track| (track.id.clone(), track))
            .collect();
        let items = groups
            .into_iter()
            .map(|(id, timestamps)| {
                let track = tracks.remove(&id);
                (id, timestamps, track)
            })
            .collect();
        Ok((items, total))
    }
}
