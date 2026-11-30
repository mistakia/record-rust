//! Local file ingest (§6.4.1), in two phases so imports can overlap.
//! [`prepare_local`] does everything that depends on the file alone, outside
//! the peer lock: fingerprint, decode, metadata, tag strip, and the blob
//! blocks. [`Peer::commit_ingest`] then makes step 3's decision against the
//! library as it is under the lock, and appends. Step numbers are the spec's.
//!
//! Blobs are not pinned at prepare: their blocks are written, and the
//! append pins them with the entry (an own library keeps its blobs), so a
//! commit that refuses or finds the track already there leaves nothing
//! pinned to release.

use std::path::Path;
use std::sync::Arc;

use ipld_core::ipld::Ipld;
use record_core::content_id::to_base58btc;
use record_core::records::compute_track_id;
use record_core::value::{as_map, str_field, uint_field};
use serde_json::{json, Map, Value};

use super::decode::decode_audio;
use super::fingerprint::compute_fingerprint;
use super::metadata::{decoded_fields, map_audio, map_tags, read_pictures, read_tags, with_resolver_tags};
use super::strip::strip_tags;
use super::{IngestCode, IngestError, Toolchain};
use crate::peer::operations::WriteKind;
use crate::peer::{ipld_to_json, json_to_ipld, Peer, PeerError, PeerResult};

/// Durations within this many seconds count as one recording (§6.4.1 step 3).
pub const COLLISION_TOLERANCE_SECONDS: f64 = 30.0;

/// The library an import writes, as the request named it; it is resolved
/// again under the lock at each commit.
#[derive(Clone, Debug, Default)]
pub struct Target {
    pub library_address: Option<String>,
    pub capability_id: Option<String>,
}

/// Why one file of an import failed.
#[derive(Debug)]
pub enum ImportFailure {
    Ingest(IngestError),
    Peer(PeerError),
}

impl From<IngestError> for ImportFailure {
    fn from(error: IngestError) -> Self {
        Self::Ingest(error)
    }
}

impl From<PeerError> for ImportFailure {
    fn from(error: PeerError) -> Self {
        Self::Peer(error)
    }
}

impl ImportFailure {
    /// The chapter 7 Error envelope an `import:error` carries: the code, and
    /// record-node's message, `<ingest or peer code>: <message>`.
    pub fn envelope(&self) -> Value {
        let (code, kind, message) = match self {
            Self::Ingest(error) => (error.code.api_code(), error.code.as_str(), error.message.clone()),
            Self::Peer(error) => {
                let (code, kind) = match error {
                    PeerError::NotFound(_) => ("NOT_FOUND", "not_found"),
                    PeerError::Conflict(_) => ("CONFLICT", "conflict"),
                    PeerError::Forbidden(_) => ("FORBIDDEN", "forbidden"),
                    PeerError::CapabilityExpired(_) => ("CAPABILITY_EXPIRED", "capability_expired"),
                    PeerError::CapabilityRevoked(_) => ("CAPABILITY_REVOKED", "capability_revoked"),
                    PeerError::Invalid(_) => ("VALIDATION_ERROR", "invalid"),
                    PeerError::Protocol(_) => ("VALIDATION_ERROR", "protocol"),
                    PeerError::Internal(_) => ("INTERNAL_ERROR", "internal"),
                };
                (code, kind, error.to_string())
            }
        };
        json!({ "error": { "code": code, "message": format!("{kind}: {message}") } })
    }
}

pub enum Prepared {
    /// The library already held the track when the prepare looked.
    Existing { track_id: String },
    New {
        file_label: String,
        track_id: String,
        duration: f64,
        content: Value,
    },
}

/// Step 3: refuse a stored duration more than 30 s from the file's.
fn check_collision(file_label: &str, track_id: &str, decoded: f64, stored: f64) -> Result<(), IngestError> {
    if (decoded - stored).abs() > COLLISION_TOLERANCE_SECONDS {
        return Err(IngestError::new(
            IngestCode::TrackIdCollision,
            format!("{file_label} ({decoded:.1} s) shares track id {track_id} with an entry of {stored} s"),
        ));
    }
    Ok(())
}

async fn blocking<T: Send + 'static>(job: impl FnOnce() -> PeerResult<T> + Send + 'static) -> PeerResult<T> {
    tokio::task::spawn_blocking(job)
        .await
        .map_err(|error| PeerError::Internal(error.to_string()))?
}

/// Steps 1-11 up to the commit, for a file at `file_path` whose extension
/// selects the stripped copy's container. `resolver` holds §2.4.2 entries
/// already stripped of their streaming url (§6.4.2 step 4).
pub async fn prepare_local(
    peer: &Arc<Peer>,
    toolchain: &Toolchain,
    target: &Target,
    file_path: &Path,
    resolver: &[Map<String, Value>],
) -> Result<Prepared, ImportFailure> {
    let file_label = file_path.display().to_string();
    // 1-2: the original file's fingerprint, refused when degenerate (§6.1.6).
    let fingerprint = compute_fingerprint(file_path, toolchain).await?;
    if record_core::fingerprint::is_degenerate_fingerprint(&fingerprint).map_err(PeerError::Protocol)? {
        return Err(IngestError::new(
            IngestCode::DegenerateFingerprint,
            format!("{file_label} fingerprints to a degenerate value, as a silent or steady-tone opening does"),
        )
        .into());
    }
    let track_id = compute_track_id(&fingerprint).map_err(PeerError::Protocol)?;
    // 3, early: a repeat skips the rest of the work. The commit decides again.
    let existing = {
        let (peer, target, track_id) = (Arc::clone(peer), target.clone(), track_id.clone());
        blocking(move || peer.stored_track_duration(&target, &track_id)).await?
    };
    if let Some(stored) = existing {
        if let Some(stored) = stored {
            let audio = decode_audio(file_path, toolchain).await?;
            check_collision(&file_label, &track_id, audio.seconds(), stored)?;
        }
        return Ok(Prepared::Existing { track_id });
    }
    // 4-5: the decode, then the tags and artwork it lists.
    let decoded = decode_audio(file_path, toolchain).await?;
    let (global, streams) = read_tags(file_path, toolchain).await?;
    let tags = map_tags(
        &global,
        streams.first().map(Vec::as_slice).unwrap_or_default(),
        &fingerprint,
    );
    let tags = with_resolver_tags(tags, resolver);
    let pictures = read_pictures(file_path, &decoded.info.pictures, toolchain).await?;
    // 6: the stripped copy keeps the source extension.
    let extension = file_path
        .extension()
        .and_then(|extension| extension.to_str())
        .filter(|extension| !extension.is_empty())
        .ok_or_else(|| {
            IngestError::new(
                IngestCode::ToolFailed,
                format!("{file_label} has no file extension to select the output container"),
            )
        })?;
    let temp = tempfile::Builder::new()
        .prefix("record-ingest-")
        .tempdir()
        .map_err(|error| IngestError::new(IngestCode::ToolFailed, error.to_string()))?;
    let stripped = temp.path().join(format!("stripped.{extension}"));
    strip_tags(file_path, &stripped, toolchain).await?;
    // 7-9: the stripped blob and each picture, under the §5.5.1 profile.
    let bytes = tokio::fs::read(&stripped)
        .await
        .map_err(|error| IngestError::new(IngestCode::ToolFailed, error.to_string()))?;
    // 14: the temporary copy goes as soon as it is read.
    drop(temp);
    let size = bytes.len() as u64;
    let audio_cid = {
        let peer = Arc::clone(peer);
        blocking(move || peer.store_blob(&bytes)).await?
    };
    let mut artwork = Vec::with_capacity(pictures.len());
    for picture in pictures {
        let peer = Arc::clone(peer);
        artwork.push(blocking(move || peer.store_blob(&picture)).await?);
    }
    // 10: track.content, with the decoded fields over the listing's.
    let mut audio = map_audio(&decoded);
    audio.extend(decoded_fields(&decoded, size));
    let content = json!({
        "hash": audio_cid,
        "size": size,
        "tags": tags,
        "audio": audio,
        "artwork": artwork,
        "resolver": resolver,
    });
    Ok(Prepared::New {
        file_label,
        duration: decoded.seconds(),
        track_id,
        content,
    })
}

/// The decoded fields of §6.3.2 recomputed from a stored blob (§6.4.4).
/// ffmpeg reads the container from the bytes, so the file needs no
/// extension.
pub async fn blob_decoded_fields(
    bytes: Vec<u8>,
    size: u64,
    toolchain: &Toolchain,
) -> Result<Map<String, Value>, IngestError> {
    let failed = |error: std::io::Error| IngestError::new(IngestCode::ToolFailed, error.to_string());
    let temp = tempfile::Builder::new()
        .prefix("record-rederive-")
        .tempdir()
        .map_err(failed)?;
    let path = temp.path().join("audio");
    tokio::fs::write(&path, bytes).await.map_err(failed)?;
    let decoded = decode_audio(&path, toolchain).await?;
    Ok(decoded_fields(&decoded, size))
}

fn content_audio_duration(content: &Ipld) -> Option<f64> {
    match as_map(content)?.get("audio").and_then(as_map)?.get("duration")? {
        Ipld::Integer(value) => Some(*value as f64),
        Ipld::Float(value) => Some(*value),
        _ => None,
    }
}

impl Peer {
    /// Store a file's blocks under the §5.5.1 profile, unpinned; its CID.
    pub(crate) fn store_blob(&self, bytes: &[u8]) -> PeerResult<String> {
        let imported = record_core::unixfs::import_file(bytes);
        let state = self.lock();
        for (cid, block) in &imported.blocks {
            state.store.blocks.put_cid(cid, block)?;
        }
        Ok(to_base58btc(&imported.root))
    }

    /// Step 3's view of the target: `None` when it holds no live entry for
    /// the id, else the entry's stored duration (`None` when absent, null,
    /// or its content is not stored here).
    pub(crate) fn stored_track_duration(&self, target: &Target, track_id: &str) -> PeerResult<Option<Option<f64>>> {
        let state = self.lock();
        let write = state.resolve_write_target(
            target.library_address.as_deref(),
            target.capability_id.as_deref(),
            WriteKind::Track,
        )?;
        let Ok(envelope) = state.live_envelope(&write.address, track_id) else {
            return Ok(None);
        };
        let stored = match state.store.blocks.get(&envelope.content)? {
            Some(bytes) => record_core::records::decode_payload(&bytes)
                .ok()
                .and_then(|content| content_audio_duration(&content)),
            None => None,
        };
        Ok(Some(stored))
    }

    /// Steps 3 (authoritative) and 12-13: return the live entry, refuse a
    /// collision, or append the prepared content. Returns the API track and
    /// whether this commit appended it. `resolver` is a source pointer to
    /// add to an existing entry (a URL ingest whose audio was already held).
    pub(crate) fn commit_ingest(
        &self,
        target: &Target,
        prepared: Prepared,
        resolver: Option<&Map<String, Value>>,
    ) -> Result<(Value, String, bool), ImportFailure> {
        let mut state = self.lock();
        let write = state.resolve_write_target(
            target.library_address.as_deref(),
            target.capability_id.as_deref(),
            WriteKind::Track,
        )?;
        let (track_id, appended) = match prepared {
            Prepared::Existing { track_id } => (track_id, false),
            Prepared::New {
                file_label,
                track_id,
                duration,
                content,
            } => match state.live_envelope(&write.address, &track_id) {
                Ok(envelope) => {
                    let stored = state
                        .store
                        .blocks
                        .get(&envelope.content)
                        .map_err(PeerError::from)?
                        .and_then(|bytes| record_core::records::decode_payload(&bytes).ok())
                        .and_then(|content| content_audio_duration(&content));
                    if let Some(stored) = stored {
                        check_collision(&file_label, &track_id, duration, stored)?;
                    }
                    (track_id, false)
                }
                Err(_) => {
                    state.put_track_payload(&write, &track_id, &json_to_ipld(&content))?;
                    (track_id, true)
                }
            },
        };
        let mut appended = appended;
        if !appended {
            if let Some(resolver) = resolver {
                appended = add_track_resolver(&mut state, &write, &track_id, resolver)?;
            }
        }
        let track = state.library_track(&write.address, &track_id)?;
        Ok((track, write.address, appended))
    }

    /// A URL ingest's step 2: the target's live track for a source pointer.
    pub(crate) fn find_by_source(&self, target: &Target, extractor: &str, id: &str) -> PeerResult<Option<Value>> {
        let state = self.lock();
        let write = state.resolve_write_target(
            target.library_address.as_deref(),
            target.capability_id.as_deref(),
            WriteKind::Track,
        )?;
        let track_id: Option<String> = state
            .indexes
            .query
            .connection()
            .query_row(
                "SELECT track_id FROM resolvers WHERE library_address = ?1 AND extractor = ?2 AND id = ?3 LIMIT 1",
                (&write.address, extractor, id),
                |row| row.get(0),
            )
            .ok();
        let Some(track_id) = track_id else {
            return Ok(None);
        };
        if state.live_envelope(&write.address, &track_id).is_err() {
            return Ok(None);
        }
        Ok(Some(state.library_track(&write.address, &track_id)?))
    }

    /// The live track's blob and size for a re-derivation (§6.4.4 step 1).
    pub(crate) fn rederive_source(&self, target: &Target, track_id: &str) -> PeerResult<(String, u64, Vec<u8>)> {
        let state = self.lock();
        let write = state.resolve_write_target(
            target.library_address.as_deref(),
            target.capability_id.as_deref(),
            WriteKind::Track,
        )?;
        let envelope = state.live_envelope(&write.address, track_id)?;
        let content = state.stored_content(&envelope, track_id)?;
        let map = as_map(&content).ok_or_else(|| PeerError::Internal("track content is a map".into()))?;
        let hash = str_field(map, "hash").unwrap_or_default().to_owned();
        let size = uint_field(map, "size").unwrap_or_default();
        let missing = || PeerError::Conflict(format!("the audio blob of {track_id} is not stored on this node"));
        if !state.has_blob(&hash) {
            return Err(missing());
        }
        let bytes = crate::store::unixfs::read_file(&state.store.blocks, &hash, usize::MAX).ok_or_else(missing)?;
        Ok((hash, size, bytes))
    }

    /// §6.4.4 steps 3-4 under the lock: the fields apply to whatever content
    /// is live now, so a concurrent tag correction is kept. Returns the API
    /// track and whether a PUT was appended.
    pub(crate) fn apply_rederived(
        &self,
        target: &Target,
        track_id: &str,
        hash: &str,
        fields: &Map<String, Value>,
    ) -> PeerResult<(Value, String, bool)> {
        let mut state = self.lock();
        let write = state.resolve_write_target(
            target.library_address.as_deref(),
            target.capability_id.as_deref(),
            WriteKind::Track,
        )?;
        let envelope = state.live_envelope(&write.address, track_id)?;
        let content = state.stored_content(&envelope, track_id)?;
        let Ipld::Map(mut content) = content else {
            return Err(PeerError::Internal("track content is a map".into()));
        };
        if content.get("hash") != Some(&Ipld::String(hash.to_owned())) {
            return Err(PeerError::Conflict(format!(
                "the audio of {track_id} changed while it was decoded"
            )));
        }
        let mut audio = match content.get("audio") {
            Some(Ipld::Map(audio)) => audio.clone(),
            _ => Default::default(),
        };
        let unchanged = fields
            .iter()
            .all(|(name, value)| audio.get(name).map(ipld_to_json).as_ref() == Some(value));
        if !unchanged {
            for (name, value) in fields {
                audio.insert(name.clone(), json_to_ipld(value));
            }
            content.insert("audio".into(), Ipld::Map(audio));
            state.put_track_payload(&write, track_id, &Ipld::Map(content))?;
        }
        let track = state.library_track(&write.address, track_id)?;
        Ok((track, write.address, !unchanged))
    }
}

/// Records a source pointer on a live track (§2.4.2): a PUT of the same
/// audio with the pointer added to `content.resolver`. A pointer already
/// there, or content not stored here, appends nothing.
fn add_track_resolver(
    state: &mut crate::peer::State,
    write: &crate::peer::operations::WriteTarget,
    track_id: &str,
    resolver: &Map<String, Value>,
) -> PeerResult<bool> {
    let Ok(envelope) = state.live_envelope(&write.address, track_id) else {
        return Ok(false);
    };
    let Ok(Ipld::Map(mut content)) = state.stored_content(&envelope, track_id) else {
        return Ok(false);
    };
    let key = |entry: &Ipld| {
        as_map(entry).map(|entry| {
            (
                str_field(entry, "extractor").unwrap_or_default().to_owned(),
                str_field(entry, "id").unwrap_or_default().to_owned(),
            )
        })
    };
    let wanted = (
        resolver
            .get("extractor")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        resolver
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
    );
    let mut entries = match content.get("resolver") {
        Some(Ipld::List(entries)) => entries.clone(),
        _ => Vec::new(),
    };
    if entries.iter().any(|entry| key(entry).as_ref() == Some(&wanted)) {
        return Ok(false);
    }
    entries.push(json_to_ipld(&Value::Object(resolver.clone())));
    content.insert("resolver".into(), Ipld::List(entries));
    state.put_track_payload(write, track_id, &Ipld::Map(content))?;
    Ok(true)
}
