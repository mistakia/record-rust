//! Imports (§6.4.1, §6.4.2) with their `import:*` events, and audio
//! re-derivation (§6.4.4). A batch's files settle one at a time in a task of
//! their own; across batches at most `ingest_prepare_concurrency` prepares
//! run at once, and commits serialise on the peer lock. A processed file
//! carries the API Track; a failure carries the chapter 7 Error envelope.

use std::path::PathBuf;
use std::sync::Arc;

use serde_json::{json, Map, Value};
use tokio::sync::{OnceCell, Semaphore};

use super::download::download;
use super::pipeline::{blob_decoded_fields, prepare_local, ImportFailure, Prepared, Target};
use super::{verify_toolchain, IngestCode, IngestError, IngestResult, Toolchain};
use crate::peer::{Peer, PeerError, PeerResult};

/// One uploaded file: where it was buffered, which ingest removes when done.
pub struct Upload {
    pub path: PathBuf,
}

/// The ingest service a node runs beside its API.
pub struct Ingest {
    peer: Arc<Peer>,
    toolchain: OnceCell<IngestResult<Toolchain>>,
    prepares: Semaphore,
}

/// A resolved source: its streaming url and download headers, and the
/// §2.4.2 entry that is persisted.
pub struct ResolvedSource {
    pub url: String,
    pub extension: String,
    pub http_headers: Map<String, Value>,
    pub entry: Map<String, Value>,
}

impl ResolvedSource {
    /// From a resolver record: `url`, `ext` and `http_headers` are for the
    /// download only, and the rest is the persisted entry.
    pub fn from_record(record: &Map<String, Value>) -> Option<Self> {
        let url = record.get("url")?.as_str()?.to_owned();
        let extension = record
            .get("ext")
            .and_then(Value::as_str)
            .filter(|ext| !ext.is_empty() && ext.chars().all(|c| c.is_ascii_alphanumeric()))
            .map(str::to_owned)
            .or_else(|| {
                let parsed = url::Url::parse(&url).ok()?;
                let name = parsed.path_segments()?.next_back()?.to_owned();
                let (_, ext) = name.rsplit_once('.')?;
                (!ext.is_empty() && ext.chars().all(|c| c.is_ascii_alphanumeric())).then(|| ext.to_owned())
            })
            .unwrap_or_else(|| "bin".to_owned());
        let http_headers = record
            .get("http_headers")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let entry = crate::resolver::to_resolver_entry(record);
        Some(Self {
            url,
            extension,
            http_headers,
            entry,
        })
    }
}

fn random_uuid() -> String {
    let mut bytes: [u8; 16] = rand::random();
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let text = hex::encode(bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &text[0..8],
        &text[8..12],
        &text[12..16],
        &text[16..20],
        &text[20..32]
    )
}

enum Job {
    File(Upload),
    Source(ResolvedSource),
}

impl Ingest {
    pub fn new(peer: Arc<Peer>) -> Arc<Self> {
        let concurrency = usize::try_from(peer.config().ingest_prepare_concurrency)
            .unwrap_or(1)
            .max(1);
        Arc::new(Self {
            peer,
            toolchain: OnceCell::new(),
            prepares: Semaphore::new(concurrency),
        })
    }

    /// The verified toolchain, checked once; an unpinned or missing tool
    /// leaves ingest refusing every import with the reason.
    pub async fn toolchain(&self) -> IngestResult<Toolchain> {
        self.toolchain
            .get_or_init(|| async {
                let config = self.peer.config();
                let verified = verify_toolchain(&config.ffmpeg_path, &config.fpcalc_path).await;
                if let Err(error) = &verified {
                    eprintln!("record-node: ingest is disabled: {error}");
                }
                verified
            })
            .await
            .clone()
    }

    /// Accept uploaded files into the target: the target is checked first,
    /// so a write the identity cannot make is the request's error. Returns
    /// the import id.
    pub fn import_files(self: &Arc<Self>, uploads: Vec<Upload>, target: Target) -> PeerResult<String> {
        self.peer
            .check_import_target(target.library_address.as_deref(), target.capability_id.as_deref())?;
        let labels = uploads.iter().map(|upload| upload.path.display().to_string()).collect();
        Ok(self.start("file", labels, uploads.into_iter().map(Job::File).collect(), target))
    }

    /// Accept resolved sources into the target, each reported under the URL
    /// it came from.
    pub fn import_sources(
        self: &Arc<Self>,
        url: &str,
        sources: Vec<ResolvedSource>,
        target: Target,
    ) -> PeerResult<String> {
        self.peer
            .check_import_target(target.library_address.as_deref(), target.capability_id.as_deref())?;
        let labels = sources.iter().map(|_| url.to_owned()).collect();
        Ok(self.start("url", labels, sources.into_iter().map(Job::Source).collect(), target))
    }

    fn start(self: &Arc<Self>, source: &'static str, labels: Vec<String>, jobs: Vec<Job>, target: Target) -> String {
        let import_id = random_uuid();
        let ingest = Arc::clone(self);
        let id = import_id.clone();
        tokio::spawn(async move { ingest.run(id, source, labels, jobs, target).await });
        import_id
    }

    async fn run(
        self: Arc<Self>,
        import_id: String,
        source: &str,
        labels: Vec<String>,
        jobs: Vec<Job>,
        target: Target,
    ) {
        let file_count = jobs.len();
        self.peer.emit(
            "import:starting",
            json!({ "import_id": import_id, "source": source, "file_count": file_count }),
        );
        let (mut track_count, mut error_count) = (0usize, 0usize);
        for (index, (job, file_path)) in jobs.into_iter().zip(labels).enumerate() {
            let completed = index + 1;
            let remaining = file_count - completed;
            match self.ingest_one(job, &target).await {
                Ok(track) => {
                    track_count += 1;
                    self.peer.emit(
                        "import:processed-file",
                        json!({
                            "import_id": import_id, "file_path": file_path, "track": track,
                            "completed": completed, "remaining": remaining,
                        }),
                    );
                }
                Err(failure) => {
                    error_count += 1;
                    self.peer.emit(
                        "import:error",
                        json!({
                            "import_id": import_id, "file_path": file_path, "error": failure.envelope(),
                            "completed": completed, "remaining": remaining,
                        }),
                    );
                }
            }
        }
        self.peer.emit(
            "import:finished",
            json!({ "import_id": import_id, "track_count": track_count, "error_count": error_count }),
        );
    }

    async fn ingest_one(&self, job: Job, target: &Target) -> Result<Value, ImportFailure> {
        match job {
            Job::File(upload) => {
                let result = self.ingest_file(&upload.path, target, &[], None).await;
                let _ = tokio::fs::remove_file(&upload.path).await;
                result
            }
            Job::Source(source) => self.ingest_source(source, target).await,
        }
    }

    async fn ingest_file(
        &self,
        path: &std::path::Path,
        target: &Target,
        resolver: &[Map<String, Value>],
        source_pointer: Option<&Map<String, Value>>,
    ) -> Result<Value, ImportFailure> {
        let toolchain = self.toolchain().await?;
        let prepared = {
            let _permit = self
                .prepares
                .acquire()
                .await
                .map_err(|_| IngestError::new(IngestCode::ToolFailed, "ingest is stopping"))?;
            prepare_local(&self.peer, &toolchain, target, path, resolver).await?
        };
        self.commit(target, prepared, source_pointer).await
    }

    async fn commit(
        &self,
        target: &Target,
        prepared: Prepared,
        source_pointer: Option<&Map<String, Value>>,
    ) -> Result<Value, ImportFailure> {
        let peer = Arc::clone(&self.peer);
        let target = target.clone();
        let pointer = source_pointer.cloned();
        let (track, address, appended) =
            tokio::task::spawn_blocking(move || peer.commit_ingest(&target, prepared, pointer.as_ref()))
                .await
                .map_err(|error| PeerError::Internal(error.to_string()))??;
        if appended {
            self.peer
                .emit("track:added", json!({ "library_address": address, "track": track }));
        }
        Ok(track)
    }

    /// §6.4.2 steps 2-4 for one resolved source.
    async fn ingest_source(&self, source: ResolvedSource, target: &Target) -> Result<Value, ImportFailure> {
        let extractor = source
            .entry
            .get("extractor")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let id = source.entry.get("id").and_then(Value::as_str).unwrap_or_default();
        // Step 2: an already-ingested source returns its track, unfetched.
        let cached = {
            let (peer, target, extractor, id) = (
                Arc::clone(&self.peer),
                target.clone(),
                extractor.to_owned(),
                id.to_owned(),
            );
            tokio::task::spawn_blocking(move || peer.find_by_source(&target, &extractor, &id))
                .await
                .map_err(|error| PeerError::Internal(error.to_string()))??
        };
        if let Some(track) = cached {
            return Ok(track);
        }
        // Step 3: the audio stream to a temporary file.
        let temp = tempfile::Builder::new()
            .prefix("record-download-")
            .tempdir()
            .map_err(|error| IngestError::new(IngestCode::DownloadFailed, error.to_string()))?;
        let path = temp.path().join(format!("download.{}", source.extension));
        download(&source.url, &source.http_headers, &path).await?;
        // Step 4: the local pipeline with the stripped record attached; audio
        // the library already held gains the source pointer.
        let entries = [source.entry.clone()];
        self.ingest_file(&path, target, &entries, Some(&source.entry)).await
    }

    /// Audio re-derivation (§6.4.4). The blob decodes outside the lock.
    pub async fn rederive(&self, track_id: &str, target: Target) -> PeerResult<Value> {
        let (peer, lookup, id) = (Arc::clone(&self.peer), target.clone(), track_id.to_owned());
        let (hash, size, bytes) = tokio::task::spawn_blocking(move || peer.rederive_source(&lookup, &id))
            .await
            .map_err(|error| PeerError::Internal(error.to_string()))??;
        let undecodable = |error: IngestError| {
            PeerError::Conflict(format!("the audio blob of {track_id} cannot be decoded: {error}"))
        };
        let toolchain = self.toolchain().await.map_err(undecodable)?;
        let fields = blob_decoded_fields(bytes, size, &toolchain)
            .await
            .map_err(undecodable)?;
        let (peer, id) = (Arc::clone(&self.peer), track_id.to_owned());
        let (track, address, appended) =
            tokio::task::spawn_blocking(move || peer.apply_rederived(&target, &id, &hash, &fields))
                .await
                .map_err(|error| PeerError::Internal(error.to_string()))??;
        if appended {
            self.peer
                .emit("track:added", json!({ "library_address": address, "track": track }));
        }
        Ok(track)
    }
}
