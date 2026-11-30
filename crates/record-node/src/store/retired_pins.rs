//! The datastore directories where Helia kept pin records before
//! record-node's pin index (`datastore/pin`, `datastore/pinned-block`).
//! Nothing reads them. As record-node does at start, a background thread
//! deletes their files one at a time in batches, so hundreds of thousands of
//! them never crowd the disk, and a stop resumes at the next open.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

const RETIRED_PIN_DIRS: [&str; 2] = ["pin", "pinned-block"];
const UNLINK_BATCH: usize = 1000;

pub(crate) struct RetiredPinRemoval {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl RetiredPinRemoval {
    pub fn start(datastore: PathBuf) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let needed = RETIRED_PIN_DIRS.iter().any(|name| datastore.join(name).exists());
        let thread = needed.then(|| {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                if let Err(error) = remove(&datastore, &stop) {
                    tracing::warn!("removing retired Helia pin records failed: {error}");
                }
            })
        });
        Self { stop, thread }
    }

    pub fn wait(&mut self) {
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for RetiredPinRemoval {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.wait();
    }
}

fn remove(datastore: &Path, stop: &AtomicBool) -> std::io::Result<()> {
    for name in RETIRED_PIN_DIRS {
        let dir = datastore.join(name);
        loop {
            if stop.load(Ordering::Relaxed) {
                return Ok(());
            }
            let batch: Vec<PathBuf> = match fs::read_dir(&dir) {
                Ok(entries) => entries
                    .take(UNLINK_BATCH)
                    .map(|entry| entry.map(|entry| entry.path()))
                    .collect::<Result<_, _>>()?,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
                Err(error) => return Err(error),
            };
            if batch.is_empty() {
                fs::remove_dir(&dir)?;
                break;
            }
            for path in batch {
                if stop.load(Ordering::Relaxed) {
                    return Ok(());
                }
                let removed = if path.is_dir() {
                    fs::remove_dir_all(&path)
                } else {
                    fs::remove_file(&path)
                };
                match removed {
                    Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
                    _ => {}
                }
            }
        }
    }
    Ok(())
}
