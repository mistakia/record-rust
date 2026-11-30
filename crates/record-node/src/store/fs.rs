//! Whole-file writes that land by rename, so a reader or a crash only ever
//! sees a complete earlier or later file.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub(crate) struct AtomicWrite<'a> {
    pub path: &'a Path,
    /// The temporary file beside `path`; `None` takes a unique name.
    pub temp: Option<PathBuf>,
    /// Unix permission bits for a file only its owner may read.
    pub mode: Option<u32>,
    /// fsync the file before the rename and the directory after it.
    pub durable: bool,
}

impl AtomicWrite<'_> {
    pub fn write(&self, contents: &[u8]) -> io::Result<()> {
        let parent = self.path.parent().unwrap_or(Path::new("."));
        fs::create_dir_all(parent)?;
        let temp = self.temp.clone().unwrap_or_else(|| unique_temp(self.path));
        let result = (|| {
            let mut options = OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            if let Some(mode) = self.mode {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(mode);
            }
            let mut file = options.open(&temp)?;
            #[cfg(unix)]
            if let Some(mode) = self.mode {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(mode))?;
            }
            file.write_all(contents)?;
            if self.durable {
                file.sync_all()?;
            }
            drop(file);
            fs::rename(&temp, self.path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
            return result;
        }
        if self.durable {
            File::open(parent)?.sync_all()?;
        }
        Ok(())
    }
}

/// `<name>.<pid>.<n>.tmp` beside the file, unique within the process.
pub(crate) fn unique_temp(path: &Path) -> PathBuf {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".{}.{n}.tmp", std::process::id()));
    path.with_file_name(name)
}

pub(crate) fn read_optional(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}
