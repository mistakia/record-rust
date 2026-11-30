//! Runs fpcalc and ffmpeg without a shell. A run resolves with the exit code
//! on any exit, so callers decide what a non-zero exit means; only a binary
//! that cannot start is an error here.

use std::ffi::OsStr;
use std::process::Stdio;

use tokio::io::AsyncReadExt;
use tokio::process::Command;

use super::{IngestCode, IngestError, IngestResult};

const STDERR_LIMIT_BYTES: usize = 64 * 1024;

pub struct ToolOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: String,
}

fn command<S: AsRef<OsStr>>(program: &str, args: &[S]) -> Command {
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}

fn start_error(program: &str, error: std::io::Error) -> IngestError {
    IngestError::new(
        IngestCode::ToolchainUnavailable,
        format!("cannot run {program}: {error}"),
    )
}

/// The first `STDERR_LIMIT_BYTES` of stderr, read to the end so the tool
/// never blocks on a full pipe.
async fn read_stderr(mut stderr: tokio::process::ChildStderr) -> std::io::Result<String> {
    let mut kept = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let read = stderr.read(&mut chunk).await?;
        if read == 0 {
            break;
        }
        let room = STDERR_LIMIT_BYTES.saturating_sub(kept.len());
        kept.extend_from_slice(&chunk[..read.min(room)]);
    }
    Ok(String::from_utf8_lossy(&kept).into_owned())
}

fn exit_code(status: std::process::ExitStatus) -> i32 {
    status.code().unwrap_or(1)
}

/// Runs a tool and keeps its stdout.
pub async fn run_tool<S: AsRef<OsStr>>(program: &str, args: &[S]) -> IngestResult<ToolOutput> {
    let mut child = command(program, args)
        .spawn()
        .map_err(|error| start_error(program, error))?;
    let mut stdout = child.stdout.take().expect("piped");
    let stderr = child.stderr.take().expect("piped");
    let mut out = Vec::new();
    let (read_out, read_err, status) = tokio::join!(stdout.read_to_end(&mut out), read_stderr(stderr), child.wait());
    let failed = |error: std::io::Error| IngestError::new(IngestCode::ToolFailed, format!("{program}: {error}"));
    read_out.map_err(failed)?;
    Ok(ToolOutput {
        exit_code: exit_code(status.map_err(failed)?),
        stdout: out,
        stderr: read_err.map_err(failed)?,
    })
}

/// Runs a tool and counts its stdout's bytes instead of keeping them, so a
/// decode's PCM is never held.
pub async fn run_counting<S: AsRef<OsStr>>(program: &str, args: &[S]) -> IngestResult<(i32, u64, String)> {
    let mut child = command(program, args)
        .spawn()
        .map_err(|error| start_error(program, error))?;
    let mut stdout = child.stdout.take().expect("piped");
    let stderr = child.stderr.take().expect("piped");
    let count = async {
        let mut total = 0u64;
        let mut chunk = vec![0u8; 64 * 1024];
        loop {
            let read = stdout.read(&mut chunk).await?;
            if read == 0 {
                return Ok::<_, std::io::Error>(total);
            }
            total += read as u64;
        }
    };
    let (counted, read_err, status) = tokio::join!(count, read_stderr(stderr), child.wait());
    let failed = |error: std::io::Error| IngestError::new(IngestCode::ToolFailed, format!("{program}: {error}"));
    Ok((
        exit_code(status.map_err(failed)?),
        counted.map_err(failed)?,
        read_err.map_err(failed)?,
    ))
}
