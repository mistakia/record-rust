//! Decoded audio (§6.4.1 step 4): the decoded sample count per channel and
//! the sample rate, a function of the audio alone rather than of the
//! container's header. ffmpeg decodes the first audio stream to mono 16-bit
//! PCM, which keeps the per-channel sample count, and the bytes are counted
//! as they stream, so a long mix is never held in memory.
//!
//! The same run's stderr lists the input: its container, each stream's kind
//! and codec, and which video streams are attached pictures. That listing
//! supplies the §6.3.2 format fields and the artwork to extract.

use std::path::Path;

use super::tools::run_counting;
use super::{IngestCode, IngestError, IngestResult, Toolchain};

const BYTES_PER_SAMPLE: u64 = 2;

/// What the input listing names.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct StreamInfo {
    /// The demuxer, as ffmpeg names it (`flac`, `matroska,webm`).
    pub container: Option<String>,
    /// The first audio stream's codec, sample rate and channel count.
    pub codec: Option<String>,
    pub codec_profile: Option<String>,
    pub sample_rate: Option<u64>,
    pub channels: Option<u64>,
    /// The index among the input's video streams of each attached picture,
    /// in source order.
    pub pictures: Vec<usize>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DecodedAudio {
    pub samples: u64,
    pub rate: u64,
    pub info: StreamInfo,
}

impl DecodedAudio {
    pub fn seconds(&self) -> f64 {
        self.samples as f64 / self.rate as f64
    }
}

pub fn decode_args(file_path: &Path) -> Vec<std::ffi::OsString> {
    let mut args: Vec<std::ffi::OsString> = ["-hide_banner", "-nostdin", "-i"].iter().map(Into::into).collect();
    args.push(file_path.as_os_str().to_owned());
    args.extend(
        [
            "-map",
            "0:a:0",
            "-vn",
            "-ac",
            "1",
            "-c:a",
            "pcm_s16le",
            "-f",
            "s16le",
            "pipe:1",
        ]
        .iter()
        .map(Into::into),
    );
    args
}

pub async fn decode_audio(file_path: &Path, toolchain: &Toolchain) -> IngestResult<DecodedAudio> {
    let shown = file_path.display();
    let (exit_code, bytes, stderr) = run_counting(&toolchain.ffmpeg_path, &decode_args(file_path)).await?;
    if exit_code != 0 {
        let last = stderr
            .trim()
            .lines()
            .last()
            .map(str::to_owned)
            .unwrap_or_else(|| format!("exit {exit_code}"));
        return Err(IngestError::new(
            IngestCode::NoAudio,
            format!("ffmpeg could not decode {shown}: {last}"),
        ));
    }
    let rate = output_rate(&stderr).ok_or_else(|| {
        IngestError::new(
            IngestCode::ToolFailed,
            format!("ffmpeg reported no output sample rate for {shown}"),
        )
    })?;
    let samples = bytes / BYTES_PER_SAMPLE;
    if samples == 0 {
        return Err(IngestError::new(
            IngestCode::InvalidDuration,
            format!("{shown} decodes to zero samples"),
        ));
    }
    Ok(DecodedAudio {
        samples,
        rate,
        info: input_info(&stderr),
    })
}

/// The `Stream #0:1(eng): Audio: aac (LC), 44100 Hz, ...` line as its kind
/// and the description after it.
fn stream_line(line: &str) -> Option<(&str, &str)> {
    let rest = line.trim_start().strip_prefix("Stream #")?;
    let mut parts = rest.splitn(3, ": ");
    parts.next()?;
    Some((parts.next()?, parts.next().unwrap_or_default()))
}

fn hertz(description: &str) -> Option<u64> {
    description
        .split(", ")
        .find_map(|part| part.strip_suffix(" Hz")?.trim().parse().ok())
        .filter(|rate| *rate > 0)
}

/// The sample rate of the decoded output: the last `pcm_s16le` stream line.
fn output_rate(stderr: &str) -> Option<u64> {
    stderr
        .lines()
        .filter_map(stream_line)
        .filter(|(kind, description)| *kind == "Audio" && description.starts_with("pcm_s16le"))
        .filter_map(|(_, description)| hertz(description))
        .next_back()
}

fn channel_count(layout: &str) -> Option<u64> {
    let layout = layout.trim();
    if let Some(count) = layout.strip_suffix(" channels") {
        return count.trim().parse().ok();
    }
    let base = layout.split('(').next().unwrap_or_default();
    Some(match base {
        "mono" => 1,
        "stereo" | "downmix" => 2,
        "2.1" | "3.0" => 3,
        "3.1" | "4.0" | "quad" => 4,
        "4.1" | "5.0" => 5,
        "5.1" | "6.0" => 6,
        "6.1" | "7.0" => 7,
        "7.1" => 8,
        _ => return None,
    })
}

/// The input section of the listing: everything before the stream mapping.
pub fn input_info(stderr: &str) -> StreamInfo {
    let mut info = StreamInfo::default();
    let mut video_index = 0;
    let mut audio_seen = false;
    for line in stderr.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("Stream mapping:") || trimmed.starts_with("Output #") {
            break;
        }
        if let Some(rest) = trimmed.strip_prefix("Input #0, ") {
            info.container = rest.split(", from '").next().map(str::to_owned);
            continue;
        }
        let Some((kind, description)) = stream_line(line) else {
            continue;
        };
        match kind {
            "Audio" if !audio_seen => {
                audio_seen = true;
                let head = description.split(", ").next().unwrap_or_default();
                info.codec = head.split_whitespace().next().map(str::to_owned);
                info.codec_profile = head
                    .split_once(" (")
                    .and_then(|(_, rest)| rest.split(')').next())
                    .filter(|profile| !profile.contains(" / ") && !profile.is_empty())
                    .map(str::to_owned);
                info.sample_rate = hertz(description);
                let parts: Vec<&str> = description.split(", ").collect();
                info.channels = parts
                    .iter()
                    .position(|part| part.ends_with(" Hz"))
                    .and_then(|index| parts.get(index + 1))
                    .and_then(|layout| channel_count(layout));
            }
            "Video" => {
                if description.contains("(attached pic)") {
                    info.pictures.push(video_index);
                }
                video_index += 1;
            }
            _ => {}
        }
    }
    info
}

/// Whether a codec is lossless, for the codecs ffmpeg names; `None` for one
/// this table does not know.
pub fn lossless(codec: &str) -> Option<bool> {
    const LOSSLESS: [&str; 9] = [
        "flac", "alac", "wavpack", "ape", "tta", "mlp", "truehd", "tak", "shorten",
    ];
    const LOSSY: [&str; 12] = [
        "mp3",
        "mp2",
        "aac",
        "vorbis",
        "opus",
        "ac3",
        "eac3",
        "wmav1",
        "wmav2",
        "speex",
        "amr_nb",
        "musepack7",
    ];
    if codec.starts_with("pcm_") || LOSSLESS.contains(&codec) {
        Some(true)
    } else if LOSSY.contains(&codec) || codec.starts_with("mp3") || codec.starts_with("musepack") {
        Some(false)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTING: &str = "Input #0, flac, from '/tmp/tagged.flac':
  Metadata:
    title           : T one
  Duration: 00:00:10.00, start: 0.000000, bitrate: 166 kb/s
  Stream #0:0: Audio: flac, 44100 Hz, stereo, s16
  Stream #0:1: Video: png, rgb24(pc, gbr/unknown/unknown), 64x64 [SAR 1:1 DAR 1:1], 90k tbr, 90k tbn (attached pic)
    Metadata:
      comment         : Other
  Stream #0:2: Video: png, rgb24(pc), 64x64, 90k tbr, 90k tbn (attached pic)
Stream mapping:
  Stream #0:0 -> #0:0 (flac (native) -> pcm_s16le (native))
Output #0, s16le, to 'pipe:1':
  Stream #0:0: Audio: pcm_s16le, 44100 Hz, mono, s16, 705 kb/s
";

    #[test]
    fn reads_the_listing() {
        assert_eq!(output_rate(LISTING), Some(44100));
        assert_eq!(
            input_info(LISTING),
            StreamInfo {
                container: Some("flac".into()),
                codec: Some("flac".into()),
                codec_profile: None,
                sample_rate: Some(44100),
                channels: Some(2),
                pictures: vec![0, 1],
            }
        );
        let aac = input_info(
            "Input #0, mov,mp4,m4a,3gp,3g2,mj2, from 'x.m4a':\n  Stream #0:0[0x1](und): Audio: aac (LC) (mp4a / 0x6134706D), 48000 Hz, 5.1(side), fltp, 128 kb/s (default)\n",
        );
        assert_eq!(aac.container.as_deref(), Some("mov,mp4,m4a,3gp,3g2,mj2"));
        assert_eq!(aac.codec.as_deref(), Some("aac"));
        assert_eq!(aac.codec_profile.as_deref(), Some("LC"));
        assert_eq!(aac.channels, Some(6));
        assert_eq!(lossless("pcm_s16le"), Some(true));
        assert_eq!(lossless("aac"), Some(false));
        assert_eq!(lossless("unheard"), None);
    }
}
