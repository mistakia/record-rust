//! MIME types from leading bytes, for the types record-node's file-type
//! sniffing gives the images and audio the node serves. A blob of any other
//! type sniffs as nothing.

/// The leading bytes a sniff reads.
pub const SNIFF_BYTES: usize = 4100;

fn starts(bytes: &[u8], prefix: &[u8]) -> bool {
    bytes.starts_with(prefix)
}

fn at(bytes: &[u8], offset: usize, part: &[u8]) -> bool {
    bytes.get(offset..offset + part.len()) == Some(part)
}

/// The ISO base media `ftyp` major brand, when the bytes carry one.
fn ftyp_brand(bytes: &[u8]) -> Option<&[u8]> {
    at(bytes, 4, b"ftyp").then(|| bytes.get(8..12)).flatten()
}

pub fn sniff_image(bytes: &[u8]) -> Option<&'static str> {
    if starts(bytes, &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]) {
        return Some("image/png");
    }
    if starts(bytes, &[0xff, 0xd8, 0xff]) {
        return Some("image/jpeg");
    }
    if starts(bytes, b"GIF87a") || starts(bytes, b"GIF89a") {
        return Some("image/gif");
    }
    if starts(bytes, b"RIFF") && at(bytes, 8, b"WEBP") {
        return Some("image/webp");
    }
    if starts(bytes, b"BM") && bytes.len() >= 14 {
        return Some("image/bmp");
    }
    if starts(bytes, &[0x49, 0x49, 0x2a, 0x00]) || starts(bytes, &[0x4d, 0x4d, 0x00, 0x2a]) {
        return Some("image/tiff");
    }
    if starts(bytes, &[0x00, 0x00, 0x01, 0x00]) {
        return Some("image/x-icon");
    }
    if starts(bytes, &[0xff, 0x0a]) || starts(bytes, &[0, 0, 0, 0x0c, b'J', b'X', b'L', b' ', 0x0d, 0x0a, 0x87, 0x0a]) {
        return Some("image/jxl");
    }
    if starts(bytes, b"8BPS") {
        return Some("image/vnd.adobe.photoshop");
    }
    match ftyp_brand(bytes) {
        Some(b"avif") | Some(b"avis") => Some("image/avif"),
        Some(b"heic") | Some(b"heix") | Some(b"mif1") | Some(b"msf1") | Some(b"hevc") | Some(b"hevx") => {
            Some("image/heic")
        }
        _ => None,
    }
}

/// An MPEG audio frame header: sync, a known version and layer.
fn mpeg_frame(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] == 0xff && bytes[1] & 0xe0 == 0xe0 && bytes[1] & 0x06 != 0
}

pub fn sniff_audio(bytes: &[u8]) -> Option<&'static str> {
    if starts(bytes, b"ID3") {
        return Some("audio/mpeg");
    }
    if starts(bytes, b"fLaC") {
        return Some("audio/flac");
    }
    if starts(bytes, b"OggS") {
        return Some(if at(bytes, 28, b"OpusHead") {
            "audio/ogg; codecs=opus"
        } else {
            "audio/ogg"
        });
    }
    if starts(bytes, b"RIFF") && at(bytes, 8, b"WAVE") {
        return Some("audio/wav");
    }
    if starts(bytes, b"FORM") && (at(bytes, 8, b"AIFF") || at(bytes, 8, b"AIFC")) {
        return Some("audio/aiff");
    }
    if starts(bytes, &[0x1a, 0x45, 0xdf, 0xa3]) {
        let head = &bytes[..bytes.len().min(64)];
        let webm = head.windows(4).any(|window| window == b"webm");
        return Some(if webm { "video/webm" } else { "video/x-matroska" });
    }
    if let Some(brand) = ftyp_brand(bytes) {
        return Some(match brand {
            b"M4A " | b"M4B " | b"M4P " => "audio/x-m4a",
            b"qt  " => "video/quicktime",
            _ => "video/mp4",
        });
    }
    if starts(bytes, &[0xff, 0xf1]) || starts(bytes, &[0xff, 0xf9]) {
        return Some("audio/aac");
    }
    if mpeg_frame(bytes) {
        return Some("audio/mpeg");
    }
    sniff_image(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_types() {
        assert_eq!(
            sniff_image(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0]),
            Some("image/png")
        );
        assert_eq!(sniff_image(b"plain text, not an image"), None);
        assert_eq!(sniff_audio(b"fLaC\0\0\0"), Some("audio/flac"));
        assert_eq!(sniff_audio(b"RIFF\0\0\0\0WAVEfmt "), Some("audio/wav"));
        assert_eq!(sniff_audio(b"\0\0\0\x20ftypM4A \0\0"), Some("audio/x-m4a"));
        assert_eq!(sniff_audio(b"hello"), None);
    }
}
