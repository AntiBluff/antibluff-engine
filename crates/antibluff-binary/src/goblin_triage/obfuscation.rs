use flate2::read::{GzDecoder, ZlibDecoder};
use regex::Regex;
use std::io::Read;
use std::sync::OnceLock;

pub(super) fn extract_decompressed_blobs(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut blobs = Vec::new();
    let mut i = 0usize;
    while i + 4 < bytes.len() && blobs.len() < 12 {
        // Check Zlib header: 0x78 followed by 0x01, 0x5e, 0x9c, or 0xda
        if bytes[i] == 0x78 && matches!(bytes[i + 1], 0x01 | 0x5e | 0x9c | 0xda) {
            let slice_end = (i + 16384).min(bytes.len());
            let mut decoder = ZlibDecoder::new(&bytes[i..slice_end]).take(65536);
            let mut buf = Vec::new();
            if decoder.read_to_end(&mut buf).is_ok() && buf.len() >= 24 {
                blobs.push((format!("zlib@0x{i:x}"), buf));
                i += 16;
                continue;
            }
        }
        // Check Gzip header: 0x1f 0x8b 0x08
        if bytes[i] == 0x1f && bytes[i + 1] == 0x8b && bytes[i + 2] == 0x08 {
            let slice_end = (i + 32768).min(bytes.len());
            let mut decoder = GzDecoder::new(&bytes[i..slice_end]).take(65536);
            let mut buf = Vec::new();
            if decoder.read_to_end(&mut buf).is_ok() && buf.len() >= 24 {
                blobs.push((format!("gzip@0x{i:x}"), buf));
                i += 16;
                continue;
            }
        }
        i += 1;
    }
    blobs
}

/// Recover HTTP/HTTPS URLs that were obfuscated via constant ASCII byte-shift (`b - shift` or `b + shift`)
/// or single-byte XOR (`b ^ key`), such as `kwwsv=22...` -> `https://...` (`shift = 3`).
pub(super) fn recover_shifted_or_xored_urls(data: &[u8]) -> Vec<String> {
    let mut urls = Vec::new();
    if data.len() < 16 {
        return urls;
    }

    static VALID_SHIFTED_URL_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(valid_url_re) = VALID_SHIFTED_URL_RE
        .get_or_init(|| {
            Regex::new(
                r"^https?://[a-zA-Z0-9][a-zA-Z0-9.-]{3,}\.[a-zA-Z]{2,10}(?::\d{2,5})?/[a-zA-Z0-9_./?=&%-]{2,}$",
            )
            .ok()
        })
        .as_ref()
    else {
        return urls;
    };

    const PREFIXES: &[&[u8]] = &[b"https://", b"http://"];

    for &prefix in PREFIXES {
        let plen = prefix.len();
        let mut idx = 0usize;
        while idx + 16 < data.len() {
            let b0 = data[idx];

            // 1. Check constant byte shift: data[idx + k] == prefix[k] + shift
            let diff = b0.wrapping_sub(prefix[0]);
            if ((1..=16).contains(&diff) || (240..=255).contains(&diff))
                && (1..plen).all(|k| data[idx + k].wrapping_sub(diff) == prefix[k])
            {
                if let Some(url) =
                    decode_url_candidate(data, idx, valid_url_re, |b| b.wrapping_sub(diff))
                {
                    if !urls.contains(&url) {
                        urls.push(url);
                        if urls.len() >= 8 {
                            return urls;
                        }
                    }
                }
                idx += plen;
                continue;
            }

            // 2. Check single-byte XOR key (excluding 0x00 and 0x20 case-flip on plain text)
            let xor_key = b0 ^ prefix[0];
            if xor_key != 0
                && xor_key != 0x20
                && (1..plen).all(|k| (data[idx + k] ^ xor_key) == prefix[k])
            {
                if let Some(url) = decode_url_candidate(data, idx, valid_url_re, |b| b ^ xor_key) {
                    if !urls.contains(&url) {
                        urls.push(url);
                        if urls.len() >= 8 {
                            return urls;
                        }
                    }
                }
                idx += plen;
                continue;
            }

            idx += 1;
        }
    }

    urls
}

fn decode_url_candidate(
    data: &[u8],
    idx: usize,
    valid_url_re: &Regex,
    transform: impl Fn(u8) -> u8,
) -> Option<String> {
    let mut decoded = Vec::new();
    for &b in &data[idx..(idx + 200).min(data.len())] {
        let u = transform(b);
        if (0x21..=0x7e).contains(&u) && !matches!(u, b'"' | b'\'' | b'<' | b'>') {
            decoded.push(u);
        } else {
            break;
        }
    }
    if decoded.len() < 16 {
        return None;
    }
    let s = String::from_utf8(decoded).ok()?;
    valid_url_re.is_match(&s).then_some(s)
}
