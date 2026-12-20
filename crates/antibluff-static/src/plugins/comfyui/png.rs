//! PNG metadata extraction for embedded ComfyUI `workflow` and `prompt` JSON chunks.

use flate2::read::ZlibDecoder;
use std::io::Read;

const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const MAX_CHUNK_BYTES: usize = 16 * 1024 * 1024;
const MAX_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;

/// Extract ComfyUI `workflow` and `prompt` text payloads from PNG `tEXt`, `zTXt`, and `iTXt` chunks.
pub(super) fn extract_png_comfyui_chunks(bytes: &[u8]) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    if bytes.len() < 8 || &bytes[..8] != PNG_SIG {
        return out;
    }

    let mut pos = 8usize;
    while pos + 12 <= bytes.len() {
        let len = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
            as usize;
        let kind = &bytes[pos + 4..pos + 8];
        pos += 8;

        if kind == b"IEND" {
            break;
        }
        if len > MAX_CHUNK_BYTES || pos.saturating_add(len).saturating_add(4) > bytes.len() {
            break;
        }
        let data = &bytes[pos..pos + len];
        pos += len + 4; // skip data + CRC

        let parsed = match kind {
            b"tEXt" => parse_text_chunk(data),
            b"zTXt" => parse_ztxt_chunk(data),
            b"iTXt" => parse_itxt_chunk(data),
            _ => None,
        };
        if let Some((kw, value)) = parsed {
            if kw.eq_ignore_ascii_case("workflow") {
                out.push(("workflow", value));
            } else if kw.eq_ignore_ascii_case("prompt") {
                out.push(("prompt", value));
            }
        }
    }
    out
}

fn parse_text_chunk(data: &[u8]) -> Option<(String, String)> {
    let nul = data.iter().position(|&b| b == 0)?;
    let kw = String::from_utf8_lossy(&data[..nul]).into_owned();
    let val = String::from_utf8_lossy(&data[nul + 1..]).into_owned();
    Some((kw, val))
}

fn parse_ztxt_chunk(data: &[u8]) -> Option<(String, String)> {
    let nul = data.iter().position(|&b| b == 0)?;
    let kw = String::from_utf8_lossy(&data[..nul]).into_owned();
    let rest = &data[nul + 1..];
    if rest.is_empty() || rest[0] != 0 {
        return None;
    }
    let val = zlib_decompress_capped(&rest[1..])?;
    Some((kw, val))
}

fn parse_itxt_chunk(data: &[u8]) -> Option<(String, String)> {
    let nul1 = data.iter().position(|&b| b == 0)?;
    let kw = String::from_utf8_lossy(&data[..nul1]).into_owned();
    let rest = &data[nul1 + 1..];
    if rest.len() < 2 {
        return None;
    }
    let comp_flag = rest[0];
    let comp_method = rest[1];
    let after_flags = &rest[2..];
    // language_tag \0 translated_keyword \0 text
    let nul2 = after_flags.iter().position(|&b| b == 0)?;
    let after_lang = &after_flags[nul2 + 1..];
    let nul3 = after_lang.iter().position(|&b| b == 0)?;
    let text_bytes = &after_lang[nul3 + 1..];

    let val = if comp_flag == 1 {
        if comp_method != 0 {
            return None;
        }
        zlib_decompress_capped(text_bytes)?
    } else {
        String::from_utf8_lossy(text_bytes).into_owned()
    };
    Some((kw, val))
}

fn zlib_decompress_capped(compressed: &[u8]) -> Option<String> {
    let mut decoder = ZlibDecoder::new(compressed).take(MAX_DECOMPRESSED_BYTES as u64);
    let mut buf = Vec::new();
    decoder.read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}
