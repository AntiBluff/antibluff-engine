//! CRX2 / CRX3 container header parsing and Chromium extension ID derivation.

use crate::sha256_bytes;
use anyhow::{Context, Result};
use serde_json::{json, Value};

/// Parse a CRX2, CRX3, or raw ZIP buffer and return the inner ZIP payload slice along with header metadata.
pub fn strip_crx_header(data: &[u8]) -> Result<(&[u8], Value)> {
    // Plain ZIP / XPI archive
    if data.starts_with(b"PK\x03\x04") {
        return Ok((
            data,
            json!({
                "format": "zip_or_xpi",
                "header_bytes": 0
            }),
        ));
    }

    if data.len() < 12 || &data[0..4] != b"Cr24" {
        // Fallback: search for PK\x03\x04 within the first 64 KB
        let search_limit = data.len().min(65536);
        if let Some(pk_offset) = data[..search_limit]
            .windows(4)
            .position(|w| w == b"PK\x03\x04")
        {
            return Ok((
                &data[pk_offset..],
                json!({
                    "format": "offset_zip",
                    "header_bytes": pk_offset
                }),
            ));
        }
        anyhow::bail!(
            "Downloaded package is neither a valid CRX ('Cr24') nor a ZIP ('PK') archive"
        );
    }

    let version = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    match version {
        2 => parse_crx2(data),
        3 => parse_crx3(data),
        other => anyhow::bail!("Unsupported CRX format version: {}", other),
    }
}

fn parse_crx2(data: &[u8]) -> Result<(&[u8], Value)> {
    if data.len() < 16 {
        anyhow::bail!("Truncated CRX2 header");
    }
    let pubkey_len = u32::from_le_bytes([data[8], data[9], data[10], data[11]]) as usize;
    let sig_len = u32::from_le_bytes([data[12], data[13], data[14], data[15]]) as usize;
    let zip_offset = 16usize
        .checked_add(pubkey_len)
        .and_then(|v| v.checked_add(sig_len))
        .context("CRX2 header length overflow")?;

    if zip_offset >= data.len() || !data[zip_offset..].starts_with(b"PK") {
        anyhow::bail!(
            "CRX2 payload at offset {} is not a valid ZIP archive",
            zip_offset
        );
    }

    let pubkey_sha256 = sha256_bytes(&data[16..16 + pubkey_len]);
    let derived_crx_id = derive_crx_id_from_sha256_hex(&pubkey_sha256);

    Ok((
        &data[zip_offset..],
        json!({
            "format": "CRX2",
            "version": 2,
            "header_bytes": zip_offset,
            "public_key_len": pubkey_len,
            "signature_len": sig_len,
            "derived_extension_id": derived_crx_id
        }),
    ))
}

fn parse_crx3(data: &[u8]) -> Result<(&[u8], Value)> {
    let header_len = u32::from_le_bytes([data[8], data[9], data[10], data[11]]) as usize;
    let zip_offset = 12usize
        .checked_add(header_len)
        .context("CRX3 header length overflow")?;

    if zip_offset >= data.len() || !data[zip_offset..].starts_with(b"PK") {
        anyhow::bail!(
            "CRX3 payload at offset {} is not a valid ZIP archive",
            zip_offset
        );
    }

    let header_proto = &data[12..zip_offset];
    let header_sha256 = sha256_bytes(header_proto);

    Ok((
        &data[zip_offset..],
        json!({
            "format": "CRX3",
            "version": 3,
            "header_bytes": zip_offset,
            "protobuf_header_len": header_len,
            "protobuf_header_sha256": header_sha256
        }),
    ))
}

/// Chromium derives the 32-character extension ID (`a`..`p`) from the first 128 bits (32 hex nibbles)
/// of the SHA-256 of the public key.
fn derive_crx_id_from_sha256_hex(sha256_hex: &str) -> String {
    sha256_hex
        .chars()
        .take(32)
        .map(|c| {
            let val = c.to_digit(16).unwrap_or(0) as u8;
            (b'a' + val) as char
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_strip_crx3_header() {
        let fake_proto = b"crx3-protobuf-header-bytes";
        let fake_zip = b"PK\x03\x04fakezipcontent";
        let mut buf = Vec::new();
        buf.extend_from_slice(b"Cr24");
        buf.extend_from_slice(&3u32.to_le_bytes());
        buf.extend_from_slice(&(fake_proto.len() as u32).to_le_bytes());
        buf.extend_from_slice(fake_proto);
        buf.extend_from_slice(fake_zip);

        let (zip_slice, meta) = strip_crx_header(&buf).unwrap();
        assert_eq!(zip_slice, fake_zip);
        assert_eq!(meta["format"], "CRX3");
        assert_eq!(meta["protobuf_header_len"], fake_proto.len());
    }

    #[test]
    fn test_strip_crx2_header() {
        let pubkey = b"0123456789abcdef";
        let sig = b"signaturebytes";
        let fake_zip = b"PK\x03\x04crx2zip";
        let mut buf = Vec::new();
        buf.extend_from_slice(b"Cr24");
        buf.extend_from_slice(&2u32.to_le_bytes());
        buf.extend_from_slice(&(pubkey.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(sig.len() as u32).to_le_bytes());
        buf.extend_from_slice(pubkey);
        buf.extend_from_slice(sig);
        buf.extend_from_slice(fake_zip);

        let (zip_slice, meta) = strip_crx_header(&buf).unwrap();
        assert_eq!(zip_slice, fake_zip);
        assert_eq!(meta["format"], "CRX2");
    }
}
