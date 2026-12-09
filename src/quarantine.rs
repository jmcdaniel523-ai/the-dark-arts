//! Download Quarantine & Real Binary Metadata Stripper (JPEG EXIF + PNG Chunks).
//!
//! Stores quarantined files strictly inside the app/Encrypted Drive `quarantine/`
//! folder rather than the host `Downloads` folder, strips hidden EXIF/GPS/author
//! metadata natively in pure Rust, and computes SHA-256 receipts.

use std::fs;
use std::path::{Path, PathBuf};

use crate::integrity;

#[derive(Clone, Debug)]
pub struct QuarantineItem {
    pub file_name: String,
    pub original_bytes: usize,
    pub stripped_bytes: usize,
    pub removed_chunks: usize,
    pub sha256: String,
}

pub fn quarantine_dir(sanctuary_override: Option<&Path>) -> PathBuf {
    if let Some(dir) = sanctuary_override {
        return dir.join("quarantine");
    }
    let base = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("quarantine")
}

/// Strip JPEG EXIF/APP1/APP2/APP13/COM metadata segments (`0xFFE1..0xFFEF`, `0xFFFE`).
pub fn strip_jpeg_metadata(bytes: &[u8]) -> (Vec<u8>, usize) {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return (bytes.to_vec(), 0);
    }
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&[0xFF, 0xD8]);
    let mut i = 2usize;
    let mut removed = 0usize;

    while i + 1 < bytes.len() {
        if bytes[i] != 0xFF {
            out.extend_from_slice(&bytes[i..]);
            break;
        }
        let marker = bytes[i + 1];
        // Start of Scan (0xDA) or End of Image (0xD9): copy remainder verbatim
        if marker == 0xDA || marker == 0xD9 {
            out.extend_from_slice(&bytes[i..]);
            break;
        }
        if i + 3 >= bytes.len() {
            out.extend_from_slice(&bytes[i..]);
            break;
        }
        let seg_len = u16::from_be_bytes([bytes[i + 2], bytes[i + 3]]) as usize;
        if seg_len < 2 || i + 2 + seg_len > bytes.len() {
            out.extend_from_slice(&bytes[i..]);
            break;
        }
        // Strip APP1..APP15 (EXIF, XMP, ICC, Photoshop) and COM (0xFE)
        if (0xE1..=0xEF).contains(&marker) || marker == 0xFE {
            removed += 1;
        } else {
            out.extend_from_slice(&bytes[i..i + 2 + seg_len]);
        }
        i += 2 + seg_len;
    }
    (out, removed)
}

/// Strip PNG text/EXIF metadata chunks (`tEXt`, `zTXt`, `iTXt`, `eXIf`, `tIME`).
pub fn strip_png_metadata(bytes: &[u8]) -> (Vec<u8>, usize) {
    const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if bytes.len() < 8 || &bytes[0..8] != PNG_SIG {
        return (bytes.to_vec(), 0);
    }
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(PNG_SIG);
    let mut i = 8usize;
    let mut removed = 0usize;

    while i + 12 <= bytes.len() {
        let len = u32::from_be_bytes(bytes[i..i + 4].try_into().unwrap()) as usize;
        let chunk_type = &bytes[i + 4..i + 8];
        let total = 12usize.saturating_add(len);
        if i + total > bytes.len() {
            out.extend_from_slice(&bytes[i..]);
            break;
        }
        let is_meta = matches!(chunk_type, b"tEXt" | b"zTXt" | b"iTXt" | b"eXIf" | b"tIME");
        if is_meta {
            removed += 1;
        } else {
            out.extend_from_slice(&bytes[i..i + total]);
        }
        i += total;
    }
    (out, removed)
}

/// Quarantine a file from disk, strip JPEG/PNG metadata, and save sanitized copy.
pub fn quarantine_and_strip_file(src_path: &Path, q_dir: &Path) -> Result<QuarantineItem, String> {
    let raw = fs::read(src_path).map_err(|e| format!("Could not read file: {e}"))?;
    let name = src_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("quarantined.bin")
        .to_string();

    let lower = name.to_ascii_lowercase();
    let (clean, removed_chunks) = if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        strip_jpeg_metadata(&raw)
    } else if lower.ends_with(".png") {
        strip_png_metadata(&raw)
    } else {
        (raw.clone(), 0)
    };

    fs::create_dir_all(q_dir).map_err(|e| format!("Could not create quarantine dir: {e}"))?;
    let prefix = if lower.ends_with(".jpg") || lower.ends_with(".jpeg") || lower.ends_with(".png") {
        "stripped_"
    } else {
        "quarantined_"
    };
    let out_name = format!("{prefix}{name}");
    let dst = q_dir.join(&out_name);
    fs::write(&dst, &clean).map_err(|e| format!("Could not write quarantined file: {e}"))?;

    Ok(QuarantineItem {
        file_name: out_name,
        original_bytes: raw.len(),
        stripped_bytes: clean.len(),
        removed_chunks,
        sha256: integrity::compute_sha256_hex(&clean),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_png_text_metadata_chunk_cleanly() {
        let mut png = Vec::new();
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        // Fake tEXt chunk: len=4, type="tEXt", data="GPS!", crc=4 bytes
        png.extend_from_slice(&4u32.to_be_bytes());
        png.extend_from_slice(b"tEXt");
        png.extend_from_slice(b"GPS!");
        png.extend_from_slice(&[0u8; 4]);
        // Fake IEND chunk
        png.extend_from_slice(&0u32.to_be_bytes());
        png.extend_from_slice(b"IEND");
        png.extend_from_slice(&[0u8; 4]);

        let (cleaned, removed) = strip_png_metadata(&png);
        assert_eq!(removed, 1);
        assert!(cleaned.len() < png.len());
    }
}
