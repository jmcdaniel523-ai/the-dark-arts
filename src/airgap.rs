//! Air-Gapped Cold Signer Mode, Hard Network Kill-Switch & Animated QR Code PSBT Engine.
//!
//! Enables true zero-network cold signing workflows on an offline machine or Clean OS Live USB:
//! - Hard network kill-switch (`--airgapped` CLI flag or live toggle) blocking Tor, RPC, search,
//!   live fetch, and broadcast calls while allowing offline `.vault` derivation and BIP-174 signing.
//! - Multi-part animated QR framing (`ARCGAP1/<idx>/<total>/<sha256-8>/<chunk>`) with out-of-order
//!   reassembly and SHA-256 integrity verification, plus single-frame raw PSBT/TX support.
//! - Pure-Rust scannable QR image rendering (`qrcode`), PNG QR export, and PNG QR decoding (`rqrr`).
//! - Standard binary BIP-174 `.psbt` (Coldcard / Sparrow / SeedSigner compatible) and Base64 `.psbt.txt`
//!   microSD / USB file import and export.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use eframe::egui::{self, Color32};
use qrcode::{Color as QrColor, EcLevel, QrCode};
use sha2::{Digest, Sha256};

use crate::btc_tx::PsbtSummary;

pub const AIRGAP_QR_PREFIX: &str = "ARCGAP1";
pub const DEFAULT_QR_CHUNK_CHARS: usize = 200;
const PSBT_MAGIC: &[u8; 5] = b"psbt\xff";

/// Hard network kill-switch gate checked before every outbound socket, Tor daemon launch,
/// Electrum/Monero RPC call, or live browser fetch.
pub fn ensure_network_allowed(airgap_mode: bool, action: &str) -> Result<(), String> {
    if airgap_mode {
        Err(format!(
            "BLOCKED BY AIR-GAPPED SIGNER MODE: '{action}' requires networking, which is disabled on this machine. Transfer PSBTs strictly via QR code or microSD .psbt files."
        ))
    } else {
        Ok(())
    }
}

fn payload_sha256_prefix8(payload: &str) -> String {
    let digest = Sha256::digest(payload.as_bytes());
    format!(
        "{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3]
    )
}

/// Splits any Base64 PSBT or finalized raw TX hex into scannable `ARCGAP1` QR frames.
/// Every frame carries its 1-based index, total frame count, and an 8-hex SHA-256 payload lock.
pub fn encode_qr_frames(payload: &str, max_chunk_chars: usize) -> Result<Vec<String>, String> {
    let clean: String = payload.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.is_empty() {
        return Err("Cannot encode an empty payload to QR frames.".into());
    }
    let chunk_size = max_chunk_chars.clamp(40, 800);
    let digest8 = payload_sha256_prefix8(&clean);
    let bytes = clean.as_bytes();
    let total = bytes.len().div_ceil(chunk_size).max(1);

    let mut frames = Vec::with_capacity(total);
    for (i, chunk) in bytes.chunks(chunk_size).enumerate() {
        let chunk_str = std::str::from_utf8(chunk)
            .map_err(|e| format!("Non-UTF8 payload chunk: {e}"))?;
        frames.push(format!(
            "{AIRGAP_QR_PREFIX}/{}/{total}/{digest8}/{chunk_str}",
            i + 1
        ));
    }
    Ok(frames)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReassemblyStatus {
    InProgress { received: usize, total: usize },
    Complete(String),
}

/// Collects scanned or pasted `ARCGAP1` QR frames in ANY order and verifies SHA-256 integrity.
/// Also accepts raw single-frame Base64 BIP-174 PSBTs (`cHNidP8...`) directly.
#[derive(Clone, Debug, Default)]
pub struct QrFrameReassembler {
    expected_total: Option<usize>,
    expected_digest8: Option<String>,
    chunks: BTreeMap<usize, String>,
}

impl QrFrameReassembler {
    pub fn reset(&mut self) {
        self.expected_total = None;
        self.expected_digest8 = None;
        self.chunks.clear();
    }

    pub fn progress(&self) -> (usize, usize) {
        (self.chunks.len(), self.expected_total.unwrap_or(0))
    }

    pub fn push_frame(&mut self, raw_frame: &str) -> Result<ReassemblyStatus, String> {
        let trimmed = raw_frame.trim();
        if trimmed.is_empty() {
            return Err("Empty QR frame.".into());
        }

        // Direct single-frame raw Base64 BIP-174 PSBT support (Coldcard / Sparrow single QR)
        if trimmed.starts_with("cHNidP8") {
            let clean: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
            self.reset();
            return Ok(ReassemblyStatus::Complete(clean));
        }

        let mut parts = trimmed.splitn(5, '/');
        let prefix = parts.next().unwrap_or("");
        if prefix != AIRGAP_QR_PREFIX {
            return Err(format!(
                "Unrecognized QR frame header '{prefix}'. Expected {AIRGAP_QR_PREFIX}/<idx>/<total>/<hash>/<chunk> or raw Base64 PSBT."
            ));
        }

        let idx: usize = parts
            .next()
            .ok_or_else(|| "Missing QR frame index.".to_string())?
            .parse()
            .map_err(|_| "Invalid QR frame index number.".to_string())?;
        let total: usize = parts
            .next()
            .ok_or_else(|| "Missing QR total frame count.".to_string())?
            .parse()
            .map_err(|_| "Invalid QR total frame count.".to_string())?;
        let digest8 = parts
            .next()
            .ok_or_else(|| "Missing QR SHA-256 integrity tag.".to_string())?
            .to_ascii_lowercase();
        let chunk = parts
            .next()
            .ok_or_else(|| "Missing QR frame chunk data.".to_string())?;

        if total == 0 || idx == 0 || idx > total {
            return Err(format!("QR frame index {idx}/{total} is out of bounds."));
        }
        if digest8.len() != 8 || !digest8.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("Invalid 8-character SHA-256 digest tag in QR frame.".into());
        }

        if let (Some(exp_total), Some(exp_digest)) = (self.expected_total, &self.expected_digest8) {
            if exp_total != total || *exp_digest != digest8 {
                return Err(format!(
                    "Frame belongs to a different payload (digest {digest8}, {total} frames vs active {exp_digest}, {exp_total} frames). Reset reassembler first."
                ));
            }
        } else {
            self.expected_total = Some(total);
            self.expected_digest8 = Some(digest8.clone());
        }

        self.chunks.insert(idx, chunk.to_string());

        if self.chunks.len() == total {
            let mut combined = String::new();
            for i in 1..=total {
                let part = self
                    .chunks
                    .get(&i)
                    .ok_or_else(|| format!("Missing chunk #{i} during reassembly."))?;
                combined.push_str(part);
            }
            let actual_digest8 = payload_sha256_prefix8(&combined);
            if actual_digest8 != digest8 {
                self.reset();
                return Err(format!(
                    "QR SHA-256 integrity mismatch (expected {digest8}, computed {actual_digest8}). Payload rejected."
                ));
            }
            self.reset();
            Ok(ReassemblyStatus::Complete(combined))
        } else {
            Ok(ReassemblyStatus::InProgress {
                received: self.chunks.len(),
                total,
            })
        }
    }

    /// Feeds one or more newline-separated QR frames (e.g., pasted from a barcode scanner or decoded PNG batch).
    pub fn push_batch(&mut self, text: &str) -> Result<ReassemblyStatus, String> {
        let mut last_status = ReassemblyStatus::InProgress {
            received: self.chunks.len(),
            total: self.expected_total.unwrap_or(0),
        };
        let mut saw_any = false;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            saw_any = true;
            last_status = self.push_frame(trimmed)?;
            if matches!(last_status, ReassemblyStatus::Complete(_)) {
                return Ok(last_status);
            }
        }
        if !saw_any {
            return Err("Paste one or more QR frames or a raw Base64 PSBT first.".into());
        }
        Ok(last_status)
    }
}

/// Renders any QR payload string to an `egui::ColorImage` with a 4-module pure white quiet zone
/// and high-contrast dark slate modules for reliable camera/webcam scanning.
pub fn render_qr_color_image(data: &str, module_px: usize) -> Result<egui::ColorImage, String> {
    let code = QrCode::with_error_correction_level(data.as_bytes(), EcLevel::M)
        .map_err(|e| format!("QR generation failed: {e}"))?;
    let modules = code.width();
    let quiet = 4_usize;
    let scale = module_px.clamp(2, 16);
    let side = (modules + quiet * 2) * scale;

    let bg = Color32::WHITE;
    let fg = Color32::from_rgb(13, 15, 18); // High-contrast dark slate (#0D0F12)
    let mut pixels = vec![bg; side * side];

    for my in 0..modules {
        for mx in 0..modules {
            if code[(mx, my)] == QrColor::Dark {
                let x0 = (mx + quiet) * scale;
                let y0 = (my + quiet) * scale;
                for dy in 0..scale {
                    let row_start = (y0 + dy) * side + x0;
                    for dx in 0..scale {
                        pixels[row_start + dx] = fg;
                    }
                }
            }
        }
    }

    Ok(egui::ColorImage {
        size: [side, side],
        pixels,
    })
}

/// Saves a crisp scannable QR code PNG image directly to disk.
pub fn save_qr_png(data: &str, out_path: &Path) -> Result<(), String> {
    let img = render_qr_color_image(data, 6)?;
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Could not create QR output directory: {e}"))?;
        }
    }
    let [w, h] = img.size;
    let mut rgba = Vec::with_capacity(w * h * 4);
    for px in &img.pixels {
        rgba.extend_from_slice(&px.to_array());
    }
    image::save_buffer(out_path, &rgba, w as u32, h as u32, image::ColorType::Rgba8)
        .map_err(|e| format!("Failed saving QR PNG: {e}"))
}

/// Decodes one or more QR codes from a PNG image file using pure-Rust `rqrr`.
pub fn decode_qr_from_png(png_path: &Path) -> Result<Vec<String>, String> {
    let dyn_img = image::open(png_path)
        .map_err(|e| format!("Could not open QR image '{}': {e}", png_path.display()))?;
    let luma = dyn_img.to_luma8();
    let (w, h) = luma.dimensions();
    let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(
        w as usize,
        h as usize,
        |x, y| luma.get_pixel(x as u32, y as u32)[0],
    );
    let grids = prepared.detect_grids();
    if grids.is_empty() {
        return Err("No scannable QR code detected in the selected PNG image.".into());
    }

    let mut decoded = Vec::new();
    for grid in grids {
        if let Ok((_meta, content)) = grid.decode() {
            decoded.push(content);
        }
    }
    if decoded.is_empty() {
        return Err("QR grid detected but payload could not be decoded cleanly.".into());
    }
    Ok(decoded)
}

/// Exports a Base64 BIP-174 PSBT to standard raw binary `.psbt` bytes for microSD / USB sneakernet
/// transfer (compatible with Coldcard, Sparrow, SeedSigner, and Electrum).
pub fn export_psbt_file(psbt_b64: &str, out_path: &Path) -> Result<usize, String> {
    let clean: String = psbt_b64.chars().filter(|c| !c.is_whitespace()).collect();
    let raw = B64
        .decode(&clean)
        .map_err(|e| format!("Invalid Base64 PSBT for binary export: {e}"))?;
    if raw.len() < PSBT_MAGIC.len() || &raw[..5] != PSBT_MAGIC {
        return Err("Refused to export: payload does not begin with BIP-174 psbt\\xff magic.".into());
    }
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Could not create PSBT output directory: {e}"))?;
        }
    }
    std::fs::write(out_path, &raw)
        .map_err(|e| format!("Could not write PSBT file '{}': {e}", out_path.display()))?;
    Ok(raw.len())
}

/// Imports either a standard binary `.psbt` file (`psbt\xff...`) or a Base64 `.psbt.txt` file
/// from microSD / USB and returns a clean Base64 BIP-174 PSBT string.
pub fn import_psbt_file(path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path)
        .map_err(|e| format!("Could not read PSBT file '{}': {e}", path.display()))?;
    if bytes.len() >= PSBT_MAGIC.len() && &bytes[..5] == PSBT_MAGIC {
        return Ok(B64.encode(&bytes));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| "File is neither binary BIP-174 .psbt nor valid UTF-8 Base64 text.".to_string())?;
    let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let decoded = B64
        .decode(&clean)
        .map_err(|_| "Text file does not contain valid Base64 PSBT data.".to_string())?;
    if decoded.len() < PSBT_MAGIC.len() || &decoded[..5] != PSBT_MAGIC {
        return Err("Decoded file is missing the BIP-174 psbt\\xff magic header.".into());
    }
    Ok(clean)
}

/// UI state for the interactive Air-Gapped Signer & Animated QR Code PSBT panel.
pub struct AirGapUiState {
    pub qr_payload_label: String,
    pub qr_frames: Vec<String>,
    pub qr_frame_idx: usize,
    pub qr_playing: bool,
    pub qr_fps: f32,
    pub last_frame_advance: Instant,
    cached_qr_key: String,
    cached_qr_texture: Option<egui::TextureHandle>,
    pub qr_export_png_path: String,
    pub psbt_export_file_path: String,
    pub psbt_import_file_path: String,
    pub qr_import_png_path: String,
    pub qr_import_paste: String,
    pub reassembler: QrFrameReassembler,
    pub inspected_psbt_b64: String,
    pub inspected_summary: Option<PsbtSummary>,
    pub status_msg: Option<String>,
}

impl Default for AirGapUiState {
    fn default() -> Self {
        Self {
            qr_payload_label: String::new(),
            qr_frames: Vec::new(),
            qr_frame_idx: 0,
            qr_playing: true,
            qr_fps: 2.0,
            last_frame_advance: Instant::now(),
            cached_qr_key: String::new(),
            cached_qr_texture: None,
            qr_export_png_path: "airgap_psbt_qr.png".into(),
            psbt_export_file_path: "unsigned_tx.psbt".into(),
            psbt_import_file_path: "unsigned_tx.psbt".into(),
            qr_import_png_path: "airgap_psbt_qr.png".into(),
            qr_import_paste: String::new(),
            reassembler: QrFrameReassembler::default(),
            inspected_psbt_b64: String::new(),
            inspected_summary: None,
            status_msg: None,
        }
    }
}

impl AirGapUiState {
    pub fn load_export_payload(&mut self, label: &str, payload: &str) -> Result<usize, String> {
        let frames = encode_qr_frames(payload, DEFAULT_QR_CHUNK_CHARS)?;
        let count = frames.len();
        self.qr_payload_label = label.to_string();
        self.qr_frames = frames;
        self.qr_frame_idx = 0;
        self.qr_playing = count > 1;
        self.last_frame_advance = Instant::now();
        self.cached_qr_key.clear();
        self.cached_qr_texture = None;
        Ok(count)
    }

    pub fn current_frame(&self) -> Option<&str> {
        self.qr_frames.get(self.qr_frame_idx).map(|s| s.as_str())
    }

    pub fn tick_animation(&mut self, ctx: &egui::Context) {
        if self.qr_frames.len() <= 1 || !self.qr_playing {
            return;
        }
        let interval_ms = (1000.0 / self.qr_fps.clamp(0.5, 8.0)) as u64;
        let interval = Duration::from_millis(interval_ms);
        if self.last_frame_advance.elapsed() >= interval {
            self.qr_frame_idx = (self.qr_frame_idx + 1) % self.qr_frames.len();
            self.last_frame_advance = Instant::now();
        }
        ctx.request_repaint_after(Duration::from_millis(interval_ms.min(250)));
    }

    pub fn ensure_current_qr_texture(&mut self, ctx: &egui::Context) -> Result<Option<egui::TextureId>, String> {
        let Some(frame) = self.current_frame() else {
            return Ok(None);
        };
        if self.cached_qr_key != frame || self.cached_qr_texture.is_none() {
            let color_img = render_qr_color_image(frame, 5)?;
            let handle = ctx.load_texture(
                "airgap_psbt_qr_tex",
                color_img,
                egui::TextureOptions::NEAREST,
            );
            self.cached_qr_key = frame.to_string();
            self.cached_qr_texture = Some(handle);
        }
        Ok(self.cached_qr_texture.as_ref().map(|t| t.id()))
    }

    /// Clears all sensitive PSBT strings, QR buffers, and rendered QR textures on Panic Wipe.
    pub fn wipe_sensitive(&mut self) {
        self.qr_payload_label.clear();
        self.qr_frames.clear();
        self.qr_frame_idx = 0;
        self.qr_playing = false;
        self.cached_qr_key.clear();
        self.cached_qr_texture = None;
        self.qr_import_paste.clear();
        self.reassembler.reset();
        self.inspected_psbt_b64.clear();
        self.inspected_summary = None;
        self.status_msg = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::btc_tx::{
        build_real_bip174_psbt, inspect_bip174_psbt, sign_imported_bip174_psbt, BtcNetwork,
        UtxoInput,
    };

    const TEST_MNEMONIC: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn airgap_kill_switch_blocks_all_network_actions() {
        assert!(ensure_network_allowed(true, "Start Managed Tor").is_err());
        assert!(ensure_network_allowed(true, "Broadcast Raw TX").is_err());
        assert!(ensure_network_allowed(false, "Start Managed Tor").is_ok());
    }

    #[test]
    fn multipart_qr_frames_reassemble_out_of_order_and_reject_tampering() {
        let payload = "cHNidP8BAHECAAAA".repeat(40); // 640 chars -> multiple frames
        let frames = encode_qr_frames(&payload, 150).expect("encode frames");
        assert!(frames.len() >= 4);

        let mut reassembler = QrFrameReassembler::default();
        // Feed in reverse order with a duplicate frame to verify out-of-order & dedup safety
        for (i, frame) in frames.iter().rev().enumerate() {
            let status = reassembler.push_frame(frame).expect("push frame");
            if i == 0 {
                // Push duplicate of first received frame
                let dup = reassembler.push_frame(frame).expect("dup ok");
                assert!(matches!(dup, ReassemblyStatus::InProgress { received: 1, .. }));
            }
            if i + 1 < frames.len() {
                assert!(matches!(status, ReassemblyStatus::InProgress { .. }));
            } else {
                assert_eq!(status, ReassemblyStatus::Complete(payload.clone()));
            }
        }

        // Tamper one character in the last frame chunk -> SHA-256 lock must reject!
        let mut bad_frames = frames.clone();
        if let Some(last) = bad_frames.last_mut() {
            last.pop();
            last.push('Z');
        }
        let mut r2 = QrFrameReassembler::default();
        for f in &bad_frames[..bad_frames.len() - 1] {
            r2.push_frame(f).expect("ok chunk");
        }
        let tampered_err = r2.push_frame(bad_frames.last().unwrap());
        assert!(tampered_err.is_err());
    }

    #[test]
    fn qr_png_encode_and_rqrr_decode_roundtrip_is_scannable() {
        let sample = "ARCGAP1/1/1/deadbeef/cHNidP8BAHECAAAA_SCANNABLE_TEST";
        let tmp = std::env::temp_dir().join("veilgate_airgap_qr_test.png");
        save_qr_png(sample, &tmp).expect("save qr png");
        let decoded = decode_qr_from_png(&tmp).expect("decode qr png");
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(decoded, vec![sample.to_string()]);
    }

    #[test]
    fn binary_psbt_microsd_export_and_import_roundtrip() {
        let utxos = vec![UtxoInput {
            txid_hex: "1111111111111111111111111111111111111111111111111111111111111111".into(),
            vout: 0,
            value_sats: 100_000,
            address_index: 0,
        }];
        let (psbt, _, _, _) = build_real_bip174_psbt(
            TEST_MNEMONIC,
            BtcNetwork::Testnet,
            &utxos,
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            50_000,
            5,
        )
        .expect("build psbt");
        let psbt_b64 = psbt.to_string();

        let tmp = std::env::temp_dir().join("veilgate_airgap_roundtrip.psbt");
        let written = export_psbt_file(&psbt_b64, &tmp).expect("export binary psbt");
        assert!(written > 50);

        let reimported = import_psbt_file(&tmp).expect("import binary psbt");
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(reimported, psbt_b64);
    }

    #[test]
    fn full_offline_airgap_qr_sign_cycle_produces_valid_signed_tx() {
        // 1. Watch-only online machine builds an UNSIGNED BIP-174 PSBT
        let utxos = vec![UtxoInput {
            txid_hex: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            vout: 0,
            value_sats: 120_000,
            address_index: 0,
        }];
        // Use BIP-173's standard external Bech32 address (distinct from TEST_MNEMONIC's own keys)
        let dest = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
        let (unsigned_psbt, _, expected_fee, expected_change) = build_real_bip174_psbt(
            TEST_MNEMONIC,
            BtcNetwork::Mainnet,
            &utxos,
            dest,
            60_000,
            8,
        )
        .expect("build unsigned psbt");
        let unsigned_b64 = unsigned_psbt.to_string();

        // 2. Online machine exports unsigned PSBT as multi-frame QR
        let qr_frames = encode_qr_frames(&unsigned_b64, 120).expect("qr frames");
        assert!(qr_frames.len() >= 2);

        // 3. Offline air-gapped machine scans QR frames and reassembles PSBT
        let mut reassembler = QrFrameReassembler::default();
        let batch = qr_frames.join("\n");
        let reassembled = match reassembler.push_batch(&batch).expect("reassemble") {
            ReassemblyStatus::Complete(s) => s,
            other => panic!("expected complete PSBT, got {other:?}"),
        };
        assert_eq!(reassembled, unsigned_b64);

        // 4. Offline operator inspects human-readable destinations & exact miner fee
        let summary = inspect_bip174_psbt(&reassembled, BtcNetwork::Mainnet).expect("inspect");
        assert_eq!(summary.inputs_count, 1);
        assert_eq!(summary.total_input_sats, Some(120_000));
        assert_eq!(summary.fee_sats, Some(expected_fee));
        assert_eq!(summary.outputs[0].address, dest);
        assert_eq!(summary.outputs[0].value_sats, 60_000);
        assert_eq!(summary.signed_inputs, 0);

        // 5. Offline machine signs strictly in RAM using unlocked .vault mnemonic
        let signed = sign_imported_bip174_psbt(&reassembled, TEST_MNEMONIC, BtcNetwork::Mainnet)
            .expect("sign imported psbt offline");
        assert_eq!(signed.fee_sats, expected_fee);
        assert_eq!(signed.change_sats, expected_change);
        assert_eq!(signed.txid.len(), 64);

        // 6. Verify signed PSBT now shows 1/1 signed & finalized inputs and encodes cleanly to QR
        let signed_summary =
            inspect_bip174_psbt(&signed.psbt_base64, BtcNetwork::Mainnet).expect("inspect signed");
        assert_eq!(signed_summary.signed_inputs, 1);
        assert_eq!(signed_summary.finalized_inputs, 1);
        let return_qr = encode_qr_frames(&signed.raw_tx_hex, DEFAULT_QR_CHUNK_CHARS)
            .expect("encode signed tx qr");
        assert!(!return_qr.is_empty());
    }
}
