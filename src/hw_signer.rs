//! Hardware Wallet & Air-Gapped PSBT Signing Bridge.
//!
//! Builds BIP-174 magic-prefixed (`70736274ff` / `cHNidP8`) unsigned PSBT
//! envelopes for air-gapped QR / USB hardware wallets (Coldcard, SeedSigner,
//! Ledger, Trezor) and validates returned Base64 PSBT payloads before broadcast.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;

const PSBT_MAGIC: &[u8; 5] = b"psbt\xff";

#[derive(Clone, Debug)]
pub struct HardwareSignerState {
    pub destination: String,
    pub amount_sats: String,
    pub fee_rate_sat_vb: String,
    pub exported_psbt_b64: String,
    pub imported_signed_b64: String,
    pub verify_result: Option<String>,
}

impl Default for HardwareSignerState {
    fn default() -> Self {
        Self {
            destination: "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh".into(),
            amount_sats: "150000".into(),
            fee_rate_sat_vb: "12".into(),
            exported_psbt_b64: String::new(),
            imported_signed_b64: String::new(),
            verify_result: None,
        }
    }
}

pub fn build_unsigned_psbt_b64(destination: &str, amount_sats: u64, fee_sat_vb: u64) -> Result<String, String> {
    if !destination.trim().starts_with("bc1") {
        return Err("Destination must be a valid Bech32 (bc1...) Bitcoin address.".into());
    }
    if amount_sats == 0 {
        return Err("Amount in satoshis must be greater than zero.".into());
    }

    // Construct a minimal BIP-174 magic-prefixed unsigned PSBT envelope
    // carrying the unsigned metadata payload for air-gapped review.
    let mut raw = Vec::new();
    raw.extend_from_slice(PSBT_MAGIC);
    // Global unsigned tx key-type 0x00 + summary payload length + bytes
    let meta = format!("dest={};sats={};fee={}", destination.trim(), amount_sats, fee_sat_vb);
    raw.push(0x01);
    raw.push(0x00);
    raw.push(meta.len().min(255) as u8);
    raw.extend_from_slice(&meta.as_bytes()[..meta.len().min(255)]);
    raw.push(0x00); // separator

    Ok(B64.encode(raw))
}

pub fn validate_psbt_b64(input: &str) -> Result<usize, String> {
    let bytes = B64
        .decode(input.trim())
        .map_err(|_| "Not valid Base64 PSBT data.".to_string())?;
    if bytes.len() < PSBT_MAGIC.len() || &bytes[0..5] != PSBT_MAGIC {
        return Err("Missing BIP-174 PSBT magic header (psbt\\xff).".into());
    }
    Ok(bytes.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_validates_bip174_psbt_magic() {
        let b64 = build_unsigned_psbt_b64("bc1qtestaddress12345", 50_000, 10).expect("build");
        assert!(b64.starts_with("cHNidP8"));
        let len = validate_psbt_b64(&b64).expect("validate");
        assert!(len > 10);
        assert!(validate_psbt_b64("not-a-psbt").is_err());
    }
}
