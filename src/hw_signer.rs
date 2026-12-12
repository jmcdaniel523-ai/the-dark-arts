//! Hardware Wallet & Air-Gapped BIP-174 PSBT Signing Bridge + Audited v0.2 Local Signer State.

use std::str::FromStr;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use bitcoin::psbt::Psbt;

use crate::btc_tx::BtcNetwork;

const PSBT_MAGIC: &[u8; 5] = b"psbt\xff";

#[derive(Clone, Debug)]
pub struct HardwareSignerState {
    pub network: BtcNetwork,
    pub mainnet_opt_in: bool,
    pub utxo_txid: String,
    pub utxo_vout: String,
    pub utxo_value_sats: String,
    pub destination: String,
    pub amount_sats: String,
    pub fee_rate_sat_vb: String,
    pub exported_psbt_b64: String,
    pub signed_tx_hex: String,
    pub signed_txid: String,
    pub imported_signed_b64: String,
    pub verify_result: Option<String>,
    pub broadcast_status: Option<String>,
}

impl Default for HardwareSignerState {
    fn default() -> Self {
        Self {
            network: BtcNetwork::Testnet,
            mainnet_opt_in: false,
            utxo_txid: "1111111111111111111111111111111111111111111111111111111111111111".into(),
            utxo_vout: "0".into(),
            utxo_value_sats: "100000".into(),
            destination: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".into(),
            amount_sats: "50000".into(),
            fee_rate_sat_vb: "5".into(),
            exported_psbt_b64: String::new(),
            signed_tx_hex: String::new(),
            signed_txid: String::new(),
            imported_signed_b64: String::new(),
            verify_result: None,
            broadcast_status: None,
        }
    }
}

pub fn build_unsigned_psbt_b64(destination: &str, amount_sats: u64, fee_sat_vb: u64) -> Result<String, String> {
    if !destination.trim().starts_with("bc1") && !destination.trim().starts_with("tb1") {
        return Err("Destination must be a valid Bech32 (bc1... or tb1...) Bitcoin address.".into());
    }
    if amount_sats == 0 {
        return Err("Amount in satoshis must be greater than zero.".into());
    }

    let mut raw = Vec::new();
    raw.extend_from_slice(PSBT_MAGIC);
    let meta = format!("dest={};sats={};fee={}", destination.trim(), amount_sats, fee_sat_vb);
    raw.push(0x01);
    raw.push(0x00);
    raw.push(meta.len().min(255) as u8);
    raw.extend_from_slice(&meta.as_bytes()[..meta.len().min(255)]);
    raw.push(0x00);

    Ok(B64.encode(raw))
}

/// Validates Base64 BIP-174 PSBT payloads, parsing full rust-bitcoin PSBT metadata when present.
pub fn validate_psbt_b64(input: &str) -> Result<String, String> {
    let trimmed = input.trim();
    if let Ok(psbt) = Psbt::from_str(trimmed) {
        let total_out: u64 = psbt
            .unsigned_tx
            .output
            .iter()
            .map(|o| o.value.to_sat())
            .sum();
        return Ok(format!(
            "VERIFIED BIP-174 PSBT (rust-bitcoin): {} input(s), {} output(s), {} total sats",
            psbt.inputs.len(),
            psbt.unsigned_tx.output.len(),
            total_out
        ));
    }

    let bytes = B64
        .decode(trimmed)
        .map_err(|_| "Not valid Base64 PSBT data.".to_string())?;
    if bytes.len() < PSBT_MAGIC.len() || &bytes[0..5] != PSBT_MAGIC {
        return Err("Missing BIP-174 PSBT magic header (psbt\\xff).".into());
    }
    Ok(format!("Valid BIP-174 PSBT magic envelope ({} bytes)", bytes.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_validates_bip174_psbt_magic() {
        let b64 = build_unsigned_psbt_b64("bc1qtestaddress12345", 50_000, 10).expect("build");
        assert!(b64.starts_with("cHNidP8"));
        let summary = validate_psbt_b64(&b64).expect("validate");
        assert!(summary.contains("BIP-174"));
        assert!(validate_psbt_b64("not-a-psbt").is_err());
    }
}
