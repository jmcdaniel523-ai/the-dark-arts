//! Offline Ed25519 Commercial Licensing for The Dark Arts (Alchemist Pro).
//!
//! Security guarantees:
//! - Verifies `TDA2.<base64url_json>.<base64url_ed25519_sig>` completely offline against the
//!   embedded Arcane Design Studio LLC Ed25519 public verifying key (zero phone-home required).
//! - Rejects raw 13-19 digit card numbers (PCI DSS SAQ-A — Hosted Stripe Checkout only).
//! - Private signing key never exists in source code or binaries.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub const OFFICIAL_ED25519_PUBLIC_KEY_HEX: &str =
    "284fd3aae8be45c2e3580be018382aeab122ec0ec38a6019c256139c07eeecee";

pub const OFFICIAL_DARK_ARTS_CHECKOUT_URL: &str = "https://thedarkartsstudio.com/#pro";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DarkArtsLicenseState {
    pub tier: String,
    pub valid: bool,
    pub offline_verified: bool,
    pub licensee: String,
    pub entitlements: Vec<String>,
    pub checkout_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DarkArtsLicensePayload {
    #[serde(default)]
    product: Option<String>,
    sub: String,
    tier: String,
    #[serde(default)]
    entitlements: Vec<String>,
}

fn hex_decode_32(hex_str: &str) -> Result<[u8; 32], String> {
    if hex_str.len() != 64 {
        return Err("Invalid Ed25519 public key length.".into());
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex_str[i * 2..i * 2 + 2], 16)
            .map_err(|_| "Malformed Ed25519 public key hex.".to_string())?;
    }
    Ok(out)
}

pub fn default_community_license() -> DarkArtsLicenseState {
    DarkArtsLicenseState {
        tier: "Community Free".into(),
        valid: true,
        offline_verified: true,
        licensee: "Community User".into(),
        entitlements: vec![
            "tor_onion_browser".into(),
            "pgp_grimoire".into(),
            "phishing_shield".into(),
        ],
        checkout_url: OFFICIAL_DARK_ARTS_CHECKOUT_URL.into(),
    }
}

fn license_file(data_dir: &Path) -> PathBuf {
    data_dir.join("dark-arts-license.json")
}

pub fn load_license(data_dir: &Path) -> DarkArtsLicenseState {
    if let Ok(raw) = fs::read_to_string(license_file(data_dir)) {
        if let Ok(st) = serde_json::from_str::<DarkArtsLicenseState>(&raw) {
            return st;
        }
    }
    default_community_license()
}

pub fn activate_offline_license(data_dir: &Path, token: &str) -> Result<DarkArtsLicenseState, String> {
    activate_offline_license_with_pubkey(data_dir, token, OFFICIAL_ED25519_PUBLIC_KEY_HEX)
}

pub fn activate_offline_license_with_pubkey(
    data_dir: &Path,
    token: &str,
    pub_hex: &str,
) -> Result<DarkArtsLicenseState, String> {
    let cleaned = token.trim();
    if cleaned.is_empty() {
        return Err("Paste a signed TDA2 license key first.".into());
    }
    let digits: String = cleaned.chars().filter(|c| c.is_ascii_digit()).collect();
    if cleaned.len() <= 24 && (13..=19).contains(&digits.len()) && !cleaned.contains('.') {
        return Err(
            "Cardholder numbers are never accepted inside desktop software. Use Hosted Stripe Checkout."
                .into(),
        );
    }

    let parts: Vec<&str> = cleaned.split('.').collect();
    if parts.len() != 3 || parts[0] != "TDA2" {
        return Err("Invalid license format. Expected signed Ed25519 TDA2 token.".into());
    }

    let pub_arr = hex_decode_32(pub_hex)?;
    let vk = VerifyingKey::from_bytes(&pub_arr)
        .map_err(|_| "Malformed embedded Ed25519 verifying key.".to_string())?;
    let sig_bytes = B64URL
        .decode(parts[2])
        .map_err(|_| "License signature is not valid base64url.".to_string())?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "Ed25519 signature must be 64 bytes.".to_string())?;
    let sig = Signature::from_bytes(&sig_arr);
    let signing_input = format!("TDA2.{}", parts[1]);
    vk.verify_strict(signing_input.as_bytes(), &sig)
        .map_err(|_| "Ed25519 cryptographic signature verification failed.".to_string())?;

    let payload_bytes = B64URL
        .decode(parts[1])
        .map_err(|_| "License payload is not valid base64url.".to_string())?;
    let payload: DarkArtsLicensePayload = serde_json::from_slice(&payload_bytes)
        .map_err(|_| "License payload JSON is malformed.".to_string())?;
    if let Some(ref prod) = payload.product {
        if !prod.eq_ignore_ascii_case("dark-arts") && !prod.eq_ignore_ascii_case("the-dark-arts") {
            return Err(format!("License belongs to '{prod}', not The Dark Arts."));
        }
    }

    let state = DarkArtsLicenseState {
        tier: payload.tier,
        valid: true,
        offline_verified: true,
        licensee: payload.sub,
        entitlements: if payload.entitlements.is_empty() {
            vec![
                "alchemist_pro_onion_pool".into(),
                "multisig_2of3".into(),
                "encrypted_drive_helper".into(),
                "usb_vault_backup".into(),
            ]
        } else {
            payload.entitlements
        },
        checkout_url: OFFICIAL_DARK_ARTS_CHECKOUT_URL.into(),
    };
    fs::create_dir_all(data_dir).map_err(|e| format!("Create dir failed: {e}"))?;
    let serialized = serde_json::to_string_pretty(&state).map_err(|e| e.to_string())?;
    fs::write(license_file(data_dir), serialized).map_err(|e| format!("Save license failed: {e}"))?;
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn verifies_tda2_ed25519_license_and_blocks_pan_and_forgery() {
        let tmp = std::env::temp_dir().join("dark_arts_lic_test");
        let _ = fs::remove_dir_all(&tmp);
        assert!(activate_offline_license(&tmp, "4111 1111 1111 1111").is_err());

        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let pub_hex: String = sk
            .verifying_key()
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        let payload = serde_json::json!({
            "product": "dark-arts",
            "sub": "pro@darkarts.example",
            "tier": "Alchemist Pro",
            "entitlements": ["alchemist_pro_onion_pool", "multisig_2of3"]
        });
        let p_b64 = B64URL.encode(payload.to_string().as_bytes());
        let sig = sk.sign(format!("TDA2.{p_b64}").as_bytes());
        let token = format!("TDA2.{p_b64}.{}", B64URL.encode(sig.to_bytes()));

        let st = activate_offline_license_with_pubkey(&tmp, &token, &pub_hex).unwrap();
        assert_eq!(st.tier, "Alchemist Pro");
        assert!(st.offline_verified);
        assert!(st.entitlements.iter().any(|e| e == "multisig_2of3"));

        let forged = format!("TDA2.{p_b64}.{}", B64URL.encode([0u8; 64]));
        assert!(activate_offline_license_with_pubkey(&tmp, &forged, &pub_hex).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }
}
