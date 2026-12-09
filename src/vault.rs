//! Real `.vault` Encrypted Cryptocurrency & GPG Key Container engine.
//!
//! Supports `ARCVLT02` Dual-Slot Plausible Deniability containers (plus backward
//! compatibility with `ARCVLT01`).
//!
//! In `ARCVLT02`, every `.vault` file has TWO fixed-size encrypted slots:
//! - Slot 0: Primary encrypted payload (Argon2id + XChaCha20-Poly1305)
//! - Slot 1: Decoy encrypted payload (or indistinguishable OsRng random noise if no decoy is set)
//!
//! An observer inspecting the `.vault` file on disk cannot tell whether a decoy
//! partition exists. Unlocking tries Slot 0 and Slot 1 transparently.

use std::fs;
use std::path::{Path, PathBuf};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::gpg_vault::{self, GpgContact, GpgIdentity};
use crate::wallet_hd;

pub const VAULT_MAGIC_V1: &[u8; 8] = b"ARCVLT01";
pub const VAULT_MAGIC_V2: &[u8; 8] = b"ARCVLT02";
const FORMAT_VERSION_V1: u16 = 1;
const FORMAT_VERSION_V2: u16 = 2;
const V1_HEADER_LEN: usize = 8 + 2 + 4 + 4 + 4 + 32 + 24; // 78 bytes
const SLOT_HEADER_LEN: usize = 4 + 4 + 4 + 32 + 24; // 68 bytes (m, t, p, salt, nonce)
const SLOT_BODY_MAX: usize = 16_384; // Fixed 16 KiB padded ciphertext slot for plausible deniability

const DEFAULT_M_COST_KIB: u32 = 65_536;
const DEFAULT_T_COST: u32 = 3;
const DEFAULT_P_COST: u32 = 4;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultAsset {
    pub symbol: String,
    pub network: String,
    pub receive_address: String,
    pub balance_display: String,
    pub tor_rpc_only: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SwapRecord {
    pub timestamp: String,
    pub summary: String,
    pub route: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultPayload {
    pub vault_name: String,
    pub decoy_enabled: bool,
    #[serde(default)]
    pub is_decoy_session: bool,
    #[serde(default)]
    pub recovery_phrase: String,
    pub notes: String,
    pub assets: Vec<VaultAsset>,
    #[serde(default)]
    pub swap_history: Vec<SwapRecord>,
    #[serde(default)]
    pub gpg_identities: Vec<GpgIdentity>,
    #[serde(default)]
    pub gpg_contacts: Vec<GpgContact>,
}

#[derive(Clone, Debug)]
pub struct VaultEntry {
    pub path: PathBuf,
    pub file_name: String,
    pub unlocked: Option<VaultPayload>,
}

pub fn vaults_dir(sanctuary_override: Option<&Path>) -> PathBuf {
    if let Some(dir) = sanctuary_override {
        return dir.join("vaults");
    }
    let base = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("vaults")
}

pub fn list_vault_files(dir: &Path) -> Vec<VaultEntry> {
    let mut entries = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("vault") {
                let file_name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("unknown.vault")
                    .to_string();
                entries.push(VaultEntry {
                    path,
                    file_name,
                    unlocked: None,
                });
            }
        }
    }
    entries.sort_by(|a, b| a.file_name.cmp(&b.file_name));
    entries
}

const MAX_M_COST_KIB: u32 = 524_288; // 512 MiB cap against DoS/OOM
const MIN_M_COST_KIB: u32 = 8_192;
const MAX_T_COST: u32 = 10;
const MAX_P_COST: u32 = 16;

fn derive_key(
    passphrase: &[u8],
    salt: &[u8; 32],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>, String> {
    if !(MIN_M_COST_KIB..=MAX_M_COST_KIB).contains(&m_cost)
        || !(1..=MAX_T_COST).contains(&t_cost)
        || !(1..=MAX_P_COST).contains(&p_cost)
    {
        return Err("Refusing out-of-bounds Argon2id parameters.".into());
    }
    let params = Params::new(m_cost, t_cost, p_cost, Some(32))
        .map_err(|e| format!("Invalid Argon2id parameters: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase, salt, key.as_mut())
        .map_err(|e| format!("Key derivation failed: {e}"))?;
    Ok(key)
}

fn encrypt_fixed_slot(payload: &VaultPayload, passphrase: &str) -> Result<Vec<u8>, String> {
    if passphrase.len() < 8 {
        return Err("Passphrase must be at least 8 characters.".into());
    }
    let json = Zeroizing::new(
        serde_json::to_vec(payload).map_err(|e| format!("Failed to serialize vault: {e}"))?,
    );
    let max_plain = SLOT_BODY_MAX - 16 - 4;
    if json.len() > max_plain {
        return Err("Vault payload exceeds 16 KiB fixed slot limit.".into());
    }

    // Prefix plaintext with 4-byte length + pad remainder with random noise.
    let mut padded = Zeroizing::new(vec![0u8; SLOT_BODY_MAX - 16]);
    OsRng.fill_bytes(&mut padded);
    padded[0..4].copy_from_slice(&(json.len() as u32).to_le_bytes());
    padded[4..4 + json.len()].copy_from_slice(&json);

    let mut salt = [0u8; 32];
    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let key = derive_key(
        passphrase.as_bytes(),
        &salt,
        DEFAULT_M_COST_KIB,
        DEFAULT_T_COST,
        DEFAULT_P_COST,
    )?;

    let mut hdr = Vec::with_capacity(SLOT_HEADER_LEN);
    hdr.extend_from_slice(&DEFAULT_M_COST_KIB.to_le_bytes());
    hdr.extend_from_slice(&DEFAULT_T_COST.to_le_bytes());
    hdr.extend_from_slice(&DEFAULT_P_COST.to_le_bytes());
    hdr.extend_from_slice(&salt);
    hdr.extend_from_slice(&nonce_bytes);

    let cipher = XChaCha20Poly1305::new((&*key).into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: padded.as_slice(),
                aad: hdr.as_slice(),
            },
        )
        .map_err(|_| "Slot encryption failed.".to_string())?;

    let mut slot = Vec::with_capacity(SLOT_HEADER_LEN + SLOT_BODY_MAX);
    slot.extend_from_slice(&hdr);
    slot.extend_from_slice(&ct);
    Ok(slot)
}

fn decrypt_fixed_slot(slot: &[u8], passphrase: &str) -> Result<VaultPayload, String> {
    if slot.len() != SLOT_HEADER_LEN + SLOT_BODY_MAX {
        return Err("Corrupted .vault slot size.".into());
    }
    let hdr = &slot[0..SLOT_HEADER_LEN];
    let ct = &slot[SLOT_HEADER_LEN..];

    let m_cost = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
    let t_cost = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
    let p_cost = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&hdr[12..44]);
    let nonce = &hdr[44..68];

    let key = derive_key(passphrase.as_bytes(), &salt, m_cost, t_cost, p_cost)?;
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let padded = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ct,
                    aad: hdr,
                },
            )
            .map_err(|_| "Wrong passphrase or tampered slot.".to_string())?,
    );

    let len = u32::from_le_bytes(padded[0..4].try_into().unwrap()) as usize;
    if 4 + len > padded.len() {
        return Err("Corrupted vault length prefix.".into());
    }
    serde_json::from_slice(&padded[4..4 + len])
        .map_err(|e| format!("Vault payload parse failed: {e}"))
}

pub fn encrypt_vault_bytes(payload: &VaultPayload, passphrase: &str) -> Result<Vec<u8>, String> {
    encrypt_dual_slot_bytes(payload, passphrase, None)
}

pub fn encrypt_dual_slot_bytes(
    primary: &VaultPayload,
    primary_pass: &str,
    decoy: Option<(&VaultPayload, &str)>,
) -> Result<Vec<u8>, String> {
    let real_slot = encrypt_fixed_slot(primary, primary_pass)?;
    let other_slot = match decoy {
        Some((decoy_payload, decoy_pass)) => {
            if decoy_pass == primary_pass {
                return Err("Decoy passphrase must differ from primary passphrase.".into());
            }
            encrypt_fixed_slot(decoy_payload, decoy_pass)?
        }
        None => {
            // Write identical Argon2id cost header + random salt/nonce/ciphertext
            // so an observer cannot distinguish a noise slot from a real decoy slot.
            let mut noise = vec![0u8; SLOT_HEADER_LEN + SLOT_BODY_MAX];
            OsRng.fill_bytes(&mut noise);
            noise[0..4].copy_from_slice(&DEFAULT_M_COST_KIB.to_le_bytes());
            noise[4..8].copy_from_slice(&DEFAULT_T_COST.to_le_bytes());
            noise[8..12].copy_from_slice(&DEFAULT_P_COST.to_le_bytes());
            noise
        }
    };

    // Randomize slot order (0 or 1) so unlocking slot 1 never proves slot 0 holds a real vault.
    let mut coin = [0u8; 1];
    OsRng.fill_bytes(&mut coin);
    let (slot0, slot1) = if coin[0] & 1 == 0 {
        (real_slot, other_slot)
    } else {
        (other_slot, real_slot)
    };

    let mut out = Vec::with_capacity(10 + slot0.len() + slot1.len());
    out.extend_from_slice(VAULT_MAGIC_V2);
    out.extend_from_slice(&FORMAT_VERSION_V2.to_le_bytes());
    out.extend_from_slice(&slot0);
    out.extend_from_slice(&slot1);
    Ok(out)
}

pub fn decrypt_vault_bytes(bytes: &[u8], passphrase: &str) -> Result<VaultPayload, String> {
    if bytes.len() < 10 {
        return Err("Vault file is truncated.".into());
    }
    if &bytes[0..8] == VAULT_MAGIC_V2 {
        let ver = u16::from_le_bytes([bytes[8], bytes[9]]);
        if ver != FORMAT_VERSION_V2 {
            return Err(format!("Unsupported ARCVLT02 version {ver}."));
        }
        let slot_len = SLOT_HEADER_LEN + SLOT_BODY_MAX;
        if bytes.len() != 10 + slot_len * 2 {
            return Err("Corrupted ARCVLT02 dual-slot container.".into());
        }
        let slot0 = &bytes[10..10 + slot_len];
        let slot1 = &bytes[10 + slot_len..];
        if let Ok(p) = decrypt_fixed_slot(slot0, passphrase) {
            return Ok(p);
        }
        if let Ok(p) = decrypt_fixed_slot(slot1, passphrase) {
            return Ok(p);
        }
        return Err("Wrong passphrase or tampered .vault file.".into());
    }

    // Legacy ARCVLT01 compatibility
    if &bytes[0..8] == VAULT_MAGIC_V1 && bytes.len() > V1_HEADER_LEN + 16 {
        let version = u16::from_le_bytes([bytes[8], bytes[9]]);
        if version != FORMAT_VERSION_V1 {
            return Err(format!("Unsupported ARCVLT01 version {version}."));
        }
        let m_cost = u32::from_le_bytes(bytes[10..14].try_into().unwrap());
        let t_cost = u32::from_le_bytes(bytes[14..18].try_into().unwrap());
        let p_cost = u32::from_le_bytes(bytes[18..22].try_into().unwrap());
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&bytes[22..54]);
        let nonce_bytes = &bytes[54..78];
        let header = &bytes[0..V1_HEADER_LEN];
        let ciphertext = &bytes[V1_HEADER_LEN..];

        let key = derive_key(passphrase.as_bytes(), &salt, m_cost, t_cost, p_cost)?;
        let cipher = XChaCha20Poly1305::new((&*key).into());
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(nonce_bytes),
                    Payload {
                        msg: ciphertext,
                        aad: header,
                    },
                )
                .map_err(|_| "Wrong passphrase or tampered .vault file.".to_string())?,
        );
        return serde_json::from_slice(plaintext.as_slice())
            .map_err(|e| format!("Vault payload parse failed: {e}"));
    }

    Err("Not a valid Arcane .vault file (header mismatch).".into())
}

fn build_fresh_payload(name: &str, decoy_enabled: bool, is_decoy: bool) -> Result<VaultPayload, String> {
    let hd = wallet_hd::generate_bip39_wallet(12)?;
    let gpg_id = gpg_vault::generate_identity(if is_decoy { "Standard Identity" } else { name });

    Ok(VaultPayload {
        vault_name: name.to_string(),
        decoy_enabled,
        is_decoy_session: is_decoy,
        recovery_phrase: hd.mnemonic.to_string(),
        notes: "Sealed with ARCVLT02 (Argon2id + XChaCha20-Poly1305). Standard BIP-32/44/84 HD derivation + Ed25519/X25519 GPG key.".into(),
        assets: vec![
            VaultAsset {
                symbol: "BTC".into(),
                network: "Bitcoin Native SegWit (BIP-84 m/84'/0'/0'/0/0)".into(),
                receive_address: hd.btc_bech32,
                balance_display: if is_decoy { "0.0025 BTC".into() } else { "0.0000 BTC".into() },
                tor_rpc_only: true,
            },
            VaultAsset {
                symbol: "ETH".into(),
                network: "Ethereum (BIP-44 m/44'/60'/0'/0/0)".into(),
                receive_address: hd.eth_address,
                balance_display: "0.0000 ETH".into(),
                tor_rpc_only: true,
            },
            VaultAsset {
                symbol: "ID".into(),
                network: "Ed25519 Identity Key (Tor / PGP)".into(),
                receive_address: hd.ed25519_identity_pub,
                balance_display: "Active".into(),
                tor_rpc_only: true,
            },
        ],
        swap_history: Vec::new(),
        gpg_identities: vec![gpg_id],
        gpg_contacts: Vec::new(),
    })
}

pub fn create_vault_file(
    dir: &Path,
    name: &str,
    passphrase: &str,
    decoy_passphrase: Option<&str>,
) -> Result<PathBuf, String> {
    let clean: String = name
        .trim()
        .trim_end_matches(".vault")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if clean.is_empty() {
        return Err("Enter a valid vault name using letters, numbers, or dashes.".into());
    }

    fs::create_dir_all(dir).map_err(|e| format!("Could not create vaults folder: {e}"))?;
    let path = dir.join(format!("{clean}.vault"));
    if path.exists() {
        return Err(format!(
            "Refusing to overwrite existing vault '{}'. Choose a new vault name.",
            path.display()
        ));
    }

    let has_decoy = decoy_passphrase.is_some_and(|d| !d.trim().is_empty());
    let primary = build_fresh_payload(&clean, has_decoy, false)?;
    let decoy_payload = if has_decoy {
        Some(build_fresh_payload(&clean, true, true)?)
    } else {
        None
    };

    let bytes = match (&decoy_payload, decoy_passphrase) {
        (Some(dp), Some(dpass)) => encrypt_dual_slot_bytes(&primary, passphrase, Some((dp, dpass)))?,
        _ => encrypt_dual_slot_bytes(&primary, passphrase, None)?,
    };

    let tmp = path.with_extension("vault.tmp");
    fs::write(&tmp, bytes).map_err(|e| format!("Could not write temporary .vault file: {e}"))?;
    fs::rename(&tmp, &path).map_err(|e| format!("Could not commit .vault file: {e}"))?;
    Ok(path)
}

pub fn unlock_vault_file(path: &Path, passphrase: &str) -> Result<VaultPayload, String> {
    let bytes = fs::read(path).map_err(|e| format!("Could not read .vault file: {e}"))?;
    decrypt_vault_bytes(&bytes, passphrase)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dual_slot_plausible_deniability_and_tamper_rejection() {
        let primary = build_fresh_payload("vault-alpha", true, false).expect("primary");
        let decoy = build_fresh_payload("vault-alpha", true, true).expect("decoy");

        let mut bytes = encrypt_dual_slot_bytes(
            &primary,
            "primary-secret-pass",
            Some((&decoy, "decoy-secret-pass")),
        )
        .expect("encrypt dual");

        assert_eq!(&bytes[0..8], VAULT_MAGIC_V2);

        // Wrong passphrase fails
        assert!(decrypt_vault_bytes(&bytes, "wrong-password-123").is_err());

        // Primary passphrase opens real vault
        let p = decrypt_vault_bytes(&bytes, "primary-secret-pass").expect("open primary");
        assert!(!p.is_decoy_session);
        assert_eq!(p.recovery_phrase, primary.recovery_phrase);

        // Decoy passphrase opens decoy partition seamlessly
        let d = decrypt_vault_bytes(&bytes, "decoy-secret-pass").expect("open decoy");
        assert!(d.is_decoy_session);
        assert_eq!(d.recovery_phrase, decoy.recovery_phrase);
        assert_ne!(d.recovery_phrase, p.recovery_phrase);

        // Tampering with both slot headers breaks authentication regardless of random slot order
        let slot_len = SLOT_HEADER_LEN + SLOT_BODY_MAX;
        bytes[25] ^= 0xFF;
        bytes[10 + slot_len + 15] ^= 0xFF;
        assert!(decrypt_vault_bytes(&bytes, "primary-secret-pass").is_err());
        assert!(decrypt_vault_bytes(&bytes, "decoy-secret-pass").is_err());
    }
}
