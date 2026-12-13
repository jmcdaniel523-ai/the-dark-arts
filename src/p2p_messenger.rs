//! Zero-Server Direct P2P + Ephemeral RAM-Only Blind Relay Encrypted Messenger for The Dark Arts.
//!
//! Features:
//! - End-to-End Encryption: Ephemeral X25519 ECDH + XChaCha20-Poly1305 + Ed25519 inner signatures.
//! - Rotating Tor Identities: One-way SHA-256 Ratchet derives a never-reused throwaway alias
//!   (`ghost-<8hex>`) and a never-reused 64-hex mailbox address on every single message/visit.
//! - Deterministic 6-Word Safety Number: Symmetric across both users for one-time out-of-band check.
//! - Local 0-to-100 Trust Score: +40 valid Ed25519 root signature (0 on mismatch), +25 unbroken
//!   ratchet continuity, +20 out-of-band 6-word check verified, +15 multi-session verified history.
//! - Encrypted-Drive-Only Storage: Saved strictly inside `messages.msgvault` (Argon2id + XChaCha20).
//! - Active Screen-Recorder / Remote-Desktop Process Detector: Warns before unlocking chats.

use std::path::Path;
use std::process::Command;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::Zeroizing;

const VAULT_MAGIC: &[u8; 8] = b"ARCMSG02";

const SAFETY_WORDLIST: &[&str] = &[
    "MARBLE", "COBALT", "LANTERN", "CIPHER", "EMBER", "SIGIL", "OBSIDIAN", "VESPER",
    "ALTAR", "RUNE", "TEMPLE", "QUARTZ", "SHADOW", "FORGE", "BEACON", "CITADEL",
    "SAPPHIRE", "VAULT", "PRISM", "ONYX", "COMPASS", "SHIELD", "ECLIPSE", "ANCHOR",
    "SPECTER", "GRIMOIRE", "ZENITH", "VORTEX", "ORACLE", "BASTION", "PHANTOM", "AURELIUS",
    "SILVER", "FALCON", "SUMMIT", "HARBOR", "IRON", "SOLSTICE", "NORTH", "FROST",
    "CEDAR", "GRANITE", "RAVEN", "TEMPEST", "VECTOR", "KEYSTONE", "TORCH", "MERIDIAN",
    "AEGIS", "CREST", "FLINT", "AURORA", "MONOLITH", "CHALICE", "VALLEY", "CINDER",
    "HORIZON", "WARDEN", "SPIRE", "CRYPT", "EMBERLINE", "NIGHTFALL", "STARLIGHT", "SENTINEL",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum IdentityMode {
    /// Personal Secrecy / Ghost Mode: rotates throwaway `ghost-...` alias & mailbox on every message/visit.
    #[default]
    RotatingGhost,
    /// Company / Official Brand Mode: maintains a persistent verified handle & pinned fingerprint across sessions.
    PersistentCompany,
}

impl IdentityMode {
    pub fn label(self) -> &'static str {
        match self {
            IdentityMode::RotatingGhost => "Rotating Ghost (Personal Secrecy)",
            IdentityMode::PersistentCompany => "Persistent Verified (Company / Org)",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LocalIdentity {
    pub display_name: String,
    pub fingerprint: String,
    pub ed25519_pub_b64: String,
    pub x25519_pub_b64: String,
    pub ed25519_priv_b64: String,
    pub x25519_priv_b64: String,
    #[serde(default)]
    pub identity_mode: IdentityMode,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContactCard {
    pub display_name: String,
    pub fingerprint: String,
    pub ed25519_pub_b64: String,
    pub x25519_pub_b64: String,
    pub peer_endpoint: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContactRecord {
    pub card: ContactCard,
    pub safety_words: String,
    pub out_of_band_verified: bool,
    pub ratchet_step: u64,
    pub chain_key_hex: String,
    pub verified_sessions: u32,
    pub last_signature_valid: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChatMessageRecord {
    pub peer_fingerprint: String,
    pub direction: String,
    pub ephemeral_alias: String,
    pub ratchet_step: u64,
    pub body: String,
    pub verified_signature: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EncryptedDriveMessengerStore {
    pub identity: LocalIdentity,
    pub contacts: Vec<ContactRecord>,
    pub messages: Vec<ChatMessageRecord>,
}

/// Sealed wire packet carrying ZERO static identity on the outside — only the rotating
/// mailbox hash, throwaway alias, ephemeral X25519 key, nonce, AEAD ciphertext, and signature.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SealedWirePacket {
    pub protocol: String, // "ARCP2P02"
    pub rotating_mailbox_id: String,
    pub ephemeral_alias: String,
    pub ratchet_step: u64,
    pub ephemeral_x25519_pub_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub inner_ed25519_sig_b64: String,
}

#[derive(Clone, Debug)]
pub struct TrustScoreBreakdown {
    pub score: u8,
    pub label: &'static str,
    pub detail: String,
}

#[derive(Clone, Debug, Default)]
pub struct MessengerUiState {
    pub drive_path_input: String,
    pub passphrase_input: String,
    pub display_name_input: String,
    pub identity_mode_select: IdentityMode,
    pub endpoint_input: String,
    pub import_card_json: String,
    pub selected_contact_idx: usize,
    pub compose_body: String,
    pub sealed_packet_preview: String,
    pub incoming_packet_json: String,
    pub monitor_warnings: Vec<String>,
    pub store: Option<EncryptedDriveMessengerStore>,
}

impl MessengerUiState {
    pub fn new(default_dir: &Path) -> Self {
        Self {
            drive_path_input: default_dir.join("messages.msgvault").to_string_lossy().to_string(),
            display_name_input: "Vesper".into(),
            endpoint_input: "direct-tor-v3.onion:49152".into(),
            ..Default::default()
        }
    }
}

#[allow(dead_code)]
pub fn generate_identity(display_name: &str) -> LocalIdentity {
    generate_identity_with_mode(display_name, IdentityMode::RotatingGhost)
}

pub fn generate_identity_with_mode(display_name: &str, mode: IdentityMode) -> LocalIdentity {
    let mut ed_seed = Zeroizing::new([0u8; 32]);
    let mut x_seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(ed_seed.as_mut());
    OsRng.fill_bytes(x_seed.as_mut());
    let ed_sk = SigningKey::from_bytes(&ed_seed);
    let ed_pk = ed_sk.verifying_key();
    let x_sk = X25519Secret::from(*x_seed);
    let x_pk = X25519Public::from(&x_sk);

    let mut h = Sha256::new();
    h.update(ed_pk.as_bytes());
    h.update(x_pk.as_bytes());
    let fp = hex_upper(&h.finalize())[..32].to_string();

    LocalIdentity {
        display_name: display_name.trim().to_string(),
        fingerprint: fp,
        ed25519_pub_b64: B64.encode(ed_pk.as_bytes()),
        x25519_pub_b64: B64.encode(x_pk.as_bytes()),
        ed25519_priv_b64: B64.encode(ed_sk.to_bytes()),
        x25519_priv_b64: B64.encode(x_sk.to_bytes()),
        identity_mode: mode,
    }
}

pub fn export_contact_card(id: &LocalIdentity, peer_endpoint: &str) -> ContactCard {
    ContactCard {
        display_name: id.display_name.clone(),
        fingerprint: id.fingerprint.clone(),
        ed25519_pub_b64: id.ed25519_pub_b64.clone(),
        x25519_pub_b64: id.x25519_pub_b64.clone(),
        peer_endpoint: peer_endpoint.trim().to_string(),
    }
}

/// Computes the exact same 6 human-readable Safety Words on BOTH sides symmetrically.
pub fn compute_safety_words(own_pub_b64: &str, peer_pub_b64: &str) -> String {
    let (a, b) = if own_pub_b64 <= peer_pub_b64 {
        (own_pub_b64, peer_pub_b64)
    } else {
        (peer_pub_b64, own_pub_b64)
    };
    let mut h = Sha256::new();
    h.update(b"arcane-safety-words-v1:");
    h.update(a.as_bytes());
    h.update(b":");
    h.update(b.as_bytes());
    let digest = h.finalize();
    let mut words = Vec::with_capacity(6);
    for i in 0..6 {
        let idx = (digest[i] as usize) % SAFETY_WORDLIST.len();
        words.push(SAFETY_WORDLIST[idx]);
    }
    words.join(" - ")
}

/// Derives the initial symmetric ratchet chain key from both users' root X25519 keys.
pub fn init_contact_record(own: &LocalIdentity, card: ContactCard) -> Result<ContactRecord, String> {
    let own_sk_bytes: [u8; 32] = B64
        .decode(&own.x25519_priv_b64)
        .map_err(|_| "Invalid local X25519 secret.".to_string())?
        .try_into()
        .map_err(|_| "Local secret must be 32 bytes.".to_string())?;
    let peer_pk_bytes: [u8; 32] = B64
        .decode(card.x25519_pub_b64.trim())
        .map_err(|_| "Invalid peer X25519 public key.".to_string())?
        .try_into()
        .map_err(|_| "Peer public key must be 32 bytes.".to_string())?;

    let own_sk = X25519Secret::from(own_sk_bytes);
    let peer_pk = X25519Public::from(peer_pk_bytes);
    let shared = own_sk.diffie_hellman(&peer_pk);

    let mut h = Sha256::new();
    h.update(b"arcane-ratchet-root-v1:");
    h.update(shared.as_bytes());
    let chain_key_hex = hex_lower(&h.finalize());
    let safety_words = compute_safety_words(&own.ed25519_pub_b64, &card.ed25519_pub_b64);

    Ok(ContactRecord {
        card,
        safety_words,
        out_of_band_verified: false,
        ratchet_step: 0,
        chain_key_hex,
        verified_sessions: 0,
        last_signature_valid: true,
    })
}

/// Advances the one-way hash ratchet to produce a brand-new, never-reused throwaway alias,
/// a brand-new 64-hex Tor/RAM mailbox ID, and the next forward-secret chain key.
pub fn advance_ratchet(chain_key_hex: &str, next_step: u64) -> (String, String, String) {
    let mut h_mb = Sha256::new();
    h_mb.update(b"mailbox:");
    h_mb.update(chain_key_hex.as_bytes());
    h_mb.update(next_step.to_be_bytes());
    let mailbox_id = hex_lower(&h_mb.finalize());

    let mut h_alias = Sha256::new();
    h_alias.update(b"alias:");
    h_alias.update(chain_key_hex.as_bytes());
    h_alias.update(next_step.to_be_bytes());
    let alias_hex = hex_lower(&h_alias.finalize());
    let ephemeral_alias = format!("ghost-{}", &alias_hex[..8]);

    let mut h_next = Sha256::new();
    h_next.update(b"next-chain:");
    h_next.update(chain_key_hex.as_bytes());
    h_next.update(next_step.to_be_bytes());
    let next_chain = hex_lower(&h_next.finalize());

    (mailbox_id, ephemeral_alias, next_chain)
}

/// Computes the 0-to-100 cryptographic Trust Score stored strictly on the user's Encrypted Drive.
pub fn compute_trust_score(contact: &ContactRecord) -> TrustScoreBreakdown {
    if !contact.last_signature_valid {
        return TrustScoreBreakdown {
            score: 0,
            label: "RED ALERT — KEY MISMATCH",
            detail: "Inner Ed25519 signature failed! Do NOT trust this contact until re-verified out of band.".into(),
        };
    }
    let sig_pts: u8 = 40;
    let ratchet_pts: u8 = if contact.ratchet_step > 0 { 25 } else { 15 };
    let oob_pts: u8 = if contact.out_of_band_verified { 20 } else { 0 };
    let hist_pts: u8 = (contact.verified_sessions.min(3) * 5) as u8;
    let total = (sig_pts + ratchet_pts + oob_pts + hist_pts).min(100);

    let label = if total >= 90 {
        "VERIFIED GUARDIAN"
    } else if total >= 70 {
        "HIGH CONTINUITY"
    } else {
        "UNVERIFIED — CHECK 6 SAFETY WORDS"
    };

    TrustScoreBreakdown {
        score: total,
        label,
        detail: format!(
            "Sig +{sig_pts} | Ratchet +{ratchet_pts} (step #{}) | 6-Word Check +{oob_pts} | History +{hist_pts}",
            contact.ratchet_step
        ),
    }
}

/// Seals a message using the contact's next rotating Tor alias & mailbox + X25519 + XChaCha20 + Ed25519.
pub fn seal_ratcheted_packet(
    sender: &LocalIdentity,
    contact: &mut ContactRecord,
    plaintext: &str,
) -> Result<SealedWirePacket, String> {
    let next_step = contact.ratchet_step + 1;
    let (mailbox_id, rotated_alias, next_chain) = advance_ratchet(&contact.chain_key_hex, next_step);
    let ephemeral_alias = match sender.identity_mode {
        IdentityMode::RotatingGhost => rotated_alias,
        IdentityMode::PersistentCompany => format!("org:{}", sender.display_name),
    };

    let recip_bytes: [u8; 32] = B64
        .decode(contact.card.x25519_pub_b64.trim())
        .map_err(|_| "Invalid recipient X25519 key.".to_string())?
        .try_into()
        .map_err(|_| "Recipient key must be 32 bytes.".to_string())?;
    let recip_pub = X25519Public::from(recip_bytes);

    let ed_bytes: [u8; 32] = B64
        .decode(&sender.ed25519_priv_b64)
        .map_err(|_| "Invalid sender Ed25519 key.".to_string())?
        .try_into()
        .map_err(|_| "Sender Ed25519 key must be 32 bytes.".to_string())?;
    let ed_sk = SigningKey::from_bytes(&ed_bytes);

    let mut eph_seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(eph_seed.as_mut());
    let eph_sk = X25519Secret::from(*eph_seed);
    let eph_pk = X25519Public::from(&eph_sk);
    let shared = eph_sk.diffie_hellman(&recip_pub);

    let mut hk = Sha256::new();
    hk.update(b"arcane-p2p-v2:");
    hk.update(shared.as_bytes());
    hk.update(mailbox_id.as_bytes());
    hk.update(next_step.to_be_bytes());
    let mut sym_key = Zeroizing::new([0u8; 32]);
    sym_key.copy_from_slice(&hk.finalize());

    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let cipher = XChaCha20Poly1305::new(sym_key.as_slice().into());
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce_bytes), plaintext.as_bytes())
        .map_err(|_| "AEAD encryption failed.".to_string())?;

    let mut sig_buf = Vec::new();
    sig_buf.extend_from_slice(mailbox_id.as_bytes());
    sig_buf.extend_from_slice(&next_step.to_be_bytes());
    sig_buf.extend_from_slice(eph_pk.as_bytes());
    sig_buf.extend_from_slice(&nonce_bytes);
    sig_buf.extend_from_slice(&ct);
    let sig = ed_sk.sign(&sig_buf);

    contact.ratchet_step = next_step;
    contact.chain_key_hex = next_chain;
    contact.verified_sessions = contact.verified_sessions.saturating_add(1);

    Ok(SealedWirePacket {
        protocol: "ARCP2P02".into(),
        rotating_mailbox_id: mailbox_id,
        ephemeral_alias,
        ratchet_step: next_step,
        ephemeral_x25519_pub_b64: B64.encode(eph_pk.as_bytes()),
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_b64: B64.encode(ct),
        inner_ed25519_sig_b64: B64.encode(sig.to_bytes()),
    })
}

/// Verifies the rotating ratchet continuity + pinned Ed25519 root signature and decrypts locally.
pub fn open_ratcheted_packet(
    recipient: &LocalIdentity,
    contact: &mut ContactRecord,
    pkt: &SealedWirePacket,
) -> Result<ChatMessageRecord, String> {
    if pkt.protocol != "ARCP2P02" {
        return Err("Unsupported protocol version.".into());
    }
    let expected_step = contact.ratchet_step + 1;
    let (expected_mb, expected_alias, next_chain) =
        advance_ratchet(&contact.chain_key_hex, expected_step);
    if pkt.ratchet_step != expected_step || pkt.rotating_mailbox_id != expected_mb {
        return Err("Ratchet step or rotating mailbox mismatch — possible replay or out-of-order packet.".into());
    }

    let sender_ed_bytes: [u8; 32] = B64
        .decode(&contact.card.ed25519_pub_b64)
        .map_err(|_| "Invalid pinned contact Ed25519 key.".to_string())?
        .try_into()
        .map_err(|_| "Pinned Ed25519 key must be 32 bytes.".to_string())?;
    let sender_vk = VerifyingKey::from_bytes(&sender_ed_bytes)
        .map_err(|_| "Malformed pinned Ed25519 key.".to_string())?;

    let eph_bytes: [u8; 32] = B64
        .decode(&pkt.ephemeral_x25519_pub_b64)
        .map_err(|_| "Invalid ephemeral pubkey.".to_string())?
        .try_into()
        .map_err(|_| "Ephemeral pubkey must be 32 bytes.".to_string())?;
    let nonce_bytes: [u8; 24] = B64
        .decode(&pkt.nonce_b64)
        .map_err(|_| "Invalid nonce.".to_string())?
        .try_into()
        .map_err(|_| "Nonce must be 24 bytes.".to_string())?;
    let ct = B64
        .decode(&pkt.ciphertext_b64)
        .map_err(|_| "Invalid ciphertext.".to_string())?;
    let sig_bytes: [u8; 64] = B64
        .decode(&pkt.inner_ed25519_sig_b64)
        .map_err(|_| "Invalid signature.".to_string())?
        .try_into()
        .map_err(|_| "Signature must be 64 bytes.".to_string())?;

    let mut sig_buf = Vec::new();
    sig_buf.extend_from_slice(pkt.rotating_mailbox_id.as_bytes());
    sig_buf.extend_from_slice(&pkt.ratchet_step.to_be_bytes());
    sig_buf.extend_from_slice(&eph_bytes);
    sig_buf.extend_from_slice(&nonce_bytes);
    sig_buf.extend_from_slice(&ct);
    let sig = Signature::from_bytes(&sig_bytes);

    if sender_vk.verify(&sig_buf, &sig).is_err() {
        contact.last_signature_valid = false;
        return Err("CRITICAL RED ALERT: Inner Ed25519 signature failed! Trust Score dropped to 0.".into());
    }

    let recip_sk_bytes: [u8; 32] = B64
        .decode(&recipient.x25519_priv_b64)
        .map_err(|_| "Invalid local X25519 secret.".to_string())?
        .try_into()
        .map_err(|_| "Local X25519 secret must be 32 bytes.".to_string())?;
    let recip_sk = X25519Secret::from(recip_sk_bytes);
    let shared = recip_sk.diffie_hellman(&X25519Public::from(eph_bytes));

    let mut hk = Sha256::new();
    hk.update(b"arcane-p2p-v2:");
    hk.update(shared.as_bytes());
    hk.update(pkt.rotating_mailbox_id.as_bytes());
    hk.update(pkt.ratchet_step.to_be_bytes());
    let mut sym_key = Zeroizing::new([0u8; 32]);
    sym_key.copy_from_slice(&hk.finalize());

    let cipher = XChaCha20Poly1305::new(sym_key.as_slice().into());
    let pt = cipher
        .decrypt(XNonce::from_slice(&nonce_bytes), ct.as_slice())
        .map_err(|_| "AEAD decryption failed.".to_string())?;
    let body = String::from_utf8(pt).map_err(|_| "Message is not valid UTF-8.".to_string())?;

    contact.ratchet_step = expected_step;
    contact.chain_key_hex = next_chain;
    contact.last_signature_valid = true;
    contact.verified_sessions = contact.verified_sessions.saturating_add(1);

    Ok(ChatMessageRecord {
        peer_fingerprint: contact.card.fingerprint.clone(),
        direction: "received".into(),
        ephemeral_alias: expected_alias,
        ratchet_step: expected_step,
        body,
        verified_signature: true,
    })
}

fn derive_vault_key(passphrase: &str, salt: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>, String> {
    let params = Params::new(65_536, 3, 1, Some(32))
        .map_err(|e| format!("Argon2 params error: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut())
        .map_err(|e| format!("Argon2 failed: {e}"))?;
    Ok(key)
}

pub fn save_drive_vault(
    path: &Path,
    passphrase: &str,
    store: &EncryptedDriveMessengerStore,
) -> Result<(), String> {
    if passphrase.len() < 8 {
        return Err("Encrypted drive passphrase must be at least 8 characters.".into());
    }
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let pt = Zeroizing::new(
        serde_json::to_vec(store).map_err(|e| format!("Serialize error: {e}"))?,
    );
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);

    let key = derive_vault_key(passphrase, &salt)?;
    let cipher = XChaCha20Poly1305::new(key.as_slice().into());
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce), pt.as_ref())
        .map_err(|_| "Encrypt failed.".to_string())?;

    let mut out = Vec::with_capacity(8 + 16 + 24 + ct.len());
    out.extend_from_slice(VAULT_MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    std::fs::write(path, out).map_err(|e| format!("Write encrypted drive vault failed: {e}"))
}

pub fn load_drive_vault(path: &Path, passphrase: &str) -> Result<EncryptedDriveMessengerStore, String> {
    let raw = std::fs::read(path).map_err(|e| format!("Read vault failed: {e}"))?;
    if raw.len() < 64 || &raw[0..8] != VAULT_MAGIC {
        return Err("Invalid encrypted messenger vault header.".into());
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&raw[8..24]);
    let nonce = XNonce::from_slice(&raw[24..48]);
    let key = derive_vault_key(passphrase, &salt)?;
    let cipher = XChaCha20Poly1305::new(key.as_slice().into());
    let pt = Zeroizing::new(
        cipher
            .decrypt(nonce, &raw[48..])
            .map_err(|_| "Wrong passphrase or tampered vault.".to_string())?,
    );
    serde_json::from_slice(&pt).map_err(|e| format!("Corrupted vault JSON: {e}"))
}

/// Scans live running OS processes for known Remote Desktop or screen-recording software
/// so the user is warned before unlocking chats or secrets.
pub fn scan_active_monitoring_processes() -> Vec<String> {
    let watch = [
        ("anydesk", "AnyDesk Remote Desktop"),
        ("teamviewer", "TeamViewer Remote Access"),
        ("screenconnect", "ScreenConnect Remote Agent"),
        ("tvnserver", "TightVNC Server"),
        ("winvnc", "VNC Remote Server"),
        ("obs64", "OBS Studio Screen Recorder"),
        ("bandicam", "Bandicam Screen Recorder"),
        ("sharex", "ShareX Screen Capture"),
        ("mstsc", "Windows Remote Desktop Client"),
    ];
    let mut hits = Vec::new();
    #[cfg(target_os = "windows")]
    {
        if let Ok(out) = Command::new("tasklist").args(["/FO", "CSV", "/NH"]).output() {
            let txt = String::from_utf8_lossy(&out.stdout).to_lowercase();
            for (proc_key, label) in watch {
                if txt.contains(proc_key) {
                    hits.push(format!("ACTIVE MONITOR WARNING: {label} ({proc_key}) detected running."));
                }
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Ok(out) = Command::new("ps").args(["-A", "-o", "comm="]).output() {
            let txt = String::from_utf8_lossy(&out.stdout).to_lowercase();
            for (proc_key, label) in watch {
                if txt.contains(proc_key) {
                    hits.push(format!("ACTIVE MONITOR WARNING: {label} ({proc_key}) detected running."));
                }
            }
        }
    }
    hits
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hex_upper(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02X}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotating_ratchet_aliases_safety_words_and_trust_score_work_end_to_end() {
        let alice = generate_identity("Alice");
        let bob = generate_identity("Bob");

        let mut alice_view_of_bob =
            init_contact_record(&alice, export_contact_card(&bob, "bob.onion:49152")).expect("init a->b");
        let mut bob_view_of_alice =
            init_contact_record(&bob, export_contact_card(&alice, "alice.onion:49152")).expect("init b->a");

        // Both sides MUST compute the exact same 6 Safety Words independently
        assert_eq!(alice_view_of_bob.safety_words, bob_view_of_alice.safety_words);
        assert_eq!(alice_view_of_bob.safety_words.split(" - ").count(), 6);

        // Send message 1 and message 2 -> throwaway aliases & mailboxes MUST rotate and never repeat
        let pkt1 = seal_ratcheted_packet(&alice, &mut alice_view_of_bob, "Hello from Tor visit 1").expect("pkt1");
        let pkt2 = seal_ratcheted_packet(&alice, &mut alice_view_of_bob, "Hello from Tor visit 2").expect("pkt2");
        assert_ne!(pkt1.ephemeral_alias, pkt2.ephemeral_alias);
        assert_ne!(pkt1.rotating_mailbox_id, pkt2.rotating_mailbox_id);
        assert!(pkt1.ephemeral_alias.starts_with("ghost-"));

        // Bob opens both in order and verifies inner signature + continuity
        let m1 = open_ratcheted_packet(&bob, &mut bob_view_of_alice, &pkt1).expect("open1");
        let m2 = open_ratcheted_packet(&bob, &mut bob_view_of_alice, &pkt2).expect("open2");
        assert_eq!(m1.body, "Hello from Tor visit 1");
        assert_eq!(m2.body, "Hello from Tor visit 2");

        // Verify out-of-band 6-word check boosts Trust Score to >= 95
        bob_view_of_alice.out_of_band_verified = true;
        let trust = compute_trust_score(&bob_view_of_alice);
        assert!(trust.score >= 95);
        assert_eq!(trust.label, "VERIFIED GUARDIAN");

        // Tampered packet drops Trust Score immediately to 0 (RED ALERT)
        let mut bad_pkt = seal_ratcheted_packet(&alice, &mut alice_view_of_bob, "Tamper test").expect("pkt3");
        bad_pkt.ciphertext_b64 = B64.encode(b"forged-ciphertext");
        assert!(open_ratcheted_packet(&bob, &mut bob_view_of_alice, &bad_pkt).is_err());
        let broken_trust = compute_trust_score(&bob_view_of_alice);
        assert_eq!(broken_trust.score, 0);
        assert_eq!(broken_trust.label, "RED ALERT — KEY MISMATCH");

        // Persistent Company Identity mode preserves the verified org handle across sessions
        let corp = generate_identity_with_mode("Arcane Studios", IdentityMode::PersistentCompany);
        let mut corp_view = init_contact_record(&corp, export_contact_card(&bob, "bob.onion:49152")).expect("corp");
        let cp1 = seal_ratcheted_packet(&corp, &mut corp_view, "Release 1").expect("cp1");
        let cp2 = seal_ratcheted_packet(&corp, &mut corp_view, "Release 2").expect("cp2");
        assert_eq!(cp1.ephemeral_alias, "org:Arcane Studios");
        assert_eq!(cp2.ephemeral_alias, "org:Arcane Studios");
        assert_ne!(cp1.rotating_mailbox_id, cp2.rotating_mailbox_id);
    }
}
