//! Built-In GPG / OpenPGP-Style Key Vault & Cryptographic Workbench.
//!
//! Pure-Rust Ed25519 signing + X25519 hybrid authenticated encryption
//! (`XChaCha20-Poly1305`) stored exclusively inside `.vault` containers so no
//! plaintext keyring files ever touch `%APPDATA%\gnupg`.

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

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GpgIdentity {
    pub label: String,
    pub fingerprint: String,
    pub ed25519_secret_b64: String,
    pub ed25519_public_b64: String,
    pub x25519_secret_b64: String,
    pub x25519_public_b64: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GpgContact {
    pub label: String,
    pub fingerprint: String,
    pub ed25519_public_b64: String,
    pub x25519_public_b64: String,
    pub trusted: bool,
}

#[derive(Serialize, Deserialize)]
struct PublicKeyBundle {
    version: u8,
    label: String,
    ed25519_public_b64: String,
    x25519_public_b64: String,
}

#[derive(Serialize, Deserialize)]
struct SignedEnvelope {
    version: u8,
    signer_fingerprint: String,
    ed25519_public_b64: String,
    message: String,
    signature_b64: String,
}

#[derive(Serialize, Deserialize)]
struct EncryptedEnvelope {
    version: u8,
    recipient_fingerprint: String,
    ephemeral_x25519_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

pub fn fingerprint_from_pubs(ed_pub: &[u8], x_pub: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(ed_pub);
    h.update(x_pub);
    let d = h.finalize();
    let hex: String = d[..10].iter().map(|b| format!("{b:02X}")).collect();
    hex.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn generate_identity(label: &str) -> GpgIdentity {
    let mut ed_bytes = Zeroizing::new([0u8; 32]);
    let mut x_bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(ed_bytes.as_mut());
    OsRng.fill_bytes(x_bytes.as_mut());

    let ed_sk = SigningKey::from_bytes(&ed_bytes);
    let ed_pk = ed_sk.verifying_key();

    let x_sk = X25519Secret::from(*x_bytes);
    let x_pk = X25519Public::from(&x_sk);

    let fp = fingerprint_from_pubs(ed_pk.as_bytes(), x_pk.as_bytes());

    GpgIdentity {
        label: if label.trim().is_empty() {
            "Primary Identity".into()
        } else {
            label.trim().into()
        },
        fingerprint: fp,
        ed25519_secret_b64: B64.encode(ed_sk.to_bytes()),
        ed25519_public_b64: B64.encode(ed_pk.as_bytes()),
        x25519_secret_b64: B64.encode(x_sk.to_bytes()),
        x25519_public_b64: B64.encode(x_pk.as_bytes()),
    }
}

pub fn export_public_armor(id: &GpgIdentity) -> String {
    let bundle = PublicKeyBundle {
        version: 1,
        label: id.label.clone(),
        ed25519_public_b64: id.ed25519_public_b64.clone(),
        x25519_public_b64: id.x25519_public_b64.clone(),
    };
    let json = serde_json::to_vec(&bundle).unwrap_or_default();
    let body = B64.encode(json);
    format!(
        "-----BEGIN ARCANE PGP PUBLIC KEY BLOCK-----\nFingerprint: {}\n\n{}\n-----END ARCANE PGP PUBLIC KEY BLOCK-----",
        id.fingerprint, body
    )
}

pub fn import_public_armor(armor: &str) -> Result<GpgContact, String> {
    let b64 = extract_armor_body(
        armor,
        "-----BEGIN ARCANE PGP PUBLIC KEY BLOCK-----",
        "-----END ARCANE PGP PUBLIC KEY BLOCK-----",
    )?;
    let raw = B64.decode(b64).map_err(|_| "Invalid Base64 in public key block.".to_string())?;
    let bundle: PublicKeyBundle =
        serde_json::from_slice(&raw).map_err(|_| "Malformed public key payload.".to_string())?;

    let ed_bytes = B64
        .decode(&bundle.ed25519_public_b64)
        .map_err(|_| "Invalid Ed25519 public key.".to_string())?;
    let x_bytes = B64
        .decode(&bundle.x25519_public_b64)
        .map_err(|_| "Invalid X25519 public key.".to_string())?;
    if ed_bytes.len() != 32 || x_bytes.len() != 32 {
        return Err("Public key length mismatch.".into());
    }

    Ok(GpgContact {
        label: bundle.label,
        fingerprint: fingerprint_from_pubs(&ed_bytes, &x_bytes),
        ed25519_public_b64: bundle.ed25519_public_b64,
        x25519_public_b64: bundle.x25519_public_b64,
        trusted: true,
    })
}

pub fn sign_message(id: &GpgIdentity, message: &str) -> Result<String, String> {
    let sk_raw = Zeroizing::new(
        B64.decode(&id.ed25519_secret_b64)
            .map_err(|_| "Invalid secret signing key.".to_string())?,
    );
    let sk_arr: [u8; 32] = sk_raw
        .as_slice()
        .try_into()
        .map_err(|_| "Secret signing key must be 32 bytes.".to_string())?;
    let sk = SigningKey::from_bytes(&sk_arr);
    let sig: Signature = sk.sign(message.as_bytes());

    let env = SignedEnvelope {
        version: 1,
        signer_fingerprint: id.fingerprint.clone(),
        ed25519_public_b64: id.ed25519_public_b64.clone(),
        message: message.to_string(),
        signature_b64: B64.encode(sig.to_bytes()),
    };
    let body = B64.encode(serde_json::to_vec(&env).map_err(|e| e.to_string())?);
    Ok(format!(
        "-----BEGIN ARCANE PGP SIGNED MESSAGE-----\nSigner: {}\n\n{}\n-----END ARCANE PGP SIGNED MESSAGE-----",
        id.fingerprint, body
    ))
}

pub fn verify_signed_message(
    armor: &str,
    contacts: &[GpgContact],
    own_ids: &[GpgIdentity],
) -> Result<(String, String, bool), String> {
    let b64 = extract_armor_body(
        armor,
        "-----BEGIN ARCANE PGP SIGNED MESSAGE-----",
        "-----END ARCANE PGP SIGNED MESSAGE-----",
    )?;
    let raw = B64.decode(b64).map_err(|_| "Invalid Base64 in signed message.".to_string())?;
    let env: SignedEnvelope =
        serde_json::from_slice(&raw).map_err(|_| "Malformed signed message block.".to_string())?;

    let pk_raw = B64
        .decode(&env.ed25519_public_b64)
        .map_err(|_| "Invalid signer public key.".to_string())?;
    let pk_arr: [u8; 32] = pk_raw
        .as_slice()
        .try_into()
        .map_err(|_| "Signer public key must be 32 bytes.".to_string())?;
    let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|_| "Corrupted Ed25519 key.".to_string())?;

    let sig_raw = B64
        .decode(&env.signature_b64)
        .map_err(|_| "Invalid signature Base64.".to_string())?;
    let sig_arr: [u8; 64] = sig_raw
        .as_slice()
        .try_into()
        .map_err(|_| "Signature must be 64 bytes.".to_string())?;
    let sig = Signature::from_bytes(&sig_arr);

    vk.verify(env.message.as_bytes(), &sig)
        .map_err(|_| "SIGNATURE INVALID: message was tampered with or key does not match.".to_string())?;

    // Never trust env.signer_fingerprint; derive fingerprint from verified key or trusted store.
    let trusted_contact = contacts
        .iter()
        .find(|c| c.trusted && c.ed25519_public_b64 == env.ed25519_public_b64);
    let own_match = own_ids
        .iter()
        .find(|i| i.ed25519_public_b64 == env.ed25519_public_b64);

    let (verified_fp, known_trusted) = if let Some(c) = trusted_contact {
        (c.fingerprint.clone(), true)
    } else if let Some(i) = own_match {
        (i.fingerprint.clone(), true)
    } else {
        // Compute unverified key fingerprint directly from the Ed25519 pubkey bytes.
        (fingerprint_from_pubs(&pk_arr, &pk_arr), false)
    };

    Ok((env.message, verified_fp, known_trusted))
}

pub fn encrypt_for_public(
    recipient_fingerprint: &str,
    recipient_x25519_pub_b64: &str,
    plaintext: &str,
) -> Result<String, String> {
    let r_raw = B64
        .decode(recipient_x25519_pub_b64)
        .map_err(|_| "Invalid recipient X25519 key.".to_string())?;
    let r_arr: [u8; 32] = r_raw
        .as_slice()
        .try_into()
        .map_err(|_| "Recipient X25519 key must be 32 bytes.".to_string())?;
    let recipient_pk = X25519Public::from(r_arr);

    let mut eph_bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(eph_bytes.as_mut());
    let eph_sk = X25519Secret::from(*eph_bytes);
    let eph_pk = X25519Public::from(&eph_sk);

    let shared = eph_sk.diffie_hellman(&recipient_pk);
    let key: Zeroizing<[u8; 32]> = Zeroizing::new(Sha256::digest(shared.as_bytes()).into());

    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let cipher = XChaCha20Poly1305::new((&key[..]).into());
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&nonce_bytes), plaintext.as_bytes())
        .map_err(|_| "Message encryption failed.".to_string())?;

    let env = EncryptedEnvelope {
        version: 1,
        recipient_fingerprint: recipient_fingerprint.to_string(),
        ephemeral_x25519_b64: B64.encode(eph_pk.as_bytes()),
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_b64: B64.encode(ciphertext),
    };
    let body = B64.encode(serde_json::to_vec(&env).map_err(|e| e.to_string())?);
    Ok(format!(
        "-----BEGIN ARCANE PGP MESSAGE-----\nRecipient: {}\n\n{}\n-----END ARCANE PGP MESSAGE-----",
        recipient_fingerprint, body
    ))
}

pub fn decrypt_with_identity(id: &GpgIdentity, armor: &str) -> Result<String, String> {
    let b64 = extract_armor_body(
        armor,
        "-----BEGIN ARCANE PGP MESSAGE-----",
        "-----END ARCANE PGP MESSAGE-----",
    )?;
    let raw = B64.decode(b64).map_err(|_| "Invalid Base64 in encrypted block.".to_string())?;
    let env: EncryptedEnvelope =
        serde_json::from_slice(&raw).map_err(|_| "Malformed encrypted message.".to_string())?;

    let sk_raw = Zeroizing::new(
        B64.decode(&id.x25519_secret_b64)
            .map_err(|_| "Invalid identity X25519 secret.".to_string())?,
    );
    let sk_arr: [u8; 32] = sk_raw
        .as_slice()
        .try_into()
        .map_err(|_| "Identity secret must be 32 bytes.".to_string())?;
    let my_sk = X25519Secret::from(sk_arr);

    let eph_raw = B64
        .decode(&env.ephemeral_x25519_b64)
        .map_err(|_| "Invalid ephemeral public key.".to_string())?;
    let eph_arr: [u8; 32] = eph_raw
        .as_slice()
        .try_into()
        .map_err(|_| "Ephemeral key must be 32 bytes.".to_string())?;
    let eph_pk = X25519Public::from(eph_arr);

    let shared = my_sk.diffie_hellman(&eph_pk);
    let key: Zeroizing<[u8; 32]> = Zeroizing::new(Sha256::digest(shared.as_bytes()).into());

    let nonce_raw = B64
        .decode(&env.nonce_b64)
        .map_err(|_| "Invalid nonce Base64.".to_string())?;
    let ct_raw = B64
        .decode(&env.ciphertext_b64)
        .map_err(|_| "Invalid ciphertext Base64.".to_string())?;
    if nonce_raw.len() != 24 {
        return Err("Nonce length mismatch.".into());
    }

    let cipher = XChaCha20Poly1305::new((&key[..]).into());
    let plain = cipher
        .decrypt(XNonce::from_slice(&nonce_raw), ct_raw.as_slice())
        .map_err(|_| "Decryption failed: wrong key or tampered message.".to_string())?;

    String::from_utf8(plain).map_err(|_| "Decrypted message is not valid UTF-8.".to_string())
}

fn extract_armor_body(armor: &str, begin: &str, end: &str) -> Result<String, String> {
    let start = armor
        .find(begin)
        .ok_or_else(|| format!("Missing header {begin}"))?
        + begin.len();
    let stop = armor[start..]
        .find(end)
        .ok_or_else(|| format!("Missing footer {end}"))?
        + start;
    let section = &armor[start..stop];
    let mut lines = Vec::new();
    for line in section.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.contains(':') {
            continue;
        }
        lines.push(trimmed);
    }
    Ok(lines.concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpg_sign_verify_and_encrypt_decrypt_roundtrip() {
        let alice = generate_identity("Alice");
        let armor_pub = export_public_armor(&alice);
        let contact = import_public_armor(&armor_pub).expect("import pub");
        assert_eq!(contact.fingerprint, alice.fingerprint);

        let signed = sign_message(&alice, "Verified .onion mirror: arcane7x.onion").expect("sign");
        let (msg, fp, trusted) = verify_signed_message(&signed, std::slice::from_ref(&contact), &[]).expect("verify");
        assert_eq!(msg, "Verified .onion mirror: arcane7x.onion");
        assert_eq!(fp, alice.fingerprint);
        assert!(trusted);

        let enc = encrypt_for_public(&contact.fingerprint, &contact.x25519_public_b64, "Secret canary 2026")
            .expect("encrypt");
        let dec = decrypt_with_identity(&alice, &enc).expect("decrypt");
        assert_eq!(dec, "Secret canary 2026");
    }
}
