//! Standard BIP-39 + BIP-32 / BIP-44 / BIP-84 Cryptographic HD Wallet Derivation.
//!
//! Derives industry-standard addresses compatible with Sparrow, Ledger, Trezor,
//! Electrum, and MetaMask:
//! - Bitcoin Native SegWit (BIP-84): `m/84'/0'/0'/0/0` -> `bc1q...`
//! - Ethereum (BIP-44): `m/44'/60'/0'/0/0` -> `0x...`
//! - Ed25519 Identity Key (for Tor/PGP identity separation)
//!
//! Secret mnemonics and seed buffers are held in `Zeroizing` memory and never
//! implement `Debug` so secrets cannot leak into diagnostic logs.

use bech32::Hrp;
use bip39::{Language, Mnemonic};
use bitcoin::bip32::{DerivationPath, Xpriv};
use bitcoin::secp256k1::{PublicKey as Secp256k1PublicKey, Secp256k1, SecretKey as Secp256k1Key};
use bitcoin::Network;
use ed25519_dalek::SigningKey;
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};
use sha3::Keccak256;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct DerivedWallet {
    pub mnemonic: Zeroizing<String>,
    pub btc_bech32: String,
    pub eth_address: String,
    pub ed25519_identity_pub: String,
}

/// Generate a standard BIP-39 12-word (128-bit) or 24-word (256-bit) HD wallet.
pub fn generate_bip39_wallet(words: usize) -> Result<DerivedWallet, String> {
    let count = if words >= 24 { 24 } else { 12 };
    let mnemonic = Mnemonic::generate_in(Language::English, count)
        .map_err(|e| format!("BIP-39 generation failed: {e}"))?;
    derive_from_mnemonic(&mnemonic.to_string(), "")
}

/// Derive standard BIP-84 Bitcoin (`m/84'/0'/0'/0/0`) and BIP-44 Ethereum (`m/44'/60'/0'/0/0`)
/// addresses from an existing BIP-39 recovery phrase.
pub fn derive_from_mnemonic(phrase: &str, passphrase: &str) -> Result<DerivedWallet, String> {
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, phrase)
        .map_err(|e| format!("Invalid BIP-39 recovery phrase: {e}"))?;
    let seed = Zeroizing::new(mnemonic.to_seed(passphrase));

    let btc_path: DerivationPath = "m/84'/0'/0'/0/0"
        .parse()
        .map_err(|e| format!("BIP-84 path error: {e}"))?;
    let eth_path: DerivationPath = "m/44'/60'/0'/0/0"
        .parse()
        .map_err(|e| format!("BIP-44 path error: {e}"))?;

    let secp = Secp256k1::new();
    let root = Xpriv::new_master(Network::Bitcoin, &seed[..])
        .map_err(|e| format!("BIP-32 master key error: {e}"))?;
    let btc_xprv = root
        .derive_priv(&secp, &btc_path)
        .map_err(|e| format!("BIP-84 derivation failed: {e}"))?;
    let eth_xprv = root
        .derive_priv(&secp, &eth_path)
        .map_err(|e| format!("BIP-44 derivation failed: {e}"))?;

    let btc_bytes = Zeroizing::new(btc_xprv.private_key.secret_bytes());
    let eth_bytes = Zeroizing::new(eth_xprv.private_key.secret_bytes());

    let btc_bech32 = derive_btc_p2wpkh(&secp, &btc_bytes[..])?;
    let eth_address = derive_eth_address(&secp, &eth_bytes[..])?;

    // Separate domain-isolated Ed25519 identity key (not a Monero spend key).
    let mut h = Sha256::new();
    h.update(b"arcane-ed25519-identity-v1");
    h.update(&seed[..]);
    let mut id_bytes = Zeroizing::new([0u8; 32]);
    id_bytes.copy_from_slice(&h.finalize());
    let ed25519_identity_pub = derive_ed25519_pub(&id_bytes);

    Ok(DerivedWallet {
        mnemonic: Zeroizing::new(mnemonic.to_string()),
        btc_bech32,
        eth_address,
        ed25519_identity_pub,
    })
}

fn derive_btc_p2wpkh(
    secp: &Secp256k1<bitcoin::secp256k1::All>,
    priv_bytes: &[u8],
) -> Result<String, String> {
    let sk = Secp256k1Key::from_slice(priv_bytes).map_err(|e| format!("BTC key error: {e}"))?;
    let vk = Secp256k1PublicKey::from_secret_key(secp, &sk);
    let compressed = vk.serialize();

    let sha = Sha256::digest(compressed);
    let pubkey_hash = Ripemd160::digest(sha);

    let hrp = Hrp::parse("bc").map_err(|e| format!("Bech32 HRP error: {e}"))?;
    bech32::segwit::encode_v0(hrp, &pubkey_hash)
        .map_err(|e| format!("Bech32 SegWit encode error: {e}"))
}

fn derive_eth_address(
    secp: &Secp256k1<bitcoin::secp256k1::All>,
    priv_bytes: &[u8],
) -> Result<String, String> {
    let sk = Secp256k1Key::from_slice(priv_bytes).map_err(|e| format!("ETH key error: {e}"))?;
    let vk = Secp256k1PublicKey::from_secret_key(secp, &sk);
    let uncompressed = vk.serialize_uncompressed();
    let hash = Keccak256::digest(&uncompressed[1..]);
    let addr_bytes = &hash[12..];
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for b in addr_bytes {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

fn derive_ed25519_pub(priv_bytes: &[u8; 32]) -> String {
    let sk = SigningKey::from_bytes(priv_bytes);
    let vk = sk.verifying_key();
    let mut out = String::with_capacity(70);
    out.push_str("ed25519_");
    for b in vk.as_bytes() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_official_bip84_and_bip44_test_vector() {
        // Official BIP-84 specification test vector mnemonic ("abandon ... about")
        let vector = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let w = derive_from_mnemonic(vector, "").expect("derive vector");
        // Official BIP-84 first receive address at m/84'/0'/0'/0/0:
        assert_eq!(w.btc_bech32, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
        // Official BIP-44 Ethereum first address at m/44'/60'/0'/0/0:
        assert_eq!(w.eth_address, "0x9858effd232b4033e47d90003d41ec34ecaeda94");
    }

    #[test]
    fn generates_valid_bip39_and_deterministic_addresses() {
        let w = generate_bip39_wallet(12).expect("generate");
        assert_eq!(w.mnemonic.split_whitespace().count(), 12);
        assert!(w.btc_bech32.starts_with("bc1q"));
        assert!(w.eth_address.starts_with("0x"));
        assert_eq!(w.eth_address.len(), 42);
        assert!(w.ed25519_identity_pub.starts_with("ed25519_"));

        let again = derive_from_mnemonic(&w.mnemonic, "").expect("re-derive");
        assert_eq!(w.btc_bech32, again.btc_bech32);
        assert_eq!(w.eth_address, again.eth_address);
    }
}
