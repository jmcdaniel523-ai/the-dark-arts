//! Burnable Per-Site Personas & Personal-Data / KYC-Address Leak Guard.
//!
//! Generates isolated random usernames, strong 20-character passwords, and
//! fresh Ed25519/X25519 PGP keys per `.onion` site, and detects personal email
//! or KYC-to-Private crypto address mixing before a leak happens.

use rand::rngs::OsRng;
use rand::RngCore;

use crate::gpg_vault::{self, GpgIdentity};

const ADJECTIVES: &[&str] = &[
    "silent", "cobalt", "hollow", "nordic", "cipher", "velvet", "iron", "astral", "lunar", "sable",
    "quartz", "hidden", "frost", "amber", "drift", "prism",
];

const NOUNS: &[&str] = &[
    "falcon", "beacon", "harbor", "ridge", "lantern", "comet", "nexus", "sentinel", "atlas",
    "glacier", "orbit", "raven", "spire", "vector", "vault", "signal",
];

const PASS_ALPHABET: &[u8] =
    b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_";

#[derive(Clone, Debug)]
pub struct BurnablePersona {
    pub site_label: String,
    pub username: String,
    pub password: String,
    pub pgp_fingerprint: String,
    pub pgp_identity: GpgIdentity,
}

pub fn generate_burnable_persona(site_label: &str) -> BurnablePersona {
    let mut rnd = [0u8; 24];
    OsRng.fill_bytes(&mut rnd);

    let adj = ADJECTIVES[(rnd[0] as usize) % ADJECTIVES.len()];
    let noun = NOUNS[(rnd[1] as usize) % NOUNS.len()];
    let num = u16::from_le_bytes([rnd[2], rnd[3]]) % 9000 + 1000;
    let username = format!("{adj}_{noun}_{num}");

    let mut password = String::with_capacity(20);
    for &b in &rnd[4..24] {
        let idx = (b as usize) % PASS_ALPHABET.len();
        password.push(PASS_ALPHABET[idx] as char);
    }

    let label = if site_label.trim().is_empty() {
        username.clone()
    } else {
        site_label.trim().to_string()
    };
    let pgp = gpg_vault::generate_identity(&label);
    let fp = pgp.fingerprint.clone();

    BurnablePersona {
        site_label: label,
        username,
        password,
        pgp_fingerprint: fp,
        pgp_identity: pgp,
    }
}

/// Inspect text or destination input for personal email or KYC-mixing risks.
pub fn check_leak_guard(input: &str, is_kyc_source: bool, is_private_dest: bool) -> Option<String> {
    let lower = input.to_ascii_lowercase();
    let personal_domains = [
        "@gmail.com",
        "@outlook.com",
        "@hotmail.com",
        "@icloud.com",
        "@yahoo.com",
        "@live.com",
    ];
    for dom in personal_domains {
        if lower.contains(dom) {
            return Some(format!(
                "LEAK GUARD WARNING: Personal email domain ({dom}) detected! Use a Burnable Persona instead of real accounts in anonymous sessions."
            ));
        }
    }
    if is_kyc_source && is_private_dest {
        return Some(
            "KYC PRIVACY WARNING: Sending straight from a KYC-Intake address to a Private Tor-Only address links your real identity on-chain. Route through a BTC <-> XMR Atomic Swap first.".into(),
        );
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_strong_persona_and_catches_personal_email_or_kyc_mix() {
        let p = generate_burnable_persona("mirror-alpha.onion");
        assert_eq!(p.password.len(), 20);
        assert!(!p.pgp_fingerprint.is_empty());

        assert!(check_leak_guard("user@gmail.com", false, false).is_some());
        assert!(check_leak_guard("bc1qtest", true, true).is_some());
        assert!(check_leak_guard("silent_falcon_4211", false, false).is_none());
    }
}
