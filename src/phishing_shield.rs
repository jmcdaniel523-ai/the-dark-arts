//! Real-Time Phishing, Vanity-Clone & Automatic `.onion` Authenticity Shield.
//!
//! Defends against fake `.onion` mirror scams using three layers:
//! 1. Tor rend-spec-v3 SHA3-256 cryptographic checksum validation.
//! 2. Vanity-prefix & near-duplicate impersonation detection against the
//!    verified directory and user-pinned `.onion` list (catches scammers who
//!    mine matching leading characters like `duckduckgo...fake.onion`).
//! 3. Automatic PGP mirror-list signature verification confirming that the
//!    exact 56-character `.onion` host in the address bar appears inside a
//!    cryptographically signed mirror proof.

use sha3::{Digest, Sha3_256};

use crate::gpg_vault::{self, GpgContact, GpgIdentity};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ShieldVerdict {
    VerifiedPinned,
    ValidOnionV3,
    Suspicious,
    BlockedDanger,
}

impl ShieldVerdict {
    pub fn label(self) -> &'static str {
        match self {
            ShieldVerdict::VerifiedPinned => "AUTHENTIC .ONION V3",
            ShieldVerdict::ValidOnionV3 => "UNVERIFIED .ONION V3",
            ShieldVerdict::Suspicious => "SUSPICIOUS / CLEARNET",
            ShieldVerdict::BlockedDanger => "FAKE MIRROR / BLOCKED",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ShieldReport {
    pub verdict: ShieldVerdict,
    pub reason: String,
}

#[derive(Clone, Debug)]
pub struct PinnedOnion {
    pub label: String,
    pub host: String,
}

pub fn default_pinned_directory() -> Vec<PinnedOnion> {
    vec![
        PinnedOnion {
            label: "Ahmia Official Onion Search".into(),
            host: "juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion".into(),
        },
        PinnedOnion {
            label: "DuckDuckGo Official Onion".into(),
            host: "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion".into(),
        },
        PinnedOnion {
            label: "Tor Project Official Onion".into(),
            host: "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion".into(),
        },
        PinnedOnion {
            label: "Daunt Onion Directory".into(),
            host: "dauntdatakit2xi4usevwp3pajyppsgsrbzkfqyrp6ufsdwrnm6g5tqd.onion".into(),
        },
        PinnedOnion {
            label: "Dread Forum Official Onion".into(),
            host: "dreadytofatroptsdj6io7l3xptbet6onoyno2yv7jicoxknyazubrad.onion".into(),
        },
    ]
}

fn decode_base32_56(s: &str) -> Option<[u8; 35]> {
    if s.len() != 56 {
        return None;
    }
    let mut out = [0u8; 35];
    let mut bit_buf: u32 = 0;
    let mut bit_count: u8 = 0;
    let mut idx = 0usize;

    for ch in s.bytes() {
        let val = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a',
            b'2'..=b'7' => (ch - b'2') + 26,
            _ => return None,
        };
        bit_buf = (bit_buf << 5) | (val as u32);
        bit_count += 5;
        if bit_count >= 8 {
            bit_count -= 8;
            if idx >= 35 {
                return None;
            }
            out[idx] = ((bit_buf >> bit_count) & 0xFF) as u8;
            idx += 1;
        }
    }
    if idx == 35 { Some(out) } else { None }
}

/// Cryptographically validate a Tor `.onion` v3 host string.
pub fn is_valid_onion_v3_checksum(host: &str) -> bool {
    let base = host
        .trim()
        .to_ascii_lowercase()
        .strip_suffix(".onion")
        .unwrap_or("")
        .to_string();
    let Some(decoded) = decode_base32_56(&base) else {
        return false;
    };
    let pubkey = &decoded[0..32];
    let checksum = &decoded[32..34];
    let version = decoded[34];
    if version != 0x03 {
        return false;
    }

    let mut hasher = Sha3_256::new();
    hasher.update(b".onion checksum");
    hasher.update(pubkey);
    hasher.update([version]);
    let expected = hasher.finalize();
    checksum[0] == expected[0] && checksum[1] == expected[1]
}

/// Detect vanity-prefix clones or near-duplicate impersonators of pinned `.onion` sites.
pub fn detect_vanity_clone<'a>(host: &str, pinned: &'a [PinnedOnion]) -> Option<&'a PinnedOnion> {
    let h = host.trim().to_ascii_lowercase();
    let h_base = h.strip_suffix(".onion")?;
    if h_base.len() < 8 {
        return None;
    }

    for entry in pinned {
        let p = entry.host.trim().to_ascii_lowercase();
        if p == h {
            return None; // Exact authentic match
        }
        let Some(p_base) = p.strip_suffix(".onion") else {
            continue;
        };
        // Check shared leading prefix (>= 6 chars — classic vanity phishing attack)
        let shared_prefix = h_base
            .bytes()
            .zip(p_base.bytes())
            .take_while(|(a, b)| a == b)
            .count();
        if shared_prefix >= 6 {
            return Some(entry);
        }
        // Check near-identical 56-char Hamming distance (<= 4 chars different)
        if h_base.len() == p_base.len() {
            let diffs = h_base
                .bytes()
                .zip(p_base.bytes())
                .filter(|(a, b)| a != b)
                .count();
            if diffs <= 4 {
                return Some(entry);
            }
        }
    }
    None
}

pub fn extract_host(url: &str) -> String {
    let lower = url.trim().to_ascii_lowercase();
    lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or(&lower)
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_string()
}

pub fn inspect_url(url: &str, pinned: &[PinnedOnion]) -> ShieldReport {
    let trimmed = url.trim();
    let lower = trimmed.to_ascii_lowercase();

    if !trimmed.is_ascii() || lower.contains("xn--") {
        return ShieldReport {
            verdict: ShieldVerdict::BlockedDanger,
            reason: "IDN / Punycode homograph detected. Possible visual lookalike phishing domain.".into(),
        };
    }

    let host = extract_host(trimmed);

    if host.ends_with(".onion") {
        if let Some(p) = pinned.iter().find(|p| p.host.eq_ignore_ascii_case(&host)) {
            return ShieldReport {
                verdict: ShieldVerdict::VerifiedPinned,
                reason: format!("Authentic pinned .onion v3 identity: {}.", p.label),
            };
        }
        if let Some(target) = detect_vanity_clone(&host, pinned) {
            return ShieldReport {
                verdict: ShieldVerdict::BlockedDanger,
                reason: format!(
                    "FAKE MIRROR IMPERSONATOR BLOCKED: shares vanity prefix with '{}' ({}) but 56-character key does NOT match!",
                    target.label, target.host
                ),
            };
        }
        if is_valid_onion_v3_checksum(&host) {
            return ShieldReport {
                verdict: ShieldVerdict::ValidOnionV3,
                reason: "Valid Tor v3 SHA3-256 checksum, but not yet pinned or PGP-verified. Verify with site PGP proof before logging in or sending funds.".into(),
            };
        }
        return ShieldReport {
            verdict: ShieldVerdict::Suspicious,
            reason: "Not a valid 56-character .onion v3 cryptographic checksum (stand-in demo or malformed mirror).".into(),
        };
    }

    if lower.starts_with("http://") {
        return ShieldReport {
            verdict: ShieldVerdict::BlockedDanger,
            reason: "Plaintext HTTP clearnet site blocked. Exit relays could inspect or tamper with traffic.".into(),
        };
    }

    ShieldReport {
        verdict: ShieldVerdict::Suspicious,
        reason: "Clearnet HTTPS domain (leaves Tor at exit relay). Look for an official Onion-Location upgrade.".into(),
    }
}

/// Automatically verify a `.onion` host against a signed PGP mirror block.
/// Succeeds ONLY if the cryptographic signature is valid AND the exact 56-char
/// `.onion` host appears verbatim inside the signed mirror message.
pub fn verify_onion_mirror_proof(
    current_url: &str,
    signed_block: &str,
    contacts: &[GpgContact],
    own_ids: &[GpgIdentity],
) -> Result<String, String> {
    let host = extract_host(current_url);
    if !host.ends_with(".onion") {
        return Err("Current address is not a .onion site.".into());
    }

    let (signed_text, signer_fp, trusted) =
        gpg_vault::verify_signed_message(signed_block, contacts, own_ids)?;

    if !trusted {
        return Err(format!(
            "UNTRUSTED SIGNER BLOCKED: Signature by {signer_fp} is valid mathematically, but this key is NOT in your trusted GPG keyring. Import and verify the site's official public key first."
        ));
    }

    if !signed_text.to_ascii_lowercase().contains(&host) {
        return Err(format!(
            "FAKE MIRROR WARNING: Signature by {signer_fp} is valid, but '{host}' is NOT listed inside the signed mirror proof!"
        ));
    }

    Ok(format!(
        "AUTHENTIC .ONION CONFIRMED: '{host}' appears inside valid signed mirror proof by trusted key {signer_fp}."
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_real_tor_v3_and_blocks_vanity_clones() {
        let pinned = default_pinned_directory();
        let real_ddg = "https://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/";
        assert_eq!(inspect_url(real_ddg, &pinned).verdict, ShieldVerdict::VerifiedPinned);

        // Vanity-prefix phishing clone (starts with "duckduckgo..." but wrong key!)
        let fake_ddg = "https://duckduckgo7777777777777777777777777777777777777777777777.onion/";
        let res = inspect_url(fake_ddg, &pinned);
        assert_eq!(res.verdict, ShieldVerdict::BlockedDanger);
        assert!(res.reason.contains("FAKE MIRROR IMPERSONATOR"));
    }

    #[test]
    fn automatic_pgp_mirror_proof_rejects_unlisted_fake_onion() {
        let site_key = gpg_vault::generate_identity("Official Mirror Key");
        let signed = gpg_vault::sign_message(
            &site_key,
            "Official mirror: duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion",
        )
        .expect("sign");

        // Matching .onion succeeds
        assert!(verify_onion_mirror_proof(
            "https://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/",
            &signed,
            &[],
            std::slice::from_ref(&site_key)
        )
        .is_ok());

        // Scammer re-hosting the real signed block on a fake .onion FAILS!
        assert!(verify_onion_mirror_proof(
            "https://scammerfake1111111111111111111111111111111111111111111111.onion/",
            &signed,
            &[],
            &[site_key]
        )
        .is_err());
    }
}
