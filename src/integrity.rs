//! Reproducible Build & Built-In Binary Integrity Verifier.
//!
//! Computes the live SHA-256 hash of the running executable on disk and lets
//! users verify it against an official published Arcane Studios release digest.

use std::fs;
use std::path::PathBuf;

use sha2::{Digest, Sha256};

pub const OFFICIAL_HUB_URL: &str = "https://darkartscrypto.com";
pub const OFFICIAL_EXCHANGE_URL: &str = "https://darkarts.exchange";

#[derive(Clone, Debug)]
pub struct IntegrityReport {
    pub exe_path: String,
    pub exe_size_bytes: u64,
    pub binary_sha256: String,
    pub mechanics_sha256: String,
    pub build_target: &'static str,
    pub version: &'static str,
}

pub fn compute_sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn inspect_current_binary() -> IntegrityReport {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("the-dark-arts.exe"));
    let (size, sha) = match fs::read(&exe) {
        Ok(bytes) => (bytes.len() as u64, compute_sha256_hex(&bytes)),
        Err(e) => (0, format!("Could not read binary: {e}")),
    };
    let mechanics_sha256 = compute_sha256_hex(crate::sheet::SHEET.as_bytes());

    IntegrityReport {
        exe_path: exe.display().to_string(),
        exe_size_bytes: size,
        binary_sha256: sha,
        mechanics_sha256,
        build_target: std::env::consts::OS,
        version: env!("CARGO_PKG_VERSION"),
    }
}

pub fn verify_expected_hash(actual: &str, expected_input: &str) -> Result<String, String> {
    let cleaned = expected_input.trim().to_ascii_lowercase();
    if cleaned.len() != 64 || !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Enter a 64-character SHA-256 hex digest to verify.".into());
    }
    if actual.eq_ignore_ascii_case(&cleaned) {
        Ok("VERIFIED: Running binary matches the expected SHA-256 release digest.".into())
    } else {
        Err("MISMATCH: Running binary SHA-256 does NOT match the expected digest!".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_exact_sha256_match_and_rejects_mismatch() {
        let h = compute_sha256_hex(b"arcane-studios");
        assert_eq!(h.len(), 64);
        assert!(verify_expected_hash(&h, &h).is_ok());
        assert!(verify_expected_hash(&h, &"0".repeat(64)).is_err());
    }
}
