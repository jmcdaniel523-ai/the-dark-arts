//! Clipboard Hijack Guard & Auto-Clear Timer.
//!
//! Copies sensitive addresses, recovery phrases, or PGP blocks via `arboard`,
//! hashes what was copied with SHA-256, polls to detect silent malware address
//! swapping, and wipes the OS clipboard automatically after 30 seconds.

use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

const AUTO_CLEAR_SECS: u64 = 30;

pub struct ClipboardGuard {
    expected_hash: Option<[u8; 32]>,
    copied_label: String,
    copied_at: Option<Instant>,
    last_poll: Option<Instant>,
    pub hijack_alert: Option<String>,
    pub status_line: String,
}

impl Default for ClipboardGuard {
    fn default() -> Self {
        Self {
            expected_hash: None,
            copied_label: String::new(),
            copied_at: None,
            last_poll: None,
            hijack_alert: None,
            status_line: "Clipboard Guard idle (30s auto-clear armed).".into(),
        }
    }
}

fn sha256_str(s: &str) -> [u8; 32] {
    let d = Sha256::digest(s.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

impl ClipboardGuard {
    pub fn copy_sensitive(&mut self, label: &str, value: &str) -> Result<(), String> {
        let mut cb = arboard::Clipboard::new().map_err(|e| format!("Clipboard unavailable: {e}"))?;
        cb.set_text(value.to_string())
            .map_err(|e| format!("Failed to write clipboard: {e}"))?;

        self.expected_hash = Some(sha256_str(value));
        self.copied_label = label.to_string();
        self.copied_at = Some(Instant::now());
        self.last_poll = Some(Instant::now());
        self.hijack_alert = None;
        self.status_line = format!("Copied {label} securely. Auto-clearing in {AUTO_CLEAR_SECS}s.");
        Ok(())
    }

    pub fn clear_now(&mut self) {
        if let Ok(mut cb) = arboard::Clipboard::new() {
            let _ = cb.set_text(String::new());
        }
        self.expected_hash = None;
        self.copied_at = None;
        self.last_poll = None;
        self.hijack_alert = None;
        self.status_line = "Clipboard wiped cleanly.".into();
    }

    pub fn remaining_seconds(&self) -> Option<u64> {
        let started = self.copied_at?;
        let elapsed = started.elapsed().as_secs();
        Some(AUTO_CLEAR_SECS.saturating_sub(elapsed))
    }

    /// Called on UI frames; polls OS clipboard at most once per second.
    pub fn tick(&mut self) {
        let (Some(expected), Some(started)) = (self.expected_hash, self.copied_at) else {
            return;
        };

        if started.elapsed() >= Duration::from_secs(AUTO_CLEAR_SECS) {
            self.clear_now();
            self.status_line = "Clipboard auto-cleared after 30 seconds.".into();
            return;
        }

        if let Some(last) = self.last_poll {
            if last.elapsed() < Duration::from_secs(1) {
                return;
            }
        }
        self.last_poll = Some(Instant::now());

        if let Ok(mut cb) = arboard::Clipboard::new() {
            if let Ok(current) = cb.get_text() {
                if !current.is_empty() && sha256_str(&current) != expected {
                    self.hijack_alert = Some(format!(
                        "CLIPBOARD HIJACK WARNING: {} was altered by another process! Do not paste without re-verifying.",
                        self.copied_label
                    ));
                    self.expected_hash = None;
                    self.copied_at = None;
                }
            }
        }
    }
}
