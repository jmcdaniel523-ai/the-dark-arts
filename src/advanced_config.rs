//! Advanced Settings Customizer for The Dark Arts.
//!
//! Exposes full power-user tuning for Tor routing, bridges, Argon2id vault
//! parameters, clipboard/idle timers, Bitcoin/Monero endpoints, and privacy
//! shields while strictly enforcing safe security invariants (loopback-only
//! Tor proxy, bounded Argon2id RAM <= 512 MiB, and one-click safe reset).

use std::path::Path;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TorBridgeMode {
    None,
    Obfs4,
    Snowflake,
    WebTunnel,
}

impl TorBridgeMode {
    pub fn label(self) -> &'static str {
        match self {
            TorBridgeMode::None => "Direct Tor (No Bridge)",
            TorBridgeMode::Obfs4 => "obfs4 Pluggable Transport",
            TorBridgeMode::Snowflake => "Snowflake (Censorship Bypass)",
            TorBridgeMode::WebTunnel => "WebTunnel (HTTPS Mimicry)",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdvancedConfig {
    // Tor & Network Routing
    pub socks_host: String,
    pub socks_port: u16,
    pub bridge_mode: TorBridgeMode,
    pub custom_bridge_lines: String,
    pub isolate_per_tab: bool,
    pub block_clearnet_fallback: bool,

    // Vault & Cryptography Hardening
    pub argon2_mem_mib: u32,
    pub argon2_iterations: u32,
    pub idle_auto_lock_mins: u32,
    pub clipboard_clear_secs: u32,

    // Bitcoin & Monero Endpoints
    pub electrum_mainnet_host: String,
    pub electrum_mainnet_port: u16,
    pub electrum_testnet_host: String,
    pub electrum_testnet_port: u16,
    pub monero_onion_host: String,
    pub monero_onion_port: u16,
    pub default_fee_sat_vb: u64,
    pub enable_rbf_default: bool,

    // Privacy Shields & Personas
    pub exclude_from_capture: bool,
    pub auto_strip_download_metadata: bool,
    pub persona_password_len: usize,
}

impl Default for AdvancedConfig {
    fn default() -> Self {
        Self {
            socks_host: "127.0.0.1".into(),
            socks_port: 9155,
            bridge_mode: TorBridgeMode::None,
            custom_bridge_lines: String::new(),
            isolate_per_tab: true,
            block_clearnet_fallback: true,
            argon2_mem_mib: 64,
            argon2_iterations: 3,
            idle_auto_lock_mins: 5,
            clipboard_clear_secs: 30,
            electrum_mainnet_host: "electrum.blockstream.info".into(),
            electrum_mainnet_port: 50002,
            electrum_testnet_host: "testnet.aranguren.org".into(),
            electrum_testnet_port: 51002,
            monero_onion_host: "xmrguide42y34onq.onion".into(),
            monero_onion_port: 18081,
            default_fee_sat_vb: 5,
            enable_rbf_default: true,
            exclude_from_capture: true,
            auto_strip_download_metadata: true,
            persona_password_len: 24,
        }
    }
}

impl AdvancedConfig {
    /// Clamps and validates all user-edited values so dangerous misconfigurations are impossible.
    pub fn validate_and_clamp(&mut self) -> Result<(), String> {
        let host = self.socks_host.trim();
        if host != "127.0.0.1" && host != "::1" && host != "localhost" {
            self.socks_host = "127.0.0.1".into();
            return Err("Kill-switch enforced: Tor SOCKS5h host must stay on loopback (127.0.0.1 / ::1).".into());
        }
        if self.socks_port < 1024 {
            self.socks_port = 9155;
        }
        self.argon2_mem_mib = self.argon2_mem_mib.clamp(32, 512);
        self.argon2_iterations = self.argon2_iterations.clamp(2, 8);
        self.idle_auto_lock_mins = self.idle_auto_lock_mins.clamp(1, 60);
        self.clipboard_clear_secs = self.clipboard_clear_secs.clamp(10, 120);
        self.default_fee_sat_vb = self.default_fee_sat_vb.clamp(1, 250);
        self.persona_password_len = self.persona_password_len.clamp(16, 40);
        Ok(())
    }

    pub fn load_or_default(path: &Path) -> Self {
        if let Ok(raw) = std::fs::read_to_string(path) {
            if let Ok(mut cfg) = serde_json::from_str::<Self>(&raw) {
                let _ = cfg.validate_and_clamp();
                return cfg;
            }
        }
        Self::default()
    }

    pub fn save_to(&mut self, path: &Path) -> Result<(), String> {
        self.validate_and_clamp()?;
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("Serialize config failed: {e}"))?;
        std::fs::write(path, json).map_err(|e| format!("Write config failed: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_loopback_and_safe_crypto_bounds() {
        let mut cfg = AdvancedConfig {
            socks_host: "8.8.8.8".into(),
            ..Default::default()
        };
        assert!(cfg.validate_and_clamp().is_err());
        assert_eq!(cfg.socks_host, "127.0.0.1");

        cfg.argon2_mem_mib = 9999;
        cfg.clipboard_clear_secs = 2;
        assert!(cfg.validate_and_clamp().is_ok());
        assert_eq!(cfg.argon2_mem_mib, 512);
        assert_eq!(cfg.clipboard_clear_secs, 10);
    }
}
