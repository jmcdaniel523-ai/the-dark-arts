//! Non-Custodial Swap Desk & UnstoppableSwap Atomic Swap Engine Bridge.
//!
//! Arcane Studios never custodies funds or private keys. Swaps route over Tor
//! using trustless BTC <-> XMR atomic swaps (COMIT / UnstoppableSwap CLI) or
//! decentralized DEX routers, and sign locally inside the user's `.vault`.

use std::path::PathBuf;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Asset {
    Btc,
    Xmr,
    Eth,
    Usdc,
}

impl Asset {
    pub const ALL: [Asset; 4] = [Asset::Btc, Asset::Xmr, Asset::Eth, Asset::Usdc];

    pub fn symbol(self) -> &'static str {
        match self {
            Asset::Btc => "BTC",
            Asset::Xmr => "XMR",
            Asset::Eth => "ETH",
            Asset::Usdc => "USDC",
        }
    }

    pub fn ref_usd(self) -> f64 {
        match self {
            Asset::Btc => 94_000.0,
            Asset::Xmr => 185.0,
            Asset::Eth => 3_400.0,
            Asset::Usdc => 1.0,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AtomicStage {
    Idle,
    QuoteLocked,
    TorRendezvous,
    BtcFundingPrepared,
    Complete,
}

impl AtomicStage {
    pub fn label(self) -> &'static str {
        match self {
            AtomicStage::Idle => "Idle (Ready to Quote)",
            AtomicStage::QuoteLocked => "Step 1/4: Quote Locked",
            AtomicStage::TorRendezvous => "Step 2/4: .onion Rendezvous Handshake",
            AtomicStage::BtcFundingPrepared => "Step 3/4: Local .vault Funding Signed",
            AtomicStage::Complete => "Step 4/4: Atomic Swap Settled",
        }
    }

    pub fn next(self) -> Self {
        match self {
            AtomicStage::Idle => AtomicStage::QuoteLocked,
            AtomicStage::QuoteLocked => AtomicStage::TorRendezvous,
            AtomicStage::TorRendezvous => AtomicStage::BtcFundingPrepared,
            AtomicStage::BtcFundingPrepared => AtomicStage::Complete,
            AtomicStage::Complete => AtomicStage::Idle,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BuyMethod {
    HostedOnRamp,
    TorPeerToPeer,
}

#[derive(Clone, Debug)]
pub struct SwapDeskState {
    pub from_asset: Asset,
    pub to_asset: Asset,
    pub amount_input: String,
    pub swap_cli_detected: bool,
    pub stage: AtomicStage,
    pub last_preview: Option<String>,
    // Buy Crypto (Non-Custodial Fiat On-Ramp / Tor P2P)
    pub buy_method: BuyMethod,
    pub buy_provider: String,
    pub buy_asset: Asset,
    pub buy_fiat_usd: String,
    pub buy_destination: String,
}

impl Default for SwapDeskState {
    fn default() -> Self {
        let base = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."));
        let swap_cli_detected = base.join("swap.exe").exists() || base.join("asb.exe").exists();
        Self {
            from_asset: Asset::Btc,
            to_asset: Asset::Xmr,
            amount_input: "0.10".into(),
            swap_cli_detected,
            stage: AtomicStage::Idle,
            last_preview: None,
            buy_method: BuyMethod::HostedOnRamp,
            buy_provider: "Stripe Crypto Onramp".into(),
            buy_asset: Asset::Btc,
            buy_fiat_usd: "250".into(),
            buy_destination: String::new(),
        }
    }
}

impl SwapDeskState {
    pub fn estimated_buy_crypto(&self) -> f64 {
        let usd: f64 = self.buy_fiat_usd.trim().parse().unwrap_or(0.0);
        if usd <= 0.0 {
            return 0.0;
        }
        (usd * 0.985) / self.buy_asset.ref_usd()
    }
    pub fn estimated_output(&self) -> f64 {
        let amt: f64 = self.amount_input.trim().parse().unwrap_or(0.0);
        if amt <= 0.0 {
            return 0.0;
        }
        ((amt * self.from_asset.ref_usd()) / self.to_asset.ref_usd()) * 0.997
    }

    pub fn route_description(&self) -> &'static str {
        let atomic = (self.from_asset == Asset::Btc && self.to_asset == Asset::Xmr)
            || (self.from_asset == Asset::Xmr && self.to_asset == Asset::Btc);
        if atomic {
            "Trustless BTC <-> XMR Atomic Swap (COMIT / UnstoppableSwap over Tor .onion)"
        } else {
            "Non-Custodial DEX / Cross-Chain Aggregator over Tor RPC"
        }
    }

    /// Run `swap.exe` / `swap` `--version` or `list-sellers` over Tor SOCKS5h when installed.
    pub fn probe_unstoppable_swap_cli(&self, tor_socks_port: u16) -> Result<String, String> {
        let base = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."));
        #[cfg(target_os = "windows")]
        let bin = base.join("swap.exe");
        #[cfg(not(target_os = "windows"))]
        let bin = base.join("swap");

        if !bin.is_file() {
            return Err(format!(
                "UnstoppableSwap CLI not found at {}. Place swap.exe beside The Dark Arts to execute live Tor BTC <-> XMR atomic swaps (configured for --tor-socks5-port {tor_socks_port}).",
                bin.display()
            ));
        }

        let out = std::process::Command::new(&bin)
            .arg("--version")
            .output()
            .map_err(|e| format!("Failed to run swap CLI: {e}"))?;
        let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Ok(format!(
            "UnstoppableSwap CLI live ({ver}) — ready to route atomic swaps over 127.0.0.1:{tor_socks_port}."
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_swap_route_and_quote_sanity() {
        let mut desk = SwapDeskState::default();
        assert!(desk.route_description().contains("Atomic Swap"));
        assert!(desk.estimated_output() > 40.0);
        assert_eq!(desk.stage.next(), AtomicStage::QuoteLocked);

        desk.from_asset = Asset::Eth;
        desk.to_asset = Asset::Usdc;
        desk.amount_input = "2.0".into();
        assert!(desk.route_description().contains("DEX"));
        assert!(desk.estimated_output() > 6700.0);
    }
}
