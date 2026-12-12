//! 4-Part Interactive Security, PGP, and Cryptocurrency Walkthrough Academy.
//!
//! Guides users step-by-step through Tor & .onion verification, host OS safety
//! protocols, OpenPGP key hygiene, and non-custodial Bitcoin/Monero self-custody.

#[allow(clippy::enum_variant_names)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalkthroughAction {
    OpenBrowser,
    OpenSafetyScan,
    OpenGpgVault,
    OpenVaultWallet,
    OpenHardwareSigner,
    OpenSwapDesk,
    OpenEncryptedDrive,
}

impl WalkthroughAction {
    pub fn button_label(self) -> &'static str {
        match self {
            WalkthroughAction::OpenBrowser => "Try in Onion Browser",
            WalkthroughAction::OpenSafetyScan => "Run OS Safety Scan",
            WalkthroughAction::OpenGpgVault => "Open Built-In PGP Vault",
            WalkthroughAction::OpenVaultWallet => "Open .vault Wallet",
            WalkthroughAction::OpenHardwareSigner => "Open PSBT Signer",
            WalkthroughAction::OpenSwapDesk => "Open Swap Desk",
            WalkthroughAction::OpenEncryptedDrive => "Open Encrypted Drive",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct WalkthroughStep {
    pub id: &'static str,
    pub title: &'static str,
    pub summary: &'static str,
    pub rule_of_thumb: &'static str,
    pub action: WalkthroughAction,
}

#[derive(Clone, Copy, Debug)]
pub struct WalkthroughModule {
    #[allow(dead_code)]
    pub id: &'static str,
    pub title: &'static str,
    pub subtitle: &'static str,
    pub steps: &'static [WalkthroughStep],
}

pub const MODULES: &[WalkthroughModule] = &[
    WalkthroughModule {
        id: "tor-protocols",
        title: "1. Tor Circuits & Anti-Phishing Protocols",
        subtitle: "How 3-hop onion routing protects your IP and how to block fake .onion mirror scams.",
        steps: &[
            WalkthroughStep {
                id: "t1",
                title: "Verify Fail-Closed Loopback Routing (SOCKS5h)",
                summary: "DNS requests are the #1 anonymity leak. SOCKS5h sends hostnames inside the encrypted Tor tunnel so your ISP never sees what domains or .onion addresses you visit.",
                rule_of_thumb: "Keep Block Clearnet Fallback enabled and verify the local Tor daemon is active on 127.0.0.1:9155.",
                action: WalkthroughAction::OpenBrowser,
            },
            WalkthroughStep {
                id: "t2",
                title: "Use Per-Tab Stream Isolation (IsolateSOCKSAuth)",
                summary: "Each tab and wallet RPC probe uses its own isolated SOCKS5 credentials so Tor assigns separate 3-hop circuits and prevents cross-site correlation.",
                rule_of_thumb: "Never log into personal clearnet accounts inside an anonymous session.",
                action: WalkthroughAction::OpenBrowser,
            },
            WalkthroughStep {
                id: "t3",
                title: "Validate Tor v3 Checksums & PGP Mirror Proofs",
                summary: "Scammers clone the first 6-8 characters of popular .onion addresses. The Dark Arts validates the SHA3-256 Tor v3 checksum and checks signed PGP mirror lists automatically.",
                rule_of_thumb: "Never trust a .onion link from a random forum post without verifying its PGP mirror proof.",
                action: WalkthroughAction::OpenBrowser,
            },
        ],
    },
    WalkthroughModule {
        id: "os-hardening",
        title: "2. Host OS Safety, Metadata & Encrypted Drive",
        subtitle: "Stop your operating system, clipboard, screenshots, and downloaded files from betraying you.",
        steps: &[
            WalkthroughStep {
                id: "o1",
                title: "Run the Read-Only Computer Safety Scanner",
                summary: "Check Advertising ID, OS telemetry, Defender Firewall, DNS-over-HTTPS, Bluetooth, and Wi-Fi MAC randomization before starting sensitive sessions.",
                rule_of_thumb: "Fix any red FAIL items in your OS settings before unlocking sensitive .vault files.",
                action: WalkthroughAction::OpenSafetyScan,
            },
            WalkthroughStep {
                id: "o2",
                title: "Strip EXIF/PNG Metadata & Quarantine Downloads",
                summary: "Photos and documents carry hidden GPS coordinates, camera serial numbers, and usernames. Always strip metadata before sharing and never open untrusted PDFs outside a sandbox.",
                rule_of_thumb: "Use the Download Quarantine stripper on every image before uploading anywhere.",
                action: WalkthroughAction::OpenSafetyScan,
            },
            WalkthroughStep {
                id: "o3",
                title: "Install Inside an Encrypted Drive + Plausible Deniability",
                summary: "Keep the entire app and .vault containers inside an encrypted container so closing the drive leaves zero host disk traces. Dual-slot .vault files let you maintain a decoy slot.",
                rule_of_thumb: "Memorize Panic Wipe (Ctrl+Shift+Backspace) to seal vaults and clear RAM instantly.",
                action: WalkthroughAction::OpenEncryptedDrive,
            },
        ],
    },
    WalkthroughModule {
        id: "pgp-mastery",
        title: "3. PGP & GPG Cryptography Mastery",
        subtitle: "Understand public vs private keys, encrypt messages cleanly, and verify software downloads.",
        steps: &[
            WalkthroughStep {
                id: "p1",
                title: "Public Key vs Private Key in Plain English",
                summary: "Your Public Key is an open padlock you can share anywhere so others can encrypt messages to you or verify your signatures. Your Private Key is the only key that unlocks or signs — keep it inside .vault forever.",
                rule_of_thumb: "Never share your Private Key or passphrase. Zero-trace PGP inside .vault avoids leaving plaintext files in AppData.",
                action: WalkthroughAction::OpenGpgVault,
            },
            WalkthroughStep {
                id: "p2",
                title: "Verify Official Software Releases with GPG",
                summary: "Before running any update, import Arcane Arts' public key (Fingerprint: 14B4 9E7F 2B5B D916 08A1 D179 93CC 6A3C 5F74 CEF9) and verify SHA256SUMS.txt.asc.",
                rule_of_thumb: "Don't trust — verify. A valid GPG signature proves the binary was built by Arcane Studios and never tampered with.",
                action: WalkthroughAction::OpenGpgVault,
            },
            WalkthroughStep {
                id: "p3",
                title: "Sign & Encrypt a Practice Message",
                summary: "Generate a fresh Ed25519/X25519 identity inside the Built-In PGP Workbench, sign a test note, and verify the signature to confirm round-trip authenticity.",
                rule_of_thumb: "Use burnable per-site PGP identities so different accounts cannot be cryptographically linked.",
                action: WalkthroughAction::OpenGpgVault,
            },
        ],
    },
    WalkthroughModule {
        id: "crypto-custody",
        title: "4. Cryptocurrency Self-Custody & Private Swaps",
        subtitle: "Master BIP-39 recovery phrases, UTXO fees, Testnet practice, hardware PSBTs, and BTC <-> XMR privacy.",
        steps: &[
            WalkthroughStep {
                id: "c1",
                title: "Back Up Your BIP-39 Recovery Phrase Offline",
                summary: "Your 12/24-word BIP-39 phrase mathematically derives all your BIP-84 Bitcoin and BIP-44 Ethereum keys. Nobody — including Arcane Studios — can ever recover a lost seed.",
                rule_of_thumb: "Write your seed on paper or steel offline. Never screenshot it or store it in cloud notes.",
                action: WalkthroughAction::OpenVaultWallet,
            },
            WalkthroughStep {
                id: "c2",
                title: "Practice on Bitcoin Testnet & Air-Gapped PSBT Signing",
                summary: "Before sending mainnet funds, test UTXO coin selection, fee rates (sat/vB), and BIP-174 PSBT export/signing on Testnet. For large holdings, sign PSBTs on an air-gapped hardware wallet.",
                rule_of_thumb: "Always double-check the first 6 and last 6 characters of every bc1q address against clipboard hijackers.",
                action: WalkthroughAction::OpenHardwareSigner,
            },
            WalkthroughStep {
                id: "c3",
                title: "Avoid Direct KYC-to-Private Links (Use BTC <-> XMR Routing)",
                summary: "Bitcoin's ledger is public. Sending coins directly from a KYC exchange to a private address links your real identity on-chain. Use non-custodial BTC <-> XMR atomic swaps or Tor P2P (Haveno/Bisq) for privacy.",
                rule_of_thumb: "Never rely on custodial mixers or tumblers. Stick to non-custodial self-custody protocols.",
                action: WalkthroughAction::OpenSwapDesk,
            },
        ],
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn academy_has_four_modules_and_twelve_steps() {
        assert_eq!(MODULES.len(), 4);
        let total: usize = MODULES.iter().map(|m| m.steps.len()).sum();
        assert_eq!(total, 12);
    }
}
