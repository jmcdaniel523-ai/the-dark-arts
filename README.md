# The Dark Arts — Onion Browser, Built-In PGP & Non-Custodial Swap Suite

**Publisher:** Arcane Studios  
**Official Product & Verification Hub:** `https://darkartscrypto.com`  
**Official Non-Custodial Swap Portal:** `https://darkarts.exchange`  

The Dark Arts is a native cross-platform Rust privacy suite uniting a managed Tor `.onion` v3 browser, live host OS privacy verification (Windows, macOS, Linux, Ubuntu), dual-slot plausible-deniability `.vault` cryptocurrency containers, pure-Rust Ed25519/X25519 PGP encryption, and a non-custodial swap desk.

## Core Security Architecture
- **Managed Tor & Live Zero-JS `.onion` Reader (`tor_engine.rs`, `live_browser.rs`):** RFC 1928 `SOCKS5h` remote DNS (`ATYP = 0x03`), per-tab & per-wallet `IsolateSOCKSAuth` stream isolation, strict loopback fail-closed kill-switch, and TLS-authenticated `Onion-Location` upgrade detection.
- **Automatic `.onion` Authenticity Shield (`phishing_shield.rs`):** Tor rend-spec-v3 SHA3-256 checksum validation, vanity-prefix clone blocking, and automatic PGP mirror-list verification.
- **Computer Safety Verification (`safety_scan.rs`):** Read-only host OS privacy audits for Windows, macOS, Linux, and Ubuntu.
- **`.vault` Dual-Slot Containers & Live BIP-39 Wallet (`vault.rs`, `wallet_hd.rs`, `chain_rpc.rs`):** `ARCVLT02` containers sealed with `Argon2id` + `XChaCha20-Poly1305` (with indistinguishable decoy partition), real BIP-39 seed generation, deterministic `bc1q` / `0x` / `xmr` derivation, and Tor-routed Bitcoin Electrum & Monero `.onion` RPC sync.
- **Built-In PGP Key Vault (`gpg_vault.rs`):** Pure-Rust Ed25519 signing + X25519 hybrid encryption stored strictly inside `.vault` (zero `%APPDATA%\gnupg` footprint).
- **Anti-Forensics & Operational Safety (`mem_shield.rs`, `clipboard_guard.rs`, `quarantine.rs`, `personas.rs`):** Windows `WDA_EXCLUDEFROMCAPTURE` anti-screen-capture shield, 5-minute idle vault auto-lock, 30-second Clipboard Hijack Guard, native JPEG EXIF / PNG metadata stripper, burnable per-site personas, and `Ctrl+Shift+Backspace` Panic Wipe.
- **Non-Custodial Swap Desk & Hardware PSBT Signer (`swap_desk.rs`, `hw_signer.rs`):** Zero custody of user funds; supports BTC <-> XMR atomic swaps (UnstoppableSwap CLI over Tor), DEX routing, BIP-174 PSBT air-gapped hardware signing, and isolated Clearnet KYC / Tor P2P purchase bridges.

## Build & Verify From Source
Requires Rust 1.78+ (`rustup`):

```bash
cargo test
cargo build --release
```

Compare the SHA-256 of your compiled binary against the official release hash published at `https://darkartscrypto.com`, or paste the official digest directly into the app's **Build Integrity & Audit** tab.

## License & Brand Notice
The Rust client source code is published under **GNU AGPLv3** so anyone can audit and verify zero telemetry or backdoors. The **Arcane Studios** name, **The Dark Arts** trademarks, Medallion Logo, and bespoke artwork remain proprietary to Arcane Studios. See [LICENSE.md](LICENSE.md) and [SECURITY.md](SECURITY.md).
