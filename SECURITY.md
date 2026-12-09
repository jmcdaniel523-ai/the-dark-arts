# Security Policy & Independent Verification — The Dark Arts

**Publisher:** Arcane Studios  
**Official Verification Hub:** `https://darkartscrypto.com`  
**Official Non-Custodial Swap Portal:** `https://darkarts.exchange`  
**Security Contact:** `security@darkartscrypto.com`  

---

## 1. Don't Trust, Verify (Reproducible Build Check)
Every official release of The Dark Arts publishes a deterministic SHA-256 digest on `darkartscrypto.com`.

To verify your running binary:
1. Open **The Dark Arts -> Build Integrity & Audit**.
2. Copy the official 64-character SHA-256 digest from `https://darkartscrypto.com`.
3. Paste it into **Verify Binary Hash** inside the app.
4. Or verify from source by cloning the public repository and running:
   ```bash
   cargo test
   cargo build --release
   ```
   Compare the resulting binary hash against the published digest.

## 2. Cryptographic & Privacy Guarantees
- **`.vault` Storage (`ARCVLT02`):** Memory-hard `Argon2id` KDF + `XChaCha20-Poly1305` authenticated encryption with header AAD binding, zeroized key buffers, and dual-slot plausible deniability.
- **Built-In PGP (`gpg_vault.rs`):** Pure-Rust `Ed25519` signing and `X25519` hybrid encryption stored strictly inside `.vault` (zero writes to `%APPDATA%\gnupg`).
- **Tor Isolation (`tor_engine.rs`):** RFC 1928 `SOCKS5h` remote DNS (`ATYP = 0x03`), per-tab and per-wallet `IsolateSOCKSAuth` stream isolation, and strict loopback-only fail-closed kill-switch.
- **Anti-Scam Shield (`phishing_shield.rs`):** Tor rend-spec-v3 SHA3-256 checksum validation, vanity-prefix clone blocking, TLS `Onion-Location` header detection, and automatic PGP mirror proof verification.
- **Host & Memory Protections:** Read-only OS privacy audits (Windows, macOS, Linux, Ubuntu), Windows `WDA_EXCLUDEFROMCAPTURE` anti-screen-capture shield, 5-minute idle vault auto-lock, 30-second Clipboard Hijack Guard, and `Ctrl+Shift+Backspace` Panic Wipe.

## 3. Honest Threat-Model Limits
- The Dark Arts never holds customer funds, private keys, or cardholder data.
- Fiat card/bank purchases through licensed hosted on-ramps run on Clearnet with legal KYC and are explicitly separated from anonymous `.onion` browsing.
- No browser can protect a user who logs into personal accounts, opens untrusted executables outside a sandbox, or runs on an OS already compromised at the kernel level.

## 4. Reporting a Vulnerability
Please report security vulnerabilities responsibly to `security@darkartscrypto.com` (encrypted with the official Arcane Studios PGP key published on `darkartscrypto.com`). Include reproduction steps, affected version, and OS. Do not disclose active exploits publicly before a patch is released.
