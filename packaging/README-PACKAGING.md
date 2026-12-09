# The Dark Arts — Cross-Platform Packaging & Release Guide

Official publishing domains:
- Product, Downloads & SHA-256 Verification Hub: `https://darkartscrypto.com`
- Non-Custodial Swap Portal: `https://darkarts.exchange`

## 1. Windows x64 Installer (`.exe`)
1. Run `cargo build --release` in `app/`.
2. Compile `packaging/windows/TheDarkArts-Setup.iss` with Inno Setup 6 (`iscc`).
3. Output lands in `dist/windows/TheDarkArts-Setup-x64-v0.1.0.exe`.
4. Generate SHA-256: `Get-FileHash dist\windows\TheDarkArts-Setup-x64-v0.1.0.exe -Algorithm SHA256`.

## 2. macOS Installer (`.dmg` — Apple Silicon & Intel)
1. On macOS, run `bash packaging/macos/build-macos-dmg.sh`.
2. Output lands in `dist/macos/TheDarkArts-macOS-v0.1.0.dmg` with `.sha256`.
3. For public release, sign with Apple Developer ID (`codesign --deep --options runtime`) and notarize via `xcrun notarytool`.

## 3. Ubuntu (`.deb`) & Universal Linux (`.AppImage` / `.tar.gz`)
1. On Ubuntu or Debian Linux, install build deps (`libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev libssl-dev libgtk-3-dev`).
2. Run `bash packaging/linux-ubuntu/build-deb-and-appimage.sh`.
3. Outputs land in `dist/linux/` (`the-dark-arts_0.1.0_amd64.deb`, `TheDarkArts-Linux-x86_64-v0.1.0.tar.gz`, optional `.AppImage`, and `SHA256SUMS.txt`).
