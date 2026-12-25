# Mythril Wallet & Dark Arts Exchange — iOS 17+ Release Package (v1.0.0)

## Bundle Contents
- `Sources/MythrilWalletExchangeApp.swift` — Production native iOS SwiftUI + locked-down `WKWebView` app (`WKWebsiteDataStore.nonPersistent()`, custom `mythril-app://` `WKURLSchemeHandler`, fail-closed `WKNavigationDelegate`, hardware-backed iOS Keychain + `CryptoKit` AES-256-GCM vault envelope, dedicated-queue non-blocking `Tor.framework` SOCKS5 bridge, and App-Switcher privacy shield).
- `Sources/Resources/www/` — Finalized offline Mythril Wallet web UI (`index.html`, `app.js`, `manifest.webmanifest`, `sw.js`, and finalized WebP/PNG assets).
- `Assets.xcassets/` — Universal 1024x1024 `AppIcon` and `#080606` `LaunchBackground`.
- `Info.plist`, `project.yml`, `Package.swift`, `ExportOptions.plist` — Ready for XcodeGen, Xcode Archive, TestFlight, and App Store Connect upload.

## Build & Upload to TestFlight / App Store Connect (macOS 15 + Xcode 16)
```bash
brew install xcodegen
xcodegen generate
open MythrilWallet.xcodeproj
```
In Xcode:
1. Select the `MythrilWallet` target and choose your Apple Developer Team under **Signing & Capabilities**.
2. Choose **Product > Archive** (`Any iOS Device (arm64)`).
3. Click **Distribute App > App Store Connect > Upload** to publish to TestFlight and the iOS App Store.

## Automated CI Build
`.github/workflows/build-mobile-apps.yml` (`build-mythril-ios` job on `macos-15`) automatically builds `MythrilWallet.xcarchive` and `Mythril-Wallet-1.0.0-ios-unsigned.ipa` whenever pushed to GitHub.
