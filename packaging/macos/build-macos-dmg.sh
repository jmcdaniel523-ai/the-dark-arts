#!/usr/bin/env bash
# Arcane Studios — The Dark Arts macOS .app & .dmg Builder (Apple Silicon & Intel)
set -euo pipefail

VERSION="0.1.0"
APP_NAME="The Dark Arts.app"
DIST_DIR="$(cd "$(dirname "$0")/../.." && pwd)/dist/macos"
ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"

echo "[1/4] Building release binary for macOS..."
cd "$ROOT_DIR"
cargo build --release

echo "[2/4] Assembling ${APP_NAME} bundle..."
rm -rf "${DIST_DIR}/${APP_NAME}"
mkdir -p "${DIST_DIR}/${APP_NAME}/Contents/MacOS"
mkdir -p "${DIST_DIR}/${APP_NAME}/Contents/Resources"

cp "target/release/the-dark-arts" "${DIST_DIR}/${APP_NAME}/Contents/MacOS/the-dark-arts"
chmod +x "${DIST_DIR}/${APP_NAME}/Contents/MacOS/the-dark-arts"

cat > "${DIST_DIR}/${APP_NAME}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>The Dark Arts</string>
  <key>CFBundleDisplayName</key><string>The Dark Arts</string>
  <key>CFBundleIdentifier</key><string>com.arcanestudios.thedarkarts</string>
  <key>CFBundleVersion</key><string>${VERSION}</string>
  <key>CFBundleShortVersionString</key><string>${VERSION}</string>
  <key>CFBundleExecutable</key><string>the-dark-arts</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
EOF

echo "[3/4] Creating compressed macOS .dmg installer..."
DMG_OUT="${DIST_DIR}/TheDarkArts-macOS-v${VERSION}.dmg"
rm -f "${DMG_OUT}"
hdiutil create -volname "The Dark Arts" -srcfolder "${DIST_DIR}/${APP_NAME}" -ov -format UDZO "${DMG_OUT}"

echo "[4/4] Generating SHA-256 release checksum..."
shasum -a 256 "${DMG_OUT}" > "${DMG_OUT}.sha256"
cat "${DMG_OUT}.sha256"
