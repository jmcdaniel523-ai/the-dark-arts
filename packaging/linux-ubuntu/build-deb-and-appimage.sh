#!/usr/bin/env bash
# Arcane Studios — The Dark Arts Ubuntu (.deb) & Universal Linux (.AppImage) Builder
set -euo pipefail

VERSION="0.1.0"
ARCH="amd64"
ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist/linux"
DEB_ROOT="${DIST_DIR}/deb-stage"

echo "[1/4] Building release binary for Linux / Ubuntu..."
cd "$ROOT_DIR"
cargo build --release

echo "[2/4] Packaging Ubuntu / Debian .deb installer..."
rm -rf "${DEB_ROOT}"
mkdir -p "${DEB_ROOT}/DEBIAN"
mkdir -p "${DEB_ROOT}/usr/local/bin"
mkdir -p "${DEB_ROOT}/usr/share/applications"

cp "target/release/the-dark-arts" "${DEB_ROOT}/usr/local/bin/the-dark-arts"
chmod 755 "${DEB_ROOT}/usr/local/bin/the-dark-arts"

cat > "${DEB_ROOT}/DEBIAN/control" <<EOF
Package: the-dark-arts
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Maintainer: Arcane Studios <security@darkartscrypto.com>
Description: The Dark Arts Onion Browser, Built-In PGP Key Vault & Non-Custodial Swap Suite
 Native Rust privacy browser with Tor .onion v3 verification, host safety scanner,
 dual-slot Argon2id .vault cryptocurrency containers, built-in PGP, and atomic swaps.
EOF

cat > "${DEB_ROOT}/usr/share/applications/the-dark-arts.desktop" <<EOF
[Desktop Entry]
Name=The Dark Arts
Comment=Arcane Studios Onion Browser, PGP Vault & Non-Custodial Crypto Swap
Exec=/usr/local/bin/the-dark-arts
Terminal=false
Type=Application
Categories=Network;WebBrowser;Security;
EOF

DEB_OUT="${DIST_DIR}/the-dark-arts_${VERSION}_${ARCH}.deb"
dpkg-deb --build "${DEB_ROOT}" "${DEB_OUT}"

echo "[3/4] Staging portable Linux tarball (and AppImage if appimagetool is installed)..."
TAR_OUT="${DIST_DIR}/TheDarkArts-Linux-x86_64-v${VERSION}.tar.gz"
tar -C "${ROOT_DIR}/target/release" -czf "${TAR_OUT}" "the-dark-arts"

if command -v appimagetool >/dev/null 2>&1; then
  APPDIR="${DIST_DIR}/TheDarkArts.AppDir"
  rm -rf "${APPDIR}"
  mkdir -p "${APPDIR}/usr/bin"
  cp "target/release/the-dark-arts" "${APPDIR}/usr/bin/the-dark-arts"
  cp "${DEB_ROOT}/usr/share/applications/the-dark-arts.desktop" "${APPDIR}/the-dark-arts.desktop"
  printf '#!/bin/sh\nexec "$(dirname "$0")/usr/bin/the-dark-arts" "$@"\n' > "${APPDIR}/AppRun"
  chmod +x "${APPDIR}/AppRun"
  appimagetool "${APPDIR}" "${DIST_DIR}/TheDarkArts-x86_64-v${VERSION}.AppImage"
fi

echo "[4/4] Generating SHA-256 release checksums..."
(cd "${DIST_DIR}" && sha256sum *.deb *.tar.gz 2>/dev/null > SHA256SUMS.txt)
cat "${DIST_DIR}/SHA256SUMS.txt"
