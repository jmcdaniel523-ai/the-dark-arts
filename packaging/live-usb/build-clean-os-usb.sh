#!/usr/bin/env bash
# The Dark Arts — Optional Clean OS Live USB Builder (Debian Live + Tor + RAM-Only Amnesic Boot)
#
# Builds a reproducible, read-only Linux Live ISO that runs strictly in RAM, isolated from
# host Windows/macOS hard drives and host spyware, with Tor and The Dark Arts pre-installed.
#
# Requirements on Ubuntu/Debian build host:
#   sudo apt-get update && sudo apt-get install -y live-build squashfs-tools xorriso syslinux-utils

set -euo pipefail

BUILD_DIR="${1:-./darkarts-live-usb-build}"
BINARY_PATH="${2:-../../target/release/the-dark-arts}"

echo "=== The Dark Arts Clean OS Live USB Builder ==="
mkdir -p "$BUILD_DIR"
cd "$BUILD_DIR"

lb config \
  --distribution bookworm \
  --architectures amd64 \
  --binary-images iso-hybrid \
  --bootappend-live "boot=live components quiet splash toram noswap" \
  --archive-areas "main contrib non-free-firmware"

mkdir -p config/package-lists config/includes.chroot/usr/local/bin config/includes.chroot/etc/tor

cat <<'EOF' > config/package-lists/darkarts.list.chroot
tor
obfs4proxy
snowflake-client
cryptsetup
gnupg
xorg
openbox
network-manager
firejail
EOF

cat <<'EOF' > config/includes.chroot/etc/tor/torrc
SocksPort 127.0.0.1:9155 IsolateSOCKSAuth
AutomapHostsOnResolve 1
DNSPort 127.0.0.1:9053
EOF

if [ -f "$BINARY_PATH" ]; then
  cp "$BINARY_PATH" config/includes.chroot/usr/local/bin/the-dark-arts
  chmod +x config/includes.chroot/usr/local/bin/the-dark-arts
else
  echo "NOTE: Build Linux release binary first (cargo build --release) and place at $BINARY_PATH"
fi

echo "Run 'sudo lb build' inside $BUILD_DIR on a Debian/Ubuntu host to generate TheDarkArts-CleanOS-Live.iso"
