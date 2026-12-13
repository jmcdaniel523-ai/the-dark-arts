# The Dark Arts — Optional Clean OS Live USB Edition

For users who want maximum isolation from Windows/macOS spyware, keyloggers, or screen-monitoring software, The Dark Arts ships an optional **Clean OS Live USB** builder (`build-clean-os-usb.sh`).

## How It Protects You
1. **RAM-Only Amnesic Boot (`toram noswap`):** The entire operating system loads into RAM and never writes swap or temp files to the host hard drive.
2. **Host Disk Isolation:** Any spyware, screen recorder, or telemetry service installed on your normal Windows hard drive never executes.
3. **Tor + Bridges Pre-Wired:** Boots with Tor (`127.0.0.1:9155` `IsolateSOCKSAuth`), `obfs4proxy`, `snowflake-client`, `gnupg`, and `cryptsetup` (LUKS2 encrypted persistent vault) ready out of the box.
4. **Zero Trace on Unplug:** Shut down or unplug the USB stick and RAM clears completely.

## Quick Build (Debian/Ubuntu)
```bash
sudo apt-get update && sudo apt-get install -y live-build squashfs-tools xorriso
cargo build --release
bash packaging/live-usb/build-clean-os-usb.sh ./live-build ./target/release/the-dark-arts
cd ./live-build && sudo lb build
```
Flash the resulting `.iso` to a USB flash drive with Rufus or BalenaEtcher and verify the SHA-256 + Arcane Arts PGP signature (`14B4 9E7F 2B5B D916 08A1 D179 93CC 6A3C 5F74 CEF9`).
