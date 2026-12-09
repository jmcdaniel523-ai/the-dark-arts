//! Managed Tor / Arti SOCKS5h Engine & Remote-DNS Tunnel.
//!
//! - Auto-detects any running Tor / Arti SOCKS5h proxy (`9155`, `9150`, `9050`).
//! - Can locate and launch a managed `tor` / `tor.exe` child process bound
//!   strictly to `127.0.0.1:9155` with an isolated local DataDirectory, and
//!   kills it cleanly on app exit or Panic Wipe.
//! - Provides `connect_socks5h()` using RFC 1928 `ATYP = 0x03` (domain name) so
//!   DNS lookups NEVER leak to the host ISP — `.onion` and clearnet hostnames
//!   resolve strictly inside the Tor circuit.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub const MANAGED_TOR_PORT: u16 = 9155;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TorDaemonStatus {
    LiveSocks5h { endpoint: String, managed: bool },
    OfflineStandIn { detail: String },
}

impl TorDaemonStatus {
    pub fn is_live(&self) -> bool {
        matches!(self, TorDaemonStatus::LiveSocks5h { .. })
    }

    pub fn active_endpoint(&self) -> Option<&str> {
        match self {
            TorDaemonStatus::LiveSocks5h { endpoint, .. } => Some(endpoint.as_str()),
            TorDaemonStatus::OfflineStandIn { .. } => None,
        }
    }

    pub fn summary(&self) -> String {
        match self {
            TorDaemonStatus::LiveSocks5h { endpoint, managed } => {
                if *managed {
                    format!("Managed Tor daemon live at {endpoint} (SOCKS5h remote DNS)")
                } else {
                    format!("Live Tor / Arti SOCKS5h daemon verified at {endpoint}")
                }
            }
            TorDaemonStatus::OfflineStandIn { detail } => detail.clone(),
        }
    }
}

pub struct ManagedTorProcess {
    child: Option<Child>,
    pub binary_path: Option<PathBuf>,
}

impl Default for ManagedTorProcess {
    fn default() -> Self {
        Self {
            child: None,
            binary_path: locate_tor_binary(),
        }
    }
}

impl ManagedTorProcess {
    pub fn start(&mut self) -> Result<String, String> {
        if self.child.is_some() {
            return Ok(format!("127.0.0.1:{MANAGED_TOR_PORT}"));
        }
        let Some(bin) = locate_tor_binary() else {
            return Err(
                "No tor binary found. Place tor.exe inside a 'tor/' folder beside The Dark Arts (or install Tor Browser / tor on PATH).".into()
            );
        };
        self.binary_path = Some(bin.clone());

        let data_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."))
            .join("tor-data");
        let _ = std::fs::create_dir_all(&data_dir);

        let mut cmd = Command::new(&bin);
        cmd.args([
            "--SocksPort",
            &format!("127.0.0.1:{MANAGED_TOR_PORT}"),
            "--DataDirectory",
            &data_dir.display().to_string(),
            "--ClientOnly",
            "1",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

        #[cfg(target_os = "windows")]
        {
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let child = cmd
            .spawn()
            .map_err(|e| format!("Failed to start managed Tor daemon ({}): {e}", bin.display()))?;
        self.child = Some(child);
        Ok(format!(
            "Started managed Tor daemon from {} on 127.0.0.1:{MANAGED_TOR_PORT}. Wait 5-10 seconds for bootstrap, then click Probe.",
            bin.display()
        ))
    }

    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ManagedTorProcess {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Locate a local `tor` / `tor.exe` binary without hardcoding any personal user paths.
pub fn locate_tor_binary() -> Option<PathBuf> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()));

    let mut candidates = Vec::new();
    if let Some(dir) = exe_dir {
        #[cfg(target_os = "windows")]
        {
            candidates.push(dir.join("tor").join("tor.exe"));
            candidates.push(dir.join("tor.exe"));
        }
        #[cfg(not(target_os = "windows"))]
        {
            candidates.push(dir.join("tor").join("tor"));
            candidates.push(dir.join("tor"));
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(profile) = std::env::var("USERPROFILE") {
            let p = PathBuf::from(profile);
            candidates.push(p.join("Desktop").join("Tor Browser").join("Browser").join("TorBrowser").join("Tor").join("tor.exe"));
            candidates.push(p.join("OneDrive").join("Desktop").join("Tor Browser").join("Browser").join("TorBrowser").join("Tor").join("tor.exe"));
        }
        candidates.push(PathBuf::from(r"C:\Program Files\Tor\tor.exe"));
    }

    #[cfg(target_os = "macos")]
    {
        candidates.push(PathBuf::from("/opt/homebrew/bin/tor"));
        candidates.push(PathBuf::from("/usr/local/bin/tor"));
        candidates.push(PathBuf::from("/Applications/Tor Browser.app/Contents/MacOS/Tor/tor"));
    }

    #[cfg(target_os = "linux")]
    {
        candidates.push(PathBuf::from("/usr/bin/tor"));
        candidates.push(PathBuf::from("/usr/local/bin/tor"));
    }

    candidates.into_iter().find(|p| p.is_file())
}

/// Probe a specific local host:port for a working SOCKS5h Tor proxy.
pub fn probe_socks5_endpoint(addr_str: &str) -> bool {
    let Ok(addr) = addr_str.parse::<SocketAddr>() else {
        return false;
    };
    let timeout = Duration::from_millis(350);
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, timeout) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    if stream.write_all(&[0x05, 0x01, 0x00]).is_err() {
        return false;
    }
    let mut resp = [0u8; 2];
    if stream.read_exact(&mut resp).is_err() {
        return false;
    }
    resp[0] == 0x05 && resp[1] == 0x00
}

/// Open a real RFC 1928 SOCKS5h TCP tunnel using remote domain resolution (`ATYP = 0x03`).
/// Enforces fail-closed loopback-only proxy routing (never dials non-localhost proxies)
/// and optional RFC 1929 Username/Password credentials (`IsolateSOCKSAuth`) so each tab
/// and each `.vault` blockchain sync gets its own isolated Tor circuit.
pub fn connect_socks5h(proxy_endpoint: &str, target_host: &str, target_port: u16) -> Result<TcpStream, String> {
    connect_socks5h_isolated(proxy_endpoint, target_host, target_port, None)
}

pub fn connect_socks5h_isolated(
    proxy_endpoint: &str,
    target_host: &str,
    target_port: u16,
    isolation_token: Option<&str>,
) -> Result<TcpStream, String> {
    let addr: SocketAddr = proxy_endpoint
        .parse()
        .map_err(|_| format!("Invalid SOCKS5 proxy address: {proxy_endpoint}"))?;
    if !addr.ip().is_loopback() {
        return Err("FAIL-CLOSED KILL-SWITCH: Refusing non-loopback proxy address.".into());
    }
    let host_bytes = target_host.as_bytes();
    if host_bytes.is_empty() || host_bytes.len() > 255 {
        return Err("Target hostname length invalid for SOCKS5h.".into());
    }

    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(6))
        .map_err(|e| format!("FAIL-CLOSED: Tor SOCKS5h proxy {proxy_endpoint} unreachable ({e}). Zero clearnet fallback."))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    // 1. Greeting: offer RFC 1929 Username/Password (0x02) when isolation_token is set
    //    so Tor's IsolateSOCKSAuth assigns a dedicated circuit per tab / wallet sync.
    if let Some(token) = isolation_token {
        stream
            .write_all(&[0x05, 0x02, 0x02, 0x00])
            .map_err(|e| format!("SOCKS5 greeting write failed: {e}"))?;
        let mut greet = [0u8; 2];
        stream
            .read_exact(&mut greet)
            .map_err(|e| format!("SOCKS5 greeting read failed: {e}"))?;
        if greet[0] != 0x05 || (greet[1] != 0x02 && greet[1] != 0x00) {
            return Err("Tor SOCKS5 proxy rejected isolated auth handshake.".into());
        }
        if greet[1] == 0x02 {
            let user = token.as_bytes();
            let ulen = user.len().min(64);
            let mut auth = Vec::with_capacity(3 + ulen * 2);
            auth.push(0x01); // RFC 1929 subnegotiation version
            auth.push(ulen as u8);
            auth.extend_from_slice(&user[..ulen]);
            auth.push(ulen as u8);
            auth.extend_from_slice(&user[..ulen]);
            stream
                .write_all(&auth)
                .map_err(|e| format!("SOCKS5 IsolateSOCKSAuth write failed: {e}"))?;
            let mut aresp = [0u8; 2];
            stream
                .read_exact(&mut aresp)
                .map_err(|e| format!("SOCKS5 IsolateSOCKSAuth read failed: {e}"))?;
            if aresp[1] != 0x00 {
                return Err("Tor proxy rejected IsolateSOCKSAuth credential.".into());
            }
        }
    } else {
        stream
            .write_all(&[0x05, 0x01, 0x00])
            .map_err(|e| format!("SOCKS5 greeting write failed: {e}"))?;
        let mut greet = [0u8; 2];
        stream
            .read_exact(&mut greet)
            .map_err(|e| format!("SOCKS5 greeting read failed: {e}"))?;
        if greet != [0x05, 0x00] {
            return Err("Tor SOCKS5 proxy rejected no-auth handshake.".into());
        }
    }

    // 2. CONNECT request with ATYP=0x03 (remote DNS inside Tor!)
    let mut req = Vec::with_capacity(7 + host_bytes.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&target_port.to_be_bytes());
    stream
        .write_all(&req)
        .map_err(|e| format!("SOCKS5 CONNECT write failed: {e}"))?;

    // 3. Parse reply
    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .map_err(|e| format!("SOCKS5 CONNECT reply failed: {e}"))?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(format!(
            "Tor circuit could not reach {target_host}:{target_port} (SOCKS5 reply code 0x{:02x}).",
            hdr[1]
        ));
    }

    // Drain bound address bytes per RFC 1928
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            let _ = stream.read_exact(&mut skip);
        }
        0x03 => {
            let mut len = [0u8; 1];
            let _ = stream.read_exact(&mut len);
            let mut skip = vec![0u8; len[0] as usize + 2];
            let _ = stream.read_exact(&mut skip);
        }
        0x04 => {
            let mut skip = [0u8; 18];
            let _ = stream.read_exact(&mut skip);
        }
        _ => {}
    }

    Ok(stream)
}

/// Auto-detect managed Tor (9155), Tor Browser (9150), standalone Tor/Arti (9050), or custom port.
pub fn detect_local_tor(custom_port: u16) -> TorDaemonStatus {
    let managed_ep = format!("127.0.0.1:{MANAGED_TOR_PORT}");
    if probe_socks5_endpoint(&managed_ep) {
        return TorDaemonStatus::LiveSocks5h {
            endpoint: managed_ep,
            managed: true,
        };
    }

    let candidates = [
        format!("127.0.0.1:{custom_port}"),
        "127.0.0.1:9150".to_string(),
        "127.0.0.1:9050".to_string(),
    ];
    for ep in candidates {
        if probe_socks5_endpoint(&ep) {
            return TorDaemonStatus::LiveSocks5h {
                endpoint: ep,
                managed: false,
            };
        }
    }

    TorDaemonStatus::OfflineStandIn {
        detail: "No live Tor/Arti SOCKS5h daemon detected on 9155, 9150, or 9050. Click 'Start Managed Tor' or start Tor Browser.".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kill_switch_rejects_non_loopback_proxy() {
        let res = connect_socks5h_isolated("8.8.8.8:9050", "example.onion", 80, Some("tab-1"));
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("FAIL-CLOSED KILL-SWITCH"));
    }
}
