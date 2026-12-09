//! Real Windows OS Computer Safety Verification Scanner.
//!
//! Runs read-only host privacy checks without elevation and without flashing
//! console windows. Unparseable or localized outputs report `Unknown` rather
//! than a false `Pass`.

use std::process::Command;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CheckStatus {
    Pass,
    Warn,
    Unknown,
    NotApplicable,
}

impl CheckStatus {
    pub fn label(self) -> &'static str {
        match self {
            CheckStatus::Pass => "VERIFIED",
            CheckStatus::Warn => "ACTION NEEDED",
            CheckStatus::Unknown => "UNVERIFIED",
            CheckStatus::NotApplicable => "N/A",
        }
    }
}

#[derive(Clone, Debug)]
pub struct SafetyCheck {
    pub id: &'static str,
    pub title: &'static str,
    pub status: CheckStatus,
    pub detail: String,
    pub tracking_risk: &'static str,
    pub fix_label: &'static str,
    pub can_auto_fix: bool,
}

#[derive(Clone, Debug)]
pub struct ScanReport {
    pub checks: Vec<SafetyCheck>,
    pub score_percent: u8,
    pub passed: usize,
    pub warnings: usize,
}

impl ScanReport {
    pub fn compute(checks: Vec<SafetyCheck>) -> Self {
        let mut scorable = 0usize;
        let mut passed = 0usize;
        let mut warnings = 0usize;
        for c in &checks {
            match c.status {
                CheckStatus::Pass => {
                    scorable += 1;
                    passed += 1;
                }
                CheckStatus::Warn => {
                    scorable += 1;
                    warnings += 1;
                }
                CheckStatus::Unknown => {
                    scorable += 1;
                }
                CheckStatus::NotApplicable => {}
            }
        }
        let score_percent = if scorable == 0 {
            100
        } else {
            ((passed * 100) / scorable) as u8
        };
        Self {
            checks,
            score_percent,
            passed,
            warnings,
        }
    }
}

fn run_hidden(program: &str, args: &[&str]) -> Option<String> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    #[cfg(target_os = "windows")]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let out = cmd.output().ok()?;
    let mut combined = String::from_utf8_lossy(&out.stdout).to_string();
    if combined.trim().is_empty() {
        combined = String::from_utf8_lossy(&out.stderr).to_string();
    }
    Some(combined)
}

fn parse_reg_dword(output: &str, value_name: &str) -> Option<u32> {
    for line in output.lines() {
        if line.to_ascii_lowercase().contains(&value_name.to_ascii_lowercase()) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if let Some(last) = parts.last() {
                if let Some(hex) = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X")) {
                    if let Ok(v) = u32::from_str_radix(hex, 16) {
                        return Some(v);
                    }
                } else if let Ok(v) = last.parse::<u32>() {
                    return Some(v);
                }
            }
        }
    }
    None
}

pub fn run_full_scan() -> ScanReport {
    #[cfg(target_os = "windows")]
    {
        let checks = vec![
            check_advertising_id(),
            check_telemetry(),
            check_firewall(),
            check_dns_encryption(),
            check_bluetooth(),
            check_wifi_mac_randomization(),
        ];
        ScanReport::compute(checks)
    }

    #[cfg(target_os = "macos")]
    {
        let checks = vec![
            check_macos_ad_tracking(),
            check_macos_firewall(),
            check_macos_dns(),
            check_macos_bluetooth(),
            check_macos_sip(),
        ];
        ScanReport::compute(checks)
    }

    #[cfg(target_os = "linux")]
    {
        let checks = vec![
            check_linux_firewall(),
            check_linux_dns(),
            check_linux_bluetooth(),
            check_linux_mac_randomization(),
            check_ubuntu_telemetry(),
        ];
        ScanReport::compute(checks)
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        ScanReport::compute(vec![SafetyCheck {
            id: "platform",
            title: "Host OS Privacy Audit",
            status: CheckStatus::Unknown,
            detail: "Native OS privacy checks are currently implemented for Windows, macOS, Linux, and Ubuntu.".into(),
            tracking_risk: "Verify OS telemetry, DNS, and firewall settings manually.",
            fix_label: "Manual Check",
            can_auto_fix: false,
        }])
    }
}

#[cfg(target_os = "macos")]
fn check_macos_ad_tracking() -> SafetyCheck {
    let out = run_hidden("defaults", &["read", "com.apple.AdLib", "allowApplePersonalizedAdvertising"]).unwrap_or_default();
    let (status, detail) = match out.trim() {
        "0" => (CheckStatus::Pass, "macOS Personalized Advertising is disabled (0).".into()),
        "1" => (CheckStatus::Warn, "macOS Personalized Advertising is enabled (1).".into()),
        _ => (CheckStatus::Warn, "macOS Personalized Advertising preference is unset or default.".into()),
    };
    SafetyCheck {
        id: "mac_ad",
        title: "macOS Personalized Advertising",
        status,
        detail,
        tracking_risk: "OS advertising identifiers correlate app usage across Apple services.",
        fix_label: "Disable Ad Tracking",
        can_auto_fix: true,
    }
}

#[cfg(target_os = "macos")]
fn check_macos_firewall() -> SafetyCheck {
    let out = run_hidden("/usr/libexec/ApplicationFirewall/socketfilterfw", &["--getglobalstate"]).unwrap_or_default();
    let lower = out.to_ascii_lowercase();
    let (status, detail) = if lower.contains("enabled") {
        (CheckStatus::Pass, "macOS Application Firewall is enabled.".into())
    } else if lower.contains("disabled") {
        (CheckStatus::Warn, "macOS Application Firewall is disabled.".into())
    } else {
        (CheckStatus::Unknown, "Could not parse macOS Application Firewall state.".into())
    };
    SafetyCheck {
        id: "mac_fw",
        title: "macOS Application Firewall",
        status,
        detail,
        tracking_risk: "Disabled host firewalls allow local network scans to probe open macOS services.",
        fix_label: "Open Firewall Settings",
        can_auto_fix: false,
    }
}

#[cfg(target_os = "macos")]
fn check_macos_dns() -> SafetyCheck {
    let out = run_hidden("scutil", &["--dns"]).unwrap_or_default();
    let has_resolvers = out.contains("nameserver[");
    let (status, detail) = if has_resolvers {
        (
            CheckStatus::Warn,
            "Host uses system DNS resolvers; verify encrypted DNS profile is installed. Browser DNS stays isolated over Tor.".into(),
        )
    } else {
        (CheckStatus::Unknown, "Could not enumerate active macOS DNS resolvers.".into())
    };
    SafetyCheck {
        id: "mac_dns",
        title: "macOS System DNS Posture",
        status,
        detail,
        tracking_risk: "Plaintext host DNS lets local routers or ISPs log background app lookups.",
        fix_label: "Open Network Settings",
        can_auto_fix: false,
    }
}

#[cfg(target_os = "macos")]
fn check_macos_bluetooth() -> SafetyCheck {
    let out = run_hidden("defaults", &["read", "/Library/Preferences/com.apple.Bluetooth", "ControllerPowerState"]).unwrap_or_default();
    let (status, detail) = match out.trim() {
        "0" => (CheckStatus::Pass, "macOS Bluetooth controller is powered off.".into()),
        "1" => (CheckStatus::Warn, "macOS Bluetooth radio is powered on; disable when unused.".into()),
        _ => (CheckStatus::Unknown, "Could not read macOS Bluetooth power state.".into()),
    };
    SafetyCheck {
        id: "mac_bt",
        title: "macOS Bluetooth Radio",
        status,
        detail,
        tracking_risk: "Active Bluetooth radios broadcast hardware beacons to nearby scanners.",
        fix_label: "Open Bluetooth Settings",
        can_auto_fix: false,
    }
}

#[cfg(target_os = "macos")]
fn check_macos_sip() -> SafetyCheck {
    let out = run_hidden("csrutil", &["status"]).unwrap_or_default();
    let lower = out.to_ascii_lowercase();
    let (status, detail) = if lower.contains("enabled") {
        (CheckStatus::Pass, "macOS System Integrity Protection (SIP) is enabled.".into())
    } else if lower.contains("disabled") {
        (CheckStatus::Warn, "macOS System Integrity Protection (SIP) is disabled.".into())
    } else {
        (CheckStatus::Unknown, "Could not verify macOS SIP state.".into())
    };
    SafetyCheck {
        id: "mac_sip",
        title: "System Integrity Protection (SIP)",
        status,
        detail,
        tracking_risk: "Disabled SIP weakens kernel protection against rootkits and keyloggers.",
        fix_label: "SIP Recovery Guide",
        can_auto_fix: false,
    }
}

#[cfg(target_os = "linux")]
fn check_linux_firewall() -> SafetyCheck {
    let ufw = run_hidden("ufw", &["status"]).unwrap_or_default().to_ascii_lowercase();
    let (status, detail) = if ufw.contains("status: active") {
        (CheckStatus::Pass, "UFW firewall is active on this Linux/Ubuntu host.".into())
    } else if ufw.contains("status: inactive") {
        (CheckStatus::Warn, "UFW firewall is inactive. Run 'sudo ufw enable' to block unsolicited inbound probes.".into())
    } else {
        (CheckStatus::Unknown, "Firewall status requires root or nftables/firewalld check.".into())
    };
    SafetyCheck {
        id: "lin_fw",
        title: "Linux / Ubuntu Firewall (UFW)",
        status,
        detail,
        tracking_risk: "Without an active host firewall, local network devices can scan open ports.",
        fix_label: "Firewall Guidance",
        can_auto_fix: false,
    }
}

#[cfg(target_os = "linux")]
fn check_linux_dns() -> SafetyCheck {
    let out = run_hidden("resolvectl", &["status"]).unwrap_or_default().to_ascii_lowercase();
    let (status, detail) = if out.contains("dnsovertls: yes") || out.contains("dns-over-tls") {
        (CheckStatus::Pass, "systemd-resolved DNS-over-TLS is enabled.".into())
    } else if !out.trim().is_empty() {
        (
            CheckStatus::Warn,
            "Host DNS-over-TLS is not enforced in systemd-resolved. Browser DNS stays isolated over Tor SOCKS5h.".into(),
        )
    } else {
        (CheckStatus::Unknown, "Could not inspect systemd-resolved DNS encryption status.".into())
    };
    SafetyCheck {
        id: "lin_dns",
        title: "Linux / Ubuntu Encrypted DNS",
        status,
        detail,
        tracking_risk: "Unencrypted host DNS exposes background domain lookups to your ISP.",
        fix_label: "DNS-over-TLS Guide",
        can_auto_fix: false,
    }
}

#[cfg(target_os = "linux")]
fn check_linux_bluetooth() -> SafetyCheck {
    let out = run_hidden("rfkill", &["list", "bluetooth"]).unwrap_or_default().to_ascii_lowercase();
    let (status, detail) = if out.trim().is_empty() {
        (CheckStatus::NotApplicable, "No Bluetooth radio detected by rfkill.".into())
    } else if out.contains("soft blocked: yes") || out.contains("hard blocked: yes") {
        (CheckStatus::Pass, "Bluetooth radio is blocked via rfkill.".into())
    } else {
        (CheckStatus::Warn, "Bluetooth radio is unblocked and active.".into())
    };
    SafetyCheck {
        id: "lin_bt",
        title: "Bluetooth Radio (rfkill)",
        status,
        detail,
        tracking_risk: "Unblocked Bluetooth radios advertise device identifiers to nearby listeners.",
        fix_label: "Block Bluetooth",
        can_auto_fix: true,
    }
}

#[cfg(target_os = "linux")]
fn check_linux_mac_randomization() -> SafetyCheck {
    let nm = std::fs::read_to_string("/etc/NetworkManager/NetworkManager.conf").unwrap_or_default();
    let (status, detail) = if nm.contains("wifi.scan-rand-mac-address=yes") || nm.contains("cloned-mac-address=random") {
        (CheckStatus::Pass, "NetworkManager Wi-Fi MAC randomization is configured.".into())
    } else {
        (CheckStatus::Warn, "Wi-Fi MAC randomization not found in /etc/NetworkManager/NetworkManager.conf.".into())
    };
    SafetyCheck {
        id: "lin_mac",
        title: "Wi-Fi MAC Randomization (NetworkManager)",
        status,
        detail,
        tracking_risk: "Permanent Wi-Fi MAC addresses allow physical tracking across access points.",
        fix_label: "MAC Randomization Guide",
        can_auto_fix: false,
    }
}

#[cfg(target_os = "linux")]
fn check_ubuntu_telemetry() -> SafetyCheck {
    let whoopsie = run_hidden("systemctl", &["is-active", "whoopsie"]).unwrap_or_default();
    let (status, detail) = if whoopsie.trim() == "active" {
        (CheckStatus::Warn, "Ubuntu crash reporting daemon (whoopsie) is active.".into())
    } else {
        (CheckStatus::Pass, "Ubuntu crash/telemetry daemon (whoopsie) is inactive or not installed.".into())
    };
    SafetyCheck {
        id: "lin_telemetry",
        title: "Ubuntu Telemetry & Crash Reporting",
        status,
        detail,
        tracking_risk: "Crash reporters upload hardware and package metadata to external servers.",
        fix_label: "Telemetry Guide",
        can_auto_fix: false,
    }
}

#[cfg(target_os = "windows")]
fn check_advertising_id() -> SafetyCheck {
    let out = run_hidden(
        "reg",
        &[
            "query",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
            "/v",
            "Enabled",
        ],
    );
    let (status, detail) = match out.as_deref().and_then(|s| parse_reg_dword(s, "Enabled")) {
        Some(0) => (
            CheckStatus::Pass,
            "Windows Advertising ID is disabled (Enabled = 0x0).".into(),
        ),
        Some(v) => (
            CheckStatus::Warn,
            format!("Windows Advertising ID is active (Enabled = 0x{v:x})."),
        ),
        None => (
            CheckStatus::Warn,
            "Advertising ID registry flag is missing or enabled by default.".into(),
        ),
    };

    SafetyCheck {
        id: "ad_id",
        title: "Windows Advertising ID",
        status,
        detail,
        tracking_risk: "Apps can correlate your activity across software using a persistent OS advertising identifier.",
        fix_label: "Disable Ad ID Now",
        can_auto_fix: true,
    }
}

#[cfg(target_os = "windows")]
fn check_telemetry() -> SafetyCheck {
    let primary = run_hidden(
        "reg",
        &[
            "query",
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection",
            "/v",
            "AllowTelemetry",
        ],
    );
    let fallback = run_hidden(
        "reg",
        &[
            "query",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection",
            "/v",
            "AllowTelemetry",
        ],
    );
    let val = primary
        .as_deref()
        .and_then(|s| parse_reg_dword(s, "AllowTelemetry"))
        .or_else(|| {
            fallback
                .as_deref()
                .and_then(|s| parse_reg_dword(s, "AllowTelemetry"))
        });

    let (status, detail) = match val {
        Some(0) => (
            CheckStatus::Pass,
            "Diagnostic telemetry is set to Security/Off (0x0).".into(),
        ),
        Some(1) => (
            CheckStatus::Pass,
            "Diagnostic telemetry is restricted to Required only (0x1).".into(),
        ),
        Some(v) => (
            CheckStatus::Warn,
            format!("Optional diagnostic telemetry is enabled (AllowTelemetry = 0x{v:x})."),
        ),
        None => (
            CheckStatus::Warn,
            "AllowTelemetry policy value is unset; optional diagnostic reporting may be active."
                .into(),
        ),
    };

    SafetyCheck {
        id: "telemetry",
        title: "OS Diagnostic Telemetry",
        status,
        detail,
        tracking_risk: "Optional diagnostic data logs app launch times and usage telemetry tied to your device.",
        fix_label: "Open Privacy Settings",
        can_auto_fix: false,
    }
}

#[cfg(target_os = "windows")]
fn check_firewall() -> SafetyCheck {
    let out = run_hidden(
        "powershell",
        &[
            "-NoProfile",
            "-Command",
            "Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json -Compress",
        ],
    );

    let (status, detail) = match out.as_deref().and_then(|s| serde_json::from_str::<serde_json::Value>(s.trim()).ok()) {
        Some(serde_json::Value::Array(items)) if !items.is_empty() => {
            let mut disabled = Vec::new();
            for item in &items {
                let name = item.get("Name").and_then(|v| v.as_str()).unwrap_or("Unknown");
                let enabled = match item.get("Enabled") {
                    Some(serde_json::Value::Bool(b)) => *b,
                    Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or(0) == 1,
                    _ => false,
                };
                if !enabled {
                    disabled.push(name.to_string());
                }
            }
            if disabled.is_empty() {
                (
                    CheckStatus::Pass,
                    "Domain, Private, and Public Defender Firewall profiles are all enabled.".into(),
                )
            } else {
                (
                    CheckStatus::Warn,
                    format!("Firewall profile disabled: {}.", disabled.join(", ")),
                )
            }
        }
        _ => (
            CheckStatus::Unknown,
            "Could not parse Windows Firewall profile status cleanly.".into(),
        ),
    };

    SafetyCheck {
        id: "firewall",
        title: "Windows Defender Firewall",
        status,
        detail,
        tracking_risk: "A disabled firewall lets local network scanners probe open ports and identify your machine.",
        fix_label: "Open Firewall Settings",
        can_auto_fix: false,
    }
}

#[cfg(target_os = "windows")]
fn check_dns_encryption() -> SafetyCheck {
    let dns_out = run_hidden(
        "powershell",
        &[
            "-NoProfile",
            "-Command",
            "Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses.Count -gt 0 } | Select-Object InterfaceAlias,ServerAddresses | ConvertTo-Json -Compress",
        ],
    );
    let doh_out = run_hidden("netsh", &["dns", "show", "encryption"]).unwrap_or_default();

    let mut servers = Vec::new();
    if let Some(raw) = dns_out.as_deref() {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw.trim()) {
            let push_item = |item: &serde_json::Value, list: &mut Vec<String>| {
                if let Some(arr) = item.get("ServerAddresses").and_then(|v| v.as_array()) {
                    for s in arr {
                        if let Some(ip) = s.as_str() {
                            if !list.contains(&ip.to_string()) {
                                list.push(ip.to_string());
                            }
                        }
                    }
                }
            };
            match val {
                serde_json::Value::Array(arr) => {
                    for item in &arr {
                        push_item(item, &mut servers);
                    }
                }
                serde_json::Value::Object(_) => push_item(&val, &mut servers),
                _ => {}
            }
        }
    }

    let (status, detail) = if servers.is_empty() {
        (
            CheckStatus::Unknown,
            "No active IPv4 DNS resolvers detected; browser forces remote Tor SOCKS5h DNS.".into(),
        )
    } else {
        let plain: Vec<String> = servers
            .iter()
            .filter(|ip| !doh_out.contains(ip.as_str()))
            .cloned()
            .collect();
        if plain.is_empty() {
            (
                CheckStatus::Pass,
                format!("Active DNS servers ({}) match Windows DoH encryption templates.", servers.join(", ")),
            )
        } else {
            (
                CheckStatus::Warn,
                format!(
                    "Host DNS ({}) has no OS DoH template (plaintext port 53). The Dark Arts still isolates browser DNS over Tor.",
                    plain.join(", ")
                ),
            )
        }
    };

    SafetyCheck {
        id: "dns",
        title: "Host DNS Encryption (DoH)",
        status,
        detail,
        tracking_risk: "Unencrypted host DNS lets your ISP or local router log domains queried by background apps.",
        fix_label: "Open Network DNS",
        can_auto_fix: false,
    }
}

#[cfg(target_os = "windows")]
fn check_bluetooth() -> SafetyCheck {
    let svc = run_hidden("sc", &["query", "bthserv"]).unwrap_or_default();
    let lower = svc.to_ascii_lowercase();
    let (status, detail) = if lower.contains("stopped") || lower.contains("1060") {
        (
            CheckStatus::Pass,
            "Bluetooth support service (bthserv) is stopped or absent.".into(),
        )
    } else if lower.contains("running") {
        (
            CheckStatus::Warn,
            "Bluetooth service is running. Turn off Bluetooth when unused to prevent nearby radio tracking.".into(),
        )
    } else {
        (
            CheckStatus::Unknown,
            "Could not verify Bluetooth service state from this locale.".into(),
        )
    };

    SafetyCheck {
        id: "bluetooth",
        title: "Bluetooth Radio & Discovery",
        status,
        detail,
        tracking_risk: "Active Bluetooth radios broadcast hardware identifiers to nearby scanners.",
        fix_label: "Open Bluetooth Settings",
        can_auto_fix: false,
    }
}

#[cfg(target_os = "windows")]
fn check_wifi_mac_randomization() -> SafetyCheck {
    let out = run_hidden("netsh", &["wlan", "show", "randomization"]).unwrap_or_default();
    let lower = out.to_ascii_lowercase();
    let (status, detail) = if lower.contains("no wireless interface") || lower.contains("not running") {
        (
            CheckStatus::NotApplicable,
            "No active Wi-Fi interface detected (wired connection in use).".into(),
        )
    } else if lower.contains("enabled on interface") {
        (
            CheckStatus::Pass,
            "Wi-Fi random hardware addresses are enabled.".into(),
        )
    } else if lower.contains("disabled on interface") {
        (
            CheckStatus::Warn,
            "Wi-Fi MAC randomization is disabled; your network card exposes its permanent hardware MAC.".into(),
        )
    } else {
        (
            CheckStatus::Unknown,
            "Wi-Fi randomization status could not be parsed cleanly.".into(),
        )
    };

    SafetyCheck {
        id: "wifi_mac",
        title: "Wi-Fi Random Hardware Address",
        status,
        detail,
        tracking_risk: "Static Wi-Fi MAC addresses let public hotspots and routers track your physical movements.",
        fix_label: "Open Wi-Fi Settings",
        can_auto_fix: false,
    }
}

/// Apply a safe non-admin remediation or open the relevant Windows privacy settings panel.
pub fn apply_remediation(check_id: &str) -> String {
    #[cfg(target_os = "windows")]
    {
        match check_id {
            "ad_id" => {
                let res = run_hidden(
                    "reg",
                    &[
                        "add",
                        r"HKCU\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
                        "/v",
                        "Enabled",
                        "/t",
                        "REG_DWORD",
                        "/d",
                        "0",
                        "/f",
                    ],
                );
                if res.is_some() {
                    "Disabled Windows Advertising ID (HKCU Enabled = 0). Re-run scan to confirm."
                        .into()
                } else {
                    "Could not update Advertising ID registry value.".into()
                }
            }
            "telemetry" => {
                let _ = run_hidden("cmd", &["/C", "start", "ms-settings:privacy-feedback"]);
                "Opened Windows Diagnostics & Feedback settings.".into()
            }
            "firewall" => {
                let _ = run_hidden("cmd", &["/C", "start", "windowsdefender://network"]);
                "Opened Windows Defender Firewall settings.".into()
            }
            "dns" => {
                let _ = run_hidden("cmd", &["/C", "start", "ms-settings:network"]);
                "Opened Windows Network settings to enable DNS over HTTPS.".into()
            }
            "bluetooth" => {
                let _ = run_hidden("cmd", &["/C", "start", "ms-settings:bluetooth"]);
                "Opened Windows Bluetooth settings.".into()
            }
            "wifi_mac" => {
                let _ = run_hidden("cmd", &["/C", "start", "ms-settings:network-wifi"]);
                "Opened Windows Wi-Fi settings to enable Random Hardware Addresses.".into()
            }
            _ => "No automated action configured for this item.".into(),
        }
    }

    #[cfg(target_os = "macos")]
    {
        match check_id {
            "mac_ad" => {
                let _ = run_hidden("defaults", &["write", "com.apple.AdLib", "allowApplePersonalizedAdvertising", "-bool", "false"]);
                "Disabled macOS Personalized Advertising. Re-run scan to confirm.".into()
            }
            "mac_fw" => {
                let _ = run_hidden("open", &["x-apple.systempreferences:com.apple.preference.security?Firewall"]);
                "Opened macOS Firewall settings.".into()
            }
            "mac_dns" => {
                let _ = run_hidden("open", &["x-apple.systempreferences:com.apple.Network-Settings.extension"]);
                "Opened macOS Network settings.".into()
            }
            "mac_bt" => {
                let _ = run_hidden("open", &["x-apple.systempreferences:com.apple.BluetoothSettings"]);
                "Opened macOS Bluetooth settings.".into()
            }
            _ => "Review macOS System Settings for this check.".into(),
        }
    }

    #[cfg(target_os = "linux")]
    {
        match check_id {
            "lin_bt" => {
                let _ = run_hidden("rfkill", &["block", "bluetooth"]);
                "Issued rfkill block bluetooth. Re-run scan to confirm.".into()
            }
            "lin_fw" => "Run: sudo ufw enable && sudo ufw default deny incoming".into(),
            "lin_dns" => "Configure DNSOverTLS=yes in /etc/systemd/resolved.conf and restart systemd-resolved.".into(),
            "lin_mac" => "Add wifi.scan-rand-mac-address=yes to /etc/NetworkManager/conf.d/privacy.conf.".into(),
            "lin_telemetry" => "Run: sudo systemctl disable --now whoopsie".into(),
            _ => "Review system privacy settings for this check.".into(),
        }
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        let _ = check_id;
        "Remediation shortcuts are available on Windows, macOS, Linux, and Ubuntu.".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_registry_dword_handles_hex_and_decimal() {
        let sample = "    Enabled    REG_DWORD    0x0\n";
        assert_eq!(parse_reg_dword(sample, "Enabled"), Some(0));
        let sample_one = "    AllowTelemetry    REG_DWORD    0x1\n";
        assert_eq!(parse_reg_dword(sample_one, "AllowTelemetry"), Some(1));
        assert_eq!(parse_reg_dword("unrelated output", "Enabled"), None);
    }

    #[test]
    fn scan_score_excludes_not_applicable() {
        let checks = vec![
            SafetyCheck {
                id: "a",
                title: "A",
                status: CheckStatus::Pass,
                detail: String::new(),
                tracking_risk: "",
                fix_label: "",
                can_auto_fix: false,
            },
            SafetyCheck {
                id: "b",
                title: "B",
                status: CheckStatus::NotApplicable,
                detail: String::new(),
                tracking_risk: "",
                fix_label: "",
                can_auto_fix: false,
            },
        ];
        let report = ScanReport::compute(checks);
        assert_eq!(report.score_percent, 100);
        assert_eq!(report.passed, 1);
        assert_eq!(report.warnings, 0);
    }
}
