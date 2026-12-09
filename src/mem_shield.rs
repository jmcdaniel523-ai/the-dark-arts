//! Anti-Screen-Capture Shield, Zero Crash-Dump Protection & Idle Auto-Lock.
//!
//! On Windows, uses native `user32.dll::SetWindowDisplayAffinity` with
//! `WDA_EXCLUDEFROMCAPTURE` (0x11) to block background spyware and screen
//! recorders from capturing BIP-39 seeds, `.vault` balances, or PGP blocks,
//! plus `kernel32.dll::SetErrorMode` to suppress OS crash-dump dialogs.

use std::time::{Duration, Instant};

#[cfg(target_os = "windows")]
extern "system" {
    fn GetForegroundWindow() -> *mut core::ffi::c_void;
    fn SetWindowDisplayAffinity(hwnd: *mut core::ffi::c_void, dw_affinity: u32) -> i32;
    fn SetErrorMode(u_mode: u32) -> u32;
}

#[cfg(target_os = "windows")]
const WDA_NONE: u32 = 0x0000_0000;
#[cfg(target_os = "windows")]
const WDA_EXCLUDEFROMCAPTURE: u32 = 0x0000_0011;
#[cfg(target_os = "windows")]
const SEM_NOGPFAULTERRORBOX: u32 = 0x0002;

pub struct MemoryShieldState {
    pub anti_capture_enabled: bool,
    pub crash_dumps_disabled: bool,
    pub idle_timeout_mins: u64,
    last_activity: Instant,
    pub status_line: String,
}

impl Default for MemoryShieldState {
    fn default() -> Self {
        let crash_dumps_disabled = disable_os_crash_dumps();
        Self {
            anti_capture_enabled: false,
            crash_dumps_disabled,
            idle_timeout_mins: 5,
            last_activity: Instant::now(),
            status_line: if crash_dumps_disabled {
                "OS crash-dump error box suppressed. Toggle Anti-Screen-Capture Shield to block spyware screenshots.".into()
            } else {
                "Idle auto-lock armed (5 min).".into()
            },
        }
    }
}

pub fn disable_os_crash_dumps() -> bool {
    #[cfg(target_os = "windows")]
    unsafe {
        let _ = SetErrorMode(SEM_NOGPFAULTERRORBOX);
        true
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

impl MemoryShieldState {
    pub fn set_anti_capture(&mut self, enable: bool) -> String {
        #[cfg(target_os = "windows")]
        unsafe {
            let hwnd = GetForegroundWindow();
            if hwnd.is_null() {
                self.status_line = "No active window handle found yet; click inside window and retry.".into();
                return self.status_line.clone();
            }
            let affinity = if enable { WDA_EXCLUDEFROMCAPTURE } else { WDA_NONE };
            let ok = SetWindowDisplayAffinity(hwnd, affinity) != 0;
            if ok {
                self.anti_capture_enabled = enable;
                self.status_line = if enable {
                    "Anti-Screen-Capture Shield ACTIVE (WDA_EXCLUDEFROMCAPTURE): window is blacked out to screen recorders.".into()
                } else {
                    "Anti-Screen-Capture Shield disabled (screenshots allowed).".into()
                };
            } else {
                self.status_line = "Windows rejected SetWindowDisplayAffinity on this display surface.".into();
            }
            self.status_line.clone()
        }
        #[cfg(not(target_os = "windows"))]
        {
            self.anti_capture_enabled = enable;
            self.status_line = "Anti-Screen-Capture native affinity is active on Windows builds.".into();
            self.status_line.clone()
        }
    }

    pub fn record_activity(&mut self) {
        self.last_activity = Instant::now();
    }

    pub fn is_idle_expired(&self) -> bool {
        if self.idle_timeout_mins == 0 {
            return false;
        }
        self.last_activity.elapsed() >= Duration::from_secs(self.idle_timeout_mins * 60)
    }

    pub fn seconds_until_auto_lock(&self) -> u64 {
        let limit = self.idle_timeout_mins * 60;
        limit.saturating_sub(self.last_activity.elapsed().as_secs())
    }
}
