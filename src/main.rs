//! The Dark Arts — a private browser shell.
//!
//! Rebuilds the safety and security behaviour of the reference program: four
//! security levels with their real rules, the hardening baseline, per-site
//! circuit isolation, and handling of `.onion` addresses.
//!
//! It does not ship or start any anonymity daemon, so it never joins a real
//! network. Everything it shows about routes is generated locally and labelled
//! as a stand-in.

mod advanced_config;
mod airgap;
mod app;
#[allow(dead_code)]
mod btc_tx;
mod chain_rpc;
mod clipboard_guard;
mod encrypted_drive;
mod gpg_vault;
mod hw_signer;
mod integrity;
#[allow(dead_code)]
mod launcher;
#[allow(dead_code)]
mod levels;
#[allow(dead_code)]
mod license;
mod live_browser;
mod mem_shield;
#[allow(dead_code)]
mod onion;
mod p2p_messenger;
mod personas;
mod phishing_shield;
#[allow(dead_code)]
mod prefs;
#[allow(dead_code)]
mod pro_features;
mod quarantine;
mod safety_scan;
#[allow(dead_code)]
mod sheet;
mod swap_desk;
mod theme;
mod walkthrough;
mod tor_engine;
mod tor_search;
mod vault;
mod wallet_hd;

use std::path::PathBuf;

fn usage() -> &'static str {
    "VeilGate — The Dark Arts

Usage: the-dark-arts [--airgapped] [--screenshot <file.png>]

  --airgapped               Launch strictly in offline Air-Gapped Signer mode
                            (disables all outbound networking and opens QR PSBT Signer).
  --screenshot <file.png>   Draw about 120 frames with the window un-focused,
                            write a PNG of the window to <file.png>, then exit.
  -h, --help                Show this message."
}

fn main() -> eframe::Result<()> {
    let mut screenshot: Option<PathBuf> = None;
    let mut airgapped = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--airgapped" => airgapped = true,
            "--screenshot" => match args.next() {
                Some(path) => screenshot = Some(PathBuf::from(path)),
                None => {
                    eprintln!("error: --screenshot needs a file path\n\n{}", usage());
                    std::process::exit(2);
                }
            },
            "-h" | "--help" => {
                println!("{}", usage());
                return Ok(());
            }
            other => {
                eprintln!("error: unknown argument {other:?}\n\n{}", usage());
                std::process::exit(2);
            }
        }
    }

    let sheet = sheet::load();
    let width = sheet.number("rebuild", "window width", 1380.0) as f32;
    let height = sheet.number("rebuild", "window height", 880.0) as f32;

    let window_title = if airgapped {
        "Mythril Wallet [AIR-GAPPED SIGNER] — The Dark Arts"
    } else {
        "VeilGate & Mythril Wallet — The Dark Arts"
    };

    let mut viewport = egui::ViewportBuilder::default()
        .with_title(window_title)
        .with_inner_size([width, height])
        .with_min_inner_size([900.0, 600.0])
        .with_visible(true);

    if screenshot.is_some() {
        // Open without stealing focus, and stay behind other windows so the
        // picture can be taken without disturbing whoever is working.
        viewport = viewport.with_active(false);
        #[cfg(target_os = "windows")]
        {
            viewport = viewport.with_window_level(egui::WindowLevel::AlwaysOnBottom);
        }
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        window_title,
        options,
        Box::new(move |cc| Ok(Box::new(app::DarkArts::new(cc, screenshot, airgapped)))),
    )
}
