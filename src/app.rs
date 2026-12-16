//! The Dark Arts — Arcane Studios Onion Browser, Wallet & Privacy Suite.
//!
//! Integrates all 9 security, browsing, and cryptographic modules:
//! 1. Local Tor / Arti SOCKS5h Engine Probe & Circuit Isolation
//! 2. Real BIP-39 & HD Cryptographic Wallet Derivation inside `.vault`
//! 3. Hardware Wallet & Air-Gapped BIP-174 PSBT Signing Bridge
//! 4. Non-Custodial Swap Desk & BTC <-> XMR Atomic Swap Engine
//! 5. Real-Time Phishing & `.onion` v3 SHA3-256 Impersonation Shield
//! 6. Clipboard Hijack Guard & 30-Second Auto-Clear Timer
//! 7. Panic Key (`Ctrl+Shift+Backspace`) & Dual-Slot Plausible Deniability Decoy `.vault`
//! 8. Reproducible Build & Live SHA-256 Binary Signature Verifier
//! 9. Built-In GPG / OpenPGP-Style Ed25519 + X25519 Key Vault inside `.vault`

use std::collections::HashMap;
use std::path::PathBuf;

use eframe::egui::{self, Color32, CornerRadius, RichText, Stroke};

use crate::airgap::{self, AirGapUiState, ReassemblyStatus};
use crate::chain_rpc;
use crate::clipboard_guard::ClipboardGuard;
use crate::encrypted_drive::{EncryptedDriveState, InstallMode};
use crate::gpg_vault::{self, GpgContact, GpgIdentity};
use crate::hw_signer::{self, HardwareSignerState};
use crate::integrity::{self, IntegrityReport};
use crate::launcher;
use crate::levels::Level;
use crate::live_browser::{self, LivePage};
use crate::mem_shield::MemoryShieldState;
use crate::onion::{Address, Circuit, SavedKey, Stage};
use crate::personas::{self, BurnablePersona};
use crate::phishing_shield::{self, PinnedOnion, ShieldVerdict};
use crate::quarantine::{self, QuarantineItem};
use crate::safety_scan::{self, CheckStatus, ScanReport};
use crate::swap_desk::{Asset, BuyMethod, SwapDeskState};
use crate::theme::{self, ThemeMode};
use crate::tor_engine::{self, ManagedTorProcess, TorDaemonStatus};
use crate::tor_search::{self, SearchEngine, SearchResult};
use crate::vault::{self, VaultEntry};

/// Checked against `app/mechanics.json` at startup and in unit tests.
pub const MIRROR_OFFER_PREF: &str = "privacy.prioritizeonions.showNotification";

fn screenshot_frames(sheet: &crate::sheet::Sheet) -> u32 {
    sheet.whole("rebuild", "screenshot frames", 120)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NavSection {
    OnionBrowser,
    SafetyScanner,
    ExplainedSettings,
    VaultContainers,
    GpgKeyVault,
    SwapDesk,
    HardwareSigner,
    PrivacyShields,
    EncryptedDrive,
    IntegrityAudit,
    AdvancedSettings,
    Walkthrough,
    EncryptedMessenger,
}

struct Tab {
    title: String,
    address: Address,
    circuit: Circuit,
}

struct ExplainedSetting {
    id: &'static str,
    title: &'static str,
    category: &'static str,
    enabled: bool,
    recommended: bool,
    what: &'static str,
    why: &'static str,
    setup: &'static str,
    tradeoff: &'static str,
}

pub struct DarkArts {
    // Theme, Lockdown, Air-Gap & Panic
    theme_mode: ThemeMode,
    lockdown_active: bool,
    panic_triggered: bool,
    airgap_mode: bool,
    airgap_locked_by_cli: bool,

    // Connection & Tor Engine
    stage: Stage,
    bootstrap_percent: u8,
    tor_port_input: String,
    tor_status: TorDaemonStatus,
    managed_tor: ManagedTorProcess,
    live_page: Option<LivePage>,
    live_page_error: Option<String>,
    search_query: String,
    search_engine: SearchEngine,
    search_results: Vec<SearchResult>,
    search_error: Option<String>,
    monero_node_input: String,
    monero_node_status: Option<String>,
    sheet: crate::sheet::Sheet,

    // Browsing & Phishing Shield
    address_bar: String,
    tabs: Vec<Tab>,
    active_tab: usize,
    message: Option<String>,
    history: Vec<String>,
    pinned_onions: Vec<PinnedOnion>,
    mirror_proof_input: String,
    mirror_proof_status: Option<(bool, String)>,

    // Security levels
    level: Level,
    customised: bool,

    // Navigation
    nav: NavSection,

    // Onion client auth
    saved_keys: Vec<SavedKey>,
    key_prompt: Option<String>,
    key_entry: String,

    // Real Windows OS Safety Verification
    scan_report: Option<ScanReport>,

    // Plain-English Explained Settings
    settings_filter: String,
    explained_settings: Vec<ExplainedSetting>,

    // Real `.vault` Dual-Slot Containers + BIP-39 Wallet
    vaults_dir: PathBuf,
    vault_entries: Vec<VaultEntry>,
    new_vault_name: String,
    new_vault_pass: String,
    new_vault_decoy_pass: String,
    reveal_seed_for: Option<String>,
    unlock_pass_map: HashMap<String, String>,

    // Built-In GPG / OpenPGP Key Vault Workbench
    standalone_gpg_ids: Vec<GpgIdentity>,
    standalone_gpg_contacts: Vec<GpgContact>,
    gpg_new_label: String,
    gpg_import_armor: String,
    gpg_workbench_input: String,
    gpg_workbench_output: String,
    gpg_verify_result: Option<(bool, String)>,

    // Non-Custodial Swap Desk & Air-Gapped / Hardware PSBT Signer
    swap_desk: SwapDeskState,
    hw_signer: HardwareSignerState,
    airgap_ui: AirGapUiState,

    // Clipboard Hijack Guard, Memory Shield, Quarantine & Burnable Personas
    clipboard: ClipboardGuard,
    mem_shield: MemoryShieldState,
    quarantine_path_input: String,
    quarantine_items: Vec<QuarantineItem>,
    persona_site_input: String,
    personas_list: Vec<BurnablePersona>,
    leak_guard_test_input: String,
    leak_guard_kyc_src: bool,
    leak_guard_priv_dst: bool,
    leak_guard_alert: Option<String>,

    // Encrypted Drive Installer
    drive_state: EncryptedDriveState,

    // Binary Integrity Verifier
    integrity_report: IntegrityReport,
    expected_sha256_input: String,
    integrity_verify_msg: Option<(bool, String)>,

    // Mandatory First-Launch Legal Agreement Gate (EULA / Non-Custodial Disclaimer)
    eula_flag_path: PathBuf,
    eula_accepted: bool,
    eula_checkbox: bool,

    // Advanced Settings Customizer & Interactive Walkthrough Academy
    adv_config: crate::advanced_config::AdvancedConfig,
    adv_config_path: PathBuf,
    walkthrough_module_idx: usize,
    walkthrough_completed: std::collections::HashSet<String>,

    // Zero-Server Rotating-Identity P2P Encrypted Messenger (Encrypted-Drive Only)
    p2p_messenger: crate::p2p_messenger::MessengerUiState,

    // Screenshot automation
    screenshot_path: Option<PathBuf>,
    frames_drawn: u32,
}

impl DarkArts {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        screenshot_path: Option<PathBuf>,
        airgapped: bool,
    ) -> Self {
        let theme_mode = ThemeMode::SlateCrimson;
        theme::apply_theme(&cc.egui_ctx, theme_mode);

        let drive_state = EncryptedDriveState::default();
        let vaults_dir = vault::vaults_dir(drive_state.active_storage_root());
        let vault_entries = vault::list_vault_files(&vaults_dir);
        let eula_flag_path = vaults_dir
            .parent()
            .map(|p| p.join("eula_accepted_v1.flag"))
            .unwrap_or_else(|| PathBuf::from("eula_accepted_v1.flag"));
        let eula_accepted = screenshot_path.is_some() || eula_flag_path.exists();
        let adv_config_path = vaults_dir
            .parent()
            .map(|p| p.join("advanced_settings.json"))
            .unwrap_or_else(|| PathBuf::from("advanced_settings.json"));
        let adv_config = crate::advanced_config::AdvancedConfig::load_or_default(&adv_config_path);
        let p2p_messenger = crate::p2p_messenger::MessengerUiState::new(&vaults_dir);
        let tor_status = if airgapped {
            TorDaemonStatus::OfflineStandIn {
                detail: "AIR-GAPPED SIGNER MODE: All outbound networking is disabled for this session.".into(),
            }
        } else {
            TorDaemonStatus::OfflineStandIn {
                detail: "Click 'Probe Local Tor / Arti' to verify a live SOCKS5h daemon on 127.0.0.1:9150 or 9050.".into(),
            }
        };

        let mut hw_signer = HardwareSignerState::default();
        let mut airgap_ui = AirGapUiState::default();
        if airgapped && screenshot_path.is_some() {
            // Populate a non-secret Testnet watch-only PSBT QR envelope for visual QA rendering.
            if let Ok(sample_b64) = hw_signer::build_unsigned_psbt_b64(
                &hw_signer.destination,
                50_000,
                5,
            ) {
                hw_signer.exported_psbt_b64 = sample_b64.clone();
                let _ = airgap_ui.load_export_payload("Unsigned Testnet BIP-174 PSBT", &sample_b64);
            }
        }

        let mut app = Self {
            theme_mode,
            lockdown_active: false,
            panic_triggered: false,
            airgap_mode: airgapped,
            airgap_locked_by_cli: airgapped,
            stage: Stage::Connected,
            bootstrap_percent: 100,
            tor_port_input: "9155".into(),
            tor_status,
            managed_tor: ManagedTorProcess::default(),
            live_page: None,
            live_page_error: None,
            search_query: String::new(),
            search_engine: SearchEngine::AhmiaOnion,
            search_results: Vec::new(),
            search_error: None,
            monero_node_input: "node.moneroworld.com:18089".into(),
            monero_node_status: None,
            sheet: crate::sheet::load(),
            address_bar: String::new(),
            tabs: Vec::new(),
            active_tab: 0,
            message: None,
            history: Vec::new(),
            pinned_onions: phishing_shield::default_pinned_directory(),
            mirror_proof_input: String::new(),
            mirror_proof_status: None,
            level: if airgapped { Level::Safest } else { Level::Safer },
            customised: false,
            nav: if airgapped {
                NavSection::HardwareSigner
            } else {
                NavSection::OnionBrowser
            },
            saved_keys: Vec::new(),
            key_prompt: None,
            key_entry: String::new(),
            scan_report: None,
            settings_filter: String::new(),
            explained_settings: default_explained_settings(),
            vaults_dir,
            vault_entries,
            new_vault_name: String::new(),
            new_vault_pass: String::new(),
            new_vault_decoy_pass: String::new(),
            reveal_seed_for: None,
            unlock_pass_map: HashMap::new(),
            standalone_gpg_ids: vec![gpg_vault::generate_identity("Session Ed25519/X25519 Key")],
            standalone_gpg_contacts: Vec::new(),
            gpg_new_label: String::new(),
            gpg_import_armor: String::new(),
            gpg_workbench_input: "Verified .onion mirror list — Arcane Studios 2026".into(),
            gpg_workbench_output: String::new(),
            gpg_verify_result: None,
            swap_desk: SwapDeskState::default(),
            hw_signer,
            airgap_ui,
            clipboard: ClipboardGuard::default(),
            mem_shield: MemoryShieldState::default(),
            quarantine_path_input: String::new(),
            quarantine_items: Vec::new(),
            persona_site_input: String::new(),
            personas_list: Vec::new(),
            leak_guard_test_input: String::new(),
            leak_guard_kyc_src: true,
            leak_guard_priv_dst: true,
            leak_guard_alert: None,
            drive_state,
            integrity_report: integrity::inspect_current_binary(),
            expected_sha256_input: String::new(),
            integrity_verify_msg: None,
            eula_flag_path,
            eula_accepted,
            eula_checkbox: false,
            adv_config,
            adv_config_path,
            walkthrough_module_idx: 0,
            walkthrough_completed: std::collections::HashSet::new(),
            p2p_messenger,
            screenshot_path,
            frames_drawn: 0,
        };

        app.navigate("https://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/");
        app.message = if airgapped {
            Some("Air-Gapped Signer Mode active (--airgapped): all outbound networking disabled.".into())
        } else {
            None
        };
        app
    }

    fn advance_bootstrap(&mut self, ctx: &egui::Context) {
        if self.stage != Stage::Connecting {
            return;
        }
        if self.frames_drawn.is_multiple_of(4) {
            self.bootstrap_percent = (self.bootstrap_percent + 7).min(100);
        }
        if self.bootstrap_percent >= 100 {
            self.stage = Stage::Connected;
        }
        ctx.request_repaint();
    }

    fn middles(&self) -> usize {
        let n = self.sheet.whole("circuit", "middle hops", 3) as usize;
        if n == 0 { 3 } else { n }
    }

    fn new_identity(&mut self) {
        let middles = self.middles();
        for tab in &mut self.tabs {
            tab.circuit = Circuit::build_with(
                tab.address.first_party(),
                tab.address.is_onion(),
                middles,
            );
        }
        self.history.clear();
        self.search_query.clear();
        self.search_results.clear();
        self.search_error = None;
        self.message = Some("New Identity active: circuits rebuilt and volatile session cleared.".into());
    }

    fn trigger_panic_wipe(&mut self) {
        self.panic_triggered = true;
        self.lockdown_active = true;
        self.level = Level::Safest;
        self.tabs.clear();
        self.history.clear();
        self.address_bar.clear();
        self.saved_keys.clear();
        self.key_entry.clear();
        self.reveal_seed_for = None;
        self.unlock_pass_map.clear();
        self.gpg_workbench_input.clear();
        self.gpg_workbench_output.clear();
        for v in &mut self.vault_entries {
            v.unlocked = None;
        }
        self.drive_state.unmount();
        self.managed_tor.stop();
        self.live_page = None;
        self.live_page_error = None;
        self.search_query.clear();
        self.search_results.clear();
        self.search_error = None;
        self.clipboard.clear_now();
        self.airgap_ui.wipe_sensitive();
        self.hw_signer.exported_psbt_b64.clear();
        self.hw_signer.signed_tx_hex.clear();
        self.hw_signer.signed_txid.clear();
        self.hw_signer.imported_signed_b64.clear();
        self.hw_signer.verify_result = None;
        self.nav = if self.airgap_mode {
            NavSection::HardwareSigner
        } else {
            NavSection::OnionBrowser
        };
        self.message = Some(
            "PANIC WIPE EXECUTED: All tabs closed, clipboard cleared, encrypted drive unmounted, and every .vault + GPG key zeroized from RAM.".into(),
        );
    }

    fn toggle_lockdown(&mut self) {
        self.lockdown_active = !self.lockdown_active;
        self.panic_triggered = false;
        if self.lockdown_active {
            self.level = Level::Safest;
            self.customised = false;
            for s in &mut self.explained_settings {
                if s.recommended {
                    s.enabled = true;
                }
            }
            for v in &mut self.vault_entries {
                v.unlocked = None;
            }
            self.unlock_pass_map.clear();
            self.reveal_seed_for = None;
            self.clipboard.clear_now();
            self.new_identity();
            self.message = Some(
                "Arcane Seal Active: Safest Level 1 enforced, fresh circuits built, clipboard cleared, and all .vault containers sealed.".into(),
            );
        } else {
            self.level = Level::Safer;
            if let Some(js) = self.explained_settings.iter_mut().find(|s| s.id == "block_js_all") {
                js.enabled = false;
            }
            self.message = Some("Returned to Safer (Level 2) balanced privacy mode.".into());
        }
    }

    fn set_airgap_mode(&mut self, enable: bool) {
        if self.airgap_locked_by_cli && !enable {
            self.message = Some(
                "Air-Gapped Signer Mode is locked by --airgapped. Restart without --airgapped to re-enable networking.".into(),
            );
            return;
        }
        self.airgap_mode = enable;
        if enable {
            self.managed_tor.stop();
            self.live_page = None;
            self.live_page_error = None;
            self.tor_status = TorDaemonStatus::OfflineStandIn {
                detail: "AIR-GAPPED SIGNER MODE: All outbound networking disabled.".into(),
            };
            self.level = Level::Safest;
            self.message = Some(
                "Air-Gapped Signer Mode ACTIVE: Managed Tor stopped and all outbound networking blocked.".into(),
            );
        } else {
            self.tor_status = TorDaemonStatus::OfflineStandIn {
                detail: "Networking re-enabled. Probe or start Tor before making outbound requests.".into(),
            };
            self.message = Some("Air-Gapped Signer Mode disabled.".into());
        }
    }

    fn navigate(&mut self, input: &str) {
        self.panic_triggered = false;
        if tor_search::looks_like_search_query(input) {
            self.search_query = input.trim().to_string();
            self.nav = NavSection::OnionBrowser;
            self.run_tor_search();
            return;
        }
        match Address::parse(input) {
            Ok(address) => {
                let first_party = address.first_party().to_string();
                let is_onion = address.is_onion();
                let middles = self.middles();
                let saved = self.saved_keys.iter().any(|k| k.service == first_party);
                let needs_key = is_onion && is_key_protected(&first_party) && !saved;
                let circuit = Circuit::build_with(&first_party, is_onion, middles);
                let title = if is_onion {
                    format!("Onion {}", short_host(&first_party))
                } else {
                    first_party.clone()
                };

                self.address_bar = address.display();
                self.tabs.push(Tab {
                    title,
                    address,
                    circuit,
                });
                self.active_tab = self.tabs.len() - 1;
                self.history.push(input.trim().to_string());
                self.message = None;

                if needs_key {
                    self.key_prompt = Some(first_party);
                    self.key_entry.clear();
                }
            }
            Err(why) => self.message = Some(why),
        }
    }

    fn copy_guarded(&mut self, label: &str, value: &str) {
        match self.clipboard.copy_sensitive(label, value) {
            Ok(()) => self.message = Some(self.clipboard.status_line.clone()),
            Err(e) => self.message = Some(e),
        }
    }

    fn run_tor_search(&mut self) {
        if self.search_engine != SearchEngine::VerifiedDirectory {
            if let Err(blocked) = airgap::ensure_network_allowed(self.airgap_mode, "Live Tor .onion Search") {
                self.search_results.clear();
                self.search_error = Some(blocked.clone());
                self.message = Some(blocked);
                return;
            }
        }
        let port = self.tor_port_input.trim().parse::<u16>().unwrap_or(9155);
        if self.search_engine != SearchEngine::VerifiedDirectory && !self.tor_status.is_live() {
            self.tor_status = tor_engine::detect_local_tor(port);
        }
        let ep = self.tor_status.active_endpoint().map(|s| s.to_string());
        let query = self.search_query.clone();
        match tor_search::execute_search(
            self.search_engine,
            ep.as_deref(),
            &query,
            &self.pinned_onions,
        ) {
            Ok(results) => {
                self.search_error = None;
                let n = results.len();
                self.search_results = results;
                self.message = Some(format!(
                    "Tor Search ({}) returned {} result(s) for '{}' with live Phishing Shield checks.",
                    self.search_engine.label(),
                    n,
                    query.trim()
                ));
            }
            Err(e) => {
                self.search_results.clear();
                self.search_error = Some(e);
            }
        }
    }

    fn fetch_live_page(&mut self, url: &str) {
        if let Err(blocked) = airgap::ensure_network_allowed(self.airgap_mode, "Fetch Live Page Over Tor") {
            self.live_page_error = Some(blocked.clone());
            self.message = Some(blocked);
            return;
        }
        let port = self.tor_port_input.trim().parse::<u16>().unwrap_or(9150);
        if !self.tor_status.is_live() {
            self.tor_status = tor_engine::detect_local_tor(port);
        }
        let Some(ep) = self.tor_status.active_endpoint().map(|s| s.to_string()) else {
            self.live_page_error = Some(
                "No live Tor SOCKS5h daemon detected. Click 'Start Managed Tor' (or launch Tor Browser), then retry.".into(),
            );
            return;
        };
        match live_browser::fetch_over_tor(&ep, url) {
            Ok(page) => {
                self.live_page_error = None;
                self.message = Some(format!(
                    "Fetched {} ({} bytes) over live Tor SOCKS5h ({ep}) with zero JavaScript.",
                    page.title, page.bytes_received
                ));
                self.live_page = Some(page);
            }
            Err(e) => {
                self.live_page_error = Some(e);
            }
        }
    }

    fn draw_top_chrome(&mut self, _ctx: &egui::Context, ui: &mut egui::Ui) {
        let p = theme::palette(self.theme_mode);

        if self.airgap_mode {
            egui::Frame::NONE
                .fill(p.danger_soft)
                .stroke(Stroke::new(1.0_f32, p.accent_glow))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(egui::Margin::symmetric(12, 6))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("MYTHRIL WALLET · AIR-GAPPED SIGNER ACTIVE · ALL NETWORKING DISABLED · QR & MICROSD .PSBT ONLY")
                                .strong()
                                .size(11.5)
                                .color(p.accent_glow),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if self.airgap_locked_by_cli {
                                ui.label(
                                    RichText::new("CLI LOCKED (--airgapped)")
                                        .size(11.0)
                                        .color(p.text_secondary),
                                );
                            } else if ui.small_button("Exit Air-Gap").clicked() {
                                self.set_airgap_mode(false);
                            }
                        });
                    });
                });
            ui.add_space(6.0);
        }

        // Row 1: Brand + Tabs + Panic Key + New Identity
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("VEILGATE")
                    .strong()
                    .size(16.0)
                    .color(p.accent_glow),
            );
            ui.label(RichText::new("THE DARK ARTS").size(11.0).color(p.text_muted));
            ui.separator();

            let mut switch_to = None;
            for (idx, tab) in self.tabs.iter().enumerate() {
                let selected = idx == self.active_tab;
                let prefix = if tab.address.is_onion() { "● " } else { "○ " };
                let btn = egui::Button::new(format!("{prefix}{}", tab.title))
                    .fill(if selected { p.accent_soft } else { p.elevated_bg })
                    .stroke(Stroke::new(
                        1.0_f32,
                        if selected { p.accent_glow } else { p.border_subtle },
                    ));
                if ui.add(btn).clicked() {
                    switch_to = Some(idx);
                }
            }
            if let Some(i) = switch_to {
                self.active_tab = i;
                if let Some(t) = self.tabs.get(i) {
                    self.address_bar = t.address.display();
                }
            }

            if ui.button("+ Pinned .onion").clicked() {
                self.navigate("https://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion/");
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let panic_btn = egui::Button::new(RichText::new("PANIC WIPE").strong().color(Color32::WHITE))
                    .fill(p.danger);
                if ui
                    .add(panic_btn)
                    .on_hover_text("Shortcut: Ctrl+Shift+Backspace — wipes tabs, clipboard, drive & RAM")
                    .clicked()
                {
                    self.trigger_panic_wipe();
                }
                if ui.button("New Identity").clicked() {
                    self.new_identity();
                }
            });
        });

        ui.add_space(6.0);

        // Row 2: Unmistakable Trust Pill + Phishing Shield + Address Bar + 1-Click Security
        ui.horizontal(|ui| {
            let shield = phishing_shield::inspect_url(&self.address_bar, &self.pinned_onions);
            let (trust_text, trust_fg, trust_bg) = if self.panic_triggered {
                ("PANIC SEALED", p.danger, p.danger_soft)
            } else if self.airgap_mode {
                ("AIR-GAPPED · ZERO NETWORK", p.ok, p.ok_soft)
            } else {
                match shield.verdict {
                    ShieldVerdict::VerifiedPinned => ("PINNED .ONION V3 · E2E", p.ok, p.ok_soft),
                    ShieldVerdict::ValidOnionV3 => ("VERIFIED .ONION V3 · E2E", p.accent_glow, p.accent_soft),
                    ShieldVerdict::Suspicious => ("UNVERIFIED / CLEARNET", p.warn, p.warn_soft),
                    ShieldVerdict::BlockedDanger => ("PHISHING / HTTP BLOCK", p.danger, p.danger_soft),
                }
            };

            egui::Frame::NONE
                .fill(trust_bg)
                .stroke(Stroke::new(1.0_f32, trust_fg))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(egui::Margin::symmetric(10, 5))
                .show(ui, |ui| {
                    ui.label(RichText::new(trust_text).strong().size(11.5).color(trust_fg));
                });

            let bar_width = (ui.available_width() - 320.0).max(200.0);
            let resp = ui.add_sized(
                [bar_width, 28.0],
                egui::TextEdit::singleline(&mut self.address_bar)
                    .hint_text("Search Tor .onion sites or enter a 56-char .onion v3 / HTTPS URL..."),
            );
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                let target = self.address_bar.clone();
                self.navigate(&target);
            }
            if ui.button("Go").clicked() {
                let target = self.address_bar.clone();
                self.navigate(&target);
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let seal_label = if self.lockdown_active {
                    "ARCANE SEAL ACTIVE (SAFEST)"
                } else {
                    "1-Click Complete Security"
                };
                let seal_fill = if self.lockdown_active { p.ok } else { p.accent_primary };
                let seal_btn = egui::Button::new(RichText::new(seal_label).strong().color(Color32::WHITE))
                    .fill(seal_fill)
                    .stroke(Stroke::new(1.0_f32, p.accent_glow));
                if ui.add(seal_btn).clicked() {
                    self.toggle_lockdown();
                }
            });
        });

        // Clipboard Hijack Alert or Active Auto-Clear Countdown
        if let Some(alert) = &self.clipboard.hijack_alert {
            ui.add_space(4.0);
            ui.label(RichText::new(alert).strong().color(p.danger));
        } else if let Some(secs) = self.clipboard.remaining_seconds() {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "Clipboard Guard Active: auto-clearing copied secret in {secs}s (hijack monitor armed)"
                    ))
                    .size(12.0)
                    .color(p.ok),
                );
                if ui.small_button("Wipe Clipboard Now").clicked() {
                    self.clipboard.clear_now();
                }
            });
        } else if let Some(msg) = &self.message {
            ui.add_space(4.0);
            ui.label(RichText::new(msg).size(12.0).color(p.accent_glow));
        }
    }

    fn draw_sidebar(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(self.theme_mode);

        ui.label(RichText::new("BROWSER & SHIELD").size(11.0).color(p.text_muted));
        self.nav_button(ui, NavSection::OnionBrowser, "Onion & Tor Shield");
        let scan_suffix = match &self.scan_report {
            Some(r) => format!("Safety Verification ({}%)", r.score_percent),
            None => "Safety Verification".into(),
        };
        self.nav_button(ui, NavSection::SafetyScanner, &scan_suffix);
        self.nav_button(ui, NavSection::ExplainedSettings, "Explained Settings");
        self.nav_button(ui, NavSection::AdvancedSettings, "Advanced Settings");
        self.nav_button(ui, NavSection::Walkthrough, "Security & Crypto Academy");
        self.nav_button(ui, NavSection::PrivacyShields, "Personas, Quarantine & Anti-Cap");

        ui.add_space(8.0);
        ui.label(RichText::new("MYTHRIL WALLET & CRYPTO").size(11.0).color(p.text_muted));
        self.nav_button(
            ui,
            NavSection::VaultContainers,
            &format!("Mythril Wallet .vault ({})", self.vault_entries.len()),
        );
        self.nav_button(ui, NavSection::GpgKeyVault, "GPG Key Vault & PGP");
        self.nav_button(ui, NavSection::EncryptedMessenger, "Zero-Server P2P Messenger");
        self.nav_button(ui, NavSection::SwapDesk, "Non-Custodial Swap");
        self.nav_button(ui, NavSection::HardwareSigner, "Mythril Air-Gapped QR");
        self.nav_button(ui, NavSection::EncryptedDrive, "Encrypted Drive Setup");

        ui.add_space(8.0);
        ui.label(RichText::new("TRUST & INTEGRITY").size(11.0).color(p.text_muted));
        self.nav_button(ui, NavSection::IntegrityAudit, "Build Integrity & Audit");

        ui.add_space(12.0);
        egui::Frame::NONE
            .fill(p.surface_bg)
            .stroke(Stroke::new(1.0_f32, p.border_subtle))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(egui::Margin::same(10))
            .show(ui, |ui| {
                ui.label(RichText::new("LIVE SECURITY POSTURE").size(10.5).color(p.text_muted));
                ui.label(format!("Level: {}", self.level.name()));
                ui.label(
                    RichText::new(if self.airgap_mode {
                        "Network: AIR-GAPPED (OFF)"
                    } else if self.tor_status.is_live() {
                        "Tor: Live SOCKS5h"
                    } else {
                        "Tor: Stand-In Ready"
                    })
                    .color(if self.airgap_mode {
                        p.accent_glow
                    } else if self.tor_status.is_live() {
                        p.ok
                    } else {
                        p.text_secondary
                    }),
                );
                ui.label(RichText::new("Panic: Ctrl+Shift+Bksp").size(11.0).color(p.text_muted));
            });
    }

    fn nav_button(&mut self, ui: &mut egui::Ui, target: NavSection, label: &str) {
        let p = theme::palette(self.theme_mode);
        let active = self.nav == target;
        let btn = egui::Button::new(
            RichText::new(label)
                .color(if active { p.text_primary } else { p.text_secondary })
                .strong(),
        )
        .min_size(egui::vec2(ui.available_width(), 29.0))
        .fill(if active { p.accent_soft } else { Color32::TRANSPARENT })
        .stroke(Stroke::new(
            1.0_f32,
            if active { p.border_strong } else { Color32::TRANSPARENT },
        ));
        if ui.add(btn).clicked() {
            self.nav = target;
        }
    }

    fn draw_onion_browser(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(self.theme_mode);

        ui.heading("Onion Circuit, Tor SOCKS5h Bridge & Phishing Shield");
        ui.add_space(6.0);

        // Live Tor / Arti SOCKS5h Probe & Managed Daemon Card
        egui::Frame::NONE
            .fill(p.surface_bg)
            .stroke(Stroke::new(
                1.0_f32,
                if self.tor_status.is_live() { p.ok } else { p.border_subtle },
            ))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(egui::Margin::same(12))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Tor / Arti SOCKS5h Engine:").strong());
                    ui.label("Port:");
                    ui.add(egui::TextEdit::singleline(&mut self.tor_port_input).desired_width(56.0));
                    if ui.button("Start Managed Tor").clicked() {
                        match airgap::ensure_network_allowed(self.airgap_mode, "Start Managed Tor") {
                            Ok(()) => match self.managed_tor.start() {
                                Ok(m) => self.message = Some(m),
                                Err(e) => self.message = Some(e),
                            },
                            Err(blocked) => self.message = Some(blocked),
                        }
                    }
                    if ui.button("Probe Local Tor / Arti").clicked() {
                        match airgap::ensure_network_allowed(self.airgap_mode, "Probe Local Tor / Arti") {
                            Ok(()) => {
                                let port = self.tor_port_input.trim().parse::<u16>().unwrap_or(9150);
                                self.tor_status = tor_engine::detect_local_tor(port);
                                self.message = Some(self.tor_status.summary());
                            }
                            Err(blocked) => self.message = Some(blocked),
                        }
                    }
                    if ui.button("Fetch Live Page Over Tor").clicked() {
                        let url = self.address_bar.clone();
                        self.fetch_live_page(&url);
                    }
                    if ui.button("Verify Tor IP (check.torproject.org)").clicked() {
                        self.address_bar = "https://check.torproject.org/".into();
                        self.fetch_live_page("https://check.torproject.org/");
                    }
                });
                ui.label(
                    RichText::new(self.tor_status.summary())
                        .size(12.0)
                        .color(if self.tor_status.is_live() { p.ok } else { p.text_secondary }),
                );
            });

        ui.add_space(8.0);

        // Built-In Zero-JavaScript Tor .onion Site Search
        egui::Frame::NONE
            .fill(p.surface_bg)
            .stroke(Stroke::new(1.0_f32, p.accent_primary))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(egui::Margin::same(12))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Tor .onion Site Search:").strong().color(p.accent_glow));
                    let search_resp = ui.add(
                        egui::TextEdit::singleline(&mut self.search_query)
                            .desired_width(300.0)
                            .hint_text("Search hidden .onion sites (e.g. monero, pgp, news, directory)..."),
                    );
                    egui::ComboBox::from_id_salt("tor_search_engine_combo")
                        .selected_text(self.search_engine.label())
                        .show_ui(ui, |ui| {
                            ui.selectable_value(
                                &mut self.search_engine,
                                SearchEngine::AhmiaOnion,
                                SearchEngine::AhmiaOnion.label(),
                            );
                            ui.selectable_value(
                                &mut self.search_engine,
                                SearchEngine::DuckDuckGoOnion,
                                SearchEngine::DuckDuckGoOnion.label(),
                            );
                            ui.selectable_value(
                                &mut self.search_engine,
                                SearchEngine::VerifiedDirectory,
                                SearchEngine::VerifiedDirectory.label(),
                            );
                        });
                    if ui.button("Search Over Tor").clicked()
                        || (search_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                    {
                        self.run_tor_search();
                    }
                    if !self.search_results.is_empty() && ui.small_button("Clear Results").clicked() {
                        self.search_results.clear();
                        self.search_error = None;
                    }
                });
                ui.label(
                    RichText::new("Zero-JS SOCKS5h search · RAM-only (wiped on Panic Key) · Every result screened by Onion Phishing Shield")
                        .size(11.5)
                        .color(p.text_muted),
                );
                if let Some(err) = &self.search_error {
                    ui.add_space(4.0);
                    ui.label(RichText::new(err).size(12.0).color(p.warn));
                }
                if !self.search_results.is_empty() {
                    ui.add_space(6.0);
                    let mut open_url: Option<String> = None;
                    let mut pin_item: Option<(String, String)> = None;
                    egui::ScrollArea::vertical()
                        .id_salt("tor_search_results_scroll")
                        .max_height(220.0)
                        .show(ui, |ui| {
                            for res in &self.search_results {
                                let v_col = match res.shield.verdict {
                                    ShieldVerdict::VerifiedPinned => p.ok,
                                    ShieldVerdict::ValidOnionV3 => p.accent_glow,
                                    ShieldVerdict::Suspicious => p.warn,
                                    ShieldVerdict::BlockedDanger => p.danger,
                                };
                                egui::Frame::NONE
                                    .fill(p.elevated_bg)
                                    .stroke(Stroke::new(1.0_f32, p.border_subtle))
                                    .corner_radius(CornerRadius::same(8))
                                    .inner_margin(egui::Margin::same(8))
                                    .show(ui, |ui| {
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(RichText::new(res.shield.verdict.label()).strong().size(11.0).color(v_col));
                                            ui.label(RichText::new(&res.title).strong().size(13.0));
                                            if ui.small_button("Open Over Tor").clicked() {
                                                open_url = Some(res.url.clone());
                                            }
                                            if res.shield.verdict == ShieldVerdict::ValidOnionV3
                                                && ui.small_button("Pin").clicked()
                                            {
                                                pin_item = Some((res.title.clone(), phishing_shield::extract_host(&res.url)));
                                            }
                                        });
                                        ui.label(RichText::new(&res.url).monospace().size(11.0).color(p.text_muted));
                                        ui.label(RichText::new(&res.snippet).size(12.0).color(p.text_secondary));
                                    });
                                ui.add_space(4.0);
                            }
                        });
                    if let Some(target_url) = open_url {
                        self.address_bar = target_url.clone();
                        self.navigate(&target_url);
                        self.fetch_live_page(&target_url);
                    }
                    if let Some((lbl, host)) = pin_item {
                        if !host.is_empty() && !self.pinned_onions.iter().any(|x| x.host.eq_ignore_ascii_case(&host)) {
                            self.pinned_onions.push(PinnedOnion { label: lbl, host: host.clone() });
                            self.message = Some(format!("Pinned {host} to your trusted directory."));
                        }
                    }
                }
            });

        if let Some(err) = &self.live_page_error {
            ui.add_space(6.0);
            ui.label(RichText::new(format!("Live Tor Fetch Error: {err}")).color(p.warn));
        }
        if let Some(page) = self.live_page.clone() {
            ui.add_space(6.0);
            egui::Frame::NONE
                .fill(p.surface_bg)
                .stroke(Stroke::new(1.0_f32, p.ok))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::same(12))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&page.title).strong().size(15.0).color(p.accent_glow));
                        ui.label(
                            RichText::new(format!(
                                "{} · {} · {} bytes · via {} · Zero JS",
                                page.url, page.status_line, page.bytes_received, page.via_proxy
                            ))
                            .size(11.5)
                            .color(p.ok),
                        );
                    });
                    ui.add_space(4.0);
                    egui::ScrollArea::vertical().max_height(180.0).show(ui, |ui| {
                        ui.label(RichText::new(&page.text_preview).size(12.5));
                    });
                    if !page.links.is_empty() {
                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new("Links:").size(11.5).color(p.text_muted));
                            for link in page.links.iter().take(6) {
                                if ui.small_button(&link.label).clicked() {
                                    self.address_bar = link.href.clone();
                                    self.fetch_live_page(&link.href);
                                }
                            }
                        });
                    }
                });
        }

        ui.add_space(8.0);

        // Phishing, Vanity-Clone & Automatic .onion PGP Mirror Shield
        let shield = phishing_shield::inspect_url(&self.address_bar, &self.pinned_onions);
        let shield_col = match shield.verdict {
            ShieldVerdict::VerifiedPinned => p.ok,
            ShieldVerdict::ValidOnionV3 => p.accent_glow,
            ShieldVerdict::Suspicious => p.warn,
            ShieldVerdict::BlockedDanger => p.danger,
        };
        egui::Frame::NONE
            .fill(p.surface_bg)
            .stroke(Stroke::new(1.2_f32, shield_col))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(egui::Margin::same(12))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(shield.verdict.label()).strong().color(shield_col));
                    ui.label(RichText::new(&self.address_bar).monospace().size(12.5));
                    if shield.verdict == ShieldVerdict::ValidOnionV3 && ui.small_button("Pin as Trusted .onion").clicked() {
                        let host = phishing_shield::extract_host(&self.address_bar);
                        self.pinned_onions.push(PinnedOnion {
                            label: format!("User Pinned ({})", short_host(&host)),
                            host: host.clone(),
                        });
                        self.message = Some(format!("Pinned {host} — vanity-prefix clones will now be blocked automatically."));
                    }
                });
                ui.label(RichText::new(&shield.reason).size(12.5).color(p.text_secondary));

                // Automatic PGP Mirror Proof Verification bar
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.mirror_proof_input)
                            .desired_width(380.0)
                            .hint_text("Paste site's PGP signed mirror block (or fetch /mirrors.txt) to auto-verify .onion..."),
                    );
                    if ui.button("Auto-Verify .onion via PGP Proof").clicked() {
                        let source = if !self.mirror_proof_input.trim().is_empty() {
                            self.mirror_proof_input.clone()
                        } else if let Some(pg) = &self.live_page {
                            pg.text_preview.clone()
                        } else {
                            String::new()
                        };
                        match phishing_shield::verify_onion_mirror_proof(
                            &self.address_bar,
                            &source,
                            &self.standalone_gpg_contacts,
                            &self.standalone_gpg_ids,
                        ) {
                            Ok(ok_msg) => {
                                let host = phishing_shield::extract_host(&self.address_bar);
                                if !self.pinned_onions.iter().any(|x| x.host.eq_ignore_ascii_case(&host)) {
                                    self.pinned_onions.push(PinnedOnion {
                                        label: format!("PGP Verified ({})", short_host(&host)),
                                        host,
                                    });
                                }
                                self.mirror_proof_status = Some((true, ok_msg));
                            }
                            Err(e) => self.mirror_proof_status = Some((false, e)),
                        }
                    }
                });
                if let Some((ok, msg)) = &self.mirror_proof_status {
                    ui.label(RichText::new(msg).strong().size(12.0).color(if *ok { p.ok } else { p.danger }));
                }
            });

        // TLS-Authenticated Onion-Location Upgrade Banner
        if let Some(onion_url) = self.live_page.as_ref().and_then(|pg| pg.onion_location.clone()) {
            ui.add_space(6.0);
            egui::Frame::NONE
                .fill(p.ok_soft)
                .stroke(Stroke::new(1.0_f32, p.ok))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("OFFICIAL ONION-LOCATION DETECTED:").strong().color(p.ok));
                        ui.label(RichText::new(&onion_url).monospace().size(12.0));
                        if ui.button("Upgrade to Authentic .onion").clicked() {
                            self.address_bar = onion_url.clone();
                            self.navigate(&onion_url);
                            self.fetch_live_page(&onion_url);
                        }
                    });
                });
        }

        ui.add_space(8.0);

        if let Some(tab) = self.tabs.get(self.active_tab) {
            let hops: Vec<(String, String)> = tab
                .circuit
                .hops
                .iter()
                .map(|h| (h.name.clone(), h.kind.label().to_string()))
                .collect();

            egui::Frame::NONE
                .fill(p.surface_bg)
                .stroke(Stroke::new(1.0_f32, p.border_subtle))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::same(12))
                .show(ui, |ui| {
                    ui.label(RichText::new("Live Cryptographic Route").strong().size(14.0));
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        for (i, (name, role)) in hops.iter().enumerate() {
                            egui::Frame::NONE
                                .fill(p.elevated_bg)
                                .stroke(Stroke::new(1.0_f32, p.border_subtle))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(egui::Margin::symmetric(10, 6))
                                .show(ui, |ui| {
                                    ui.label(RichText::new(role).size(11.0).color(p.accent_glow));
                                    ui.label(RichText::new(name).monospace().strong().size(12.0));
                                });
                            if i + 1 < hops.len() {
                                ui.label(RichText::new("->").color(p.text_muted));
                            }
                        }
                    });
                });

            ui.add_space(8.0);
            egui::Frame::NONE
                .fill(p.surface_bg)
                .stroke(Stroke::new(1.0_f32, p.border_subtle))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::same(12))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(format!(
                            "Active Security Level: {} (slider {})",
                            self.level.name(),
                            self.level.slider_value().unwrap_or(0)
                        ))
                        .strong(),
                    );
                    ui.label(RichText::new(self.level.summary()).color(p.text_secondary));
                    ui.horizontal(|ui| {
                        for lvl in [Level::Standard, Level::Safer, Level::Safest] {
                            let sel = self.level == lvl;
                            if ui
                                .selectable_label(
                                    sel,
                                    format!("{} (Level {})", lvl.name(), lvl.slider_value().unwrap_or(0)),
                                )
                                .clicked()
                            {
                                self.level = lvl;
                                self.lockdown_active = lvl == Level::Safest;
                            }
                        }
                    });
                });
        } else {
            ui.label(RichText::new("All tabs closed (Panic Wipe active). Enter a .onion address above to start a fresh isolated session.").color(p.text_muted));
        }
    }

    fn draw_safety_scanner(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(self.theme_mode);

        ui.horizontal(|ui| {
            ui.heading("Computer Safety Verification Scanner");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let btn = egui::Button::new(RichText::new("Run Live Windows Scan").strong().color(Color32::WHITE))
                    .fill(p.accent_primary);
                if ui.add(btn).clicked() {
                    self.scan_report = Some(safety_scan::run_full_scan());
                    self.message = Some("Live Windows OS privacy audit completed.".into());
                }
            });
        });
        ui.label(
            RichText::new("Runs read-only Windows checks against Advertising ID, Telemetry, Defender Firewall, DNS encryption, Bluetooth service, and Wi-Fi MAC randomization.")
                .color(p.text_secondary),
        );
        ui.add_space(8.0);

        if self.scan_report.is_none() {
            ui.label("Click 'Run Live Windows Scan' above to audit your host computer.");
            return;
        }

        let report = self.scan_report.clone().unwrap();
        let score_col = if report.score_percent >= 85 {
            p.ok
        } else if report.score_percent >= 60 {
            p.warn
        } else {
            p.danger
        };
        ui.label(
            RichText::new(format!(
                "{}% Privacy Readiness ({} Passed · {} Warnings)",
                report.score_percent, report.passed, report.warnings
            ))
            .strong()
            .size(18.0)
            .color(score_col),
        );
        ui.add_space(6.0);

        egui::ScrollArea::vertical().show(ui, |ui| {
            let mut action_id: Option<&'static str> = None;
            for check in &report.checks {
                let badge_color = match check.status {
                    CheckStatus::Pass => p.ok,
                    CheckStatus::Warn => p.warn,
                    CheckStatus::Unknown => p.text_muted,
                    CheckStatus::NotApplicable => p.accent_glow,
                };
                egui::Frame::NONE
                    .fill(p.surface_bg)
                    .stroke(Stroke::new(1.0_f32, p.border_subtle))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(egui::Margin::same(12))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(check.status.label()).strong().color(badge_color));
                            ui.label(RichText::new(check.title).strong().size(14.0));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if check.status != CheckStatus::Pass && check.status != CheckStatus::NotApplicable {
                                    let kind = if check.can_auto_fix { "Auto-Fix" } else { "Guided OS" };
                                    if ui.button(format!("{} ({kind})", check.fix_label)).clicked() {
                                        action_id = Some(check.id);
                                    }
                                }
                            });
                        });
                        ui.label(RichText::new(&check.detail).size(12.5));
                        ui.label(
                            RichText::new(format!("Tracking risk: {}", check.tracking_risk))
                                .size(12.0)
                                .color(p.text_secondary),
                        );
                    });
                ui.add_space(6.0);
            }
            if let Some(id) = action_id {
                self.message = Some(safety_scan::apply_remediation(id));
                self.scan_report = Some(safety_scan::run_full_scan());
            }
        });
    }

    fn draw_explained_settings(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(self.theme_mode);

        ui.horizontal(|ui| {
            ui.heading("Plain-English Security & Privacy Settings");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let btn = egui::Button::new(RichText::new("Apply All Recommended").strong().color(Color32::WHITE))
                    .fill(p.accent_primary);
                if ui.add(btn).clicked() {
                    for s in &mut self.explained_settings {
                        s.enabled = s.recommended;
                    }
                    self.message = Some("Applied Arcane Studios recommended privacy settings.".into());
                }
            });
        });
        ui.horizontal(|ui| {
            ui.label("Search:");
            ui.add(
                egui::TextEdit::singleline(&mut self.settings_filter)
                    .hint_text("Filter by JavaScript, WebRTC, DNS, Bridges..."),
            );
        });
        ui.add_space(8.0);

        let filter = self.settings_filter.to_ascii_lowercase();
        egui::ScrollArea::vertical().show(ui, |ui| {
            for s in &mut self.explained_settings {
                if !filter.is_empty()
                    && !s.title.to_ascii_lowercase().contains(&filter)
                    && !s.what.to_ascii_lowercase().contains(&filter)
                {
                    continue;
                }
                egui::Frame::NONE
                    .fill(p.surface_bg)
                    .stroke(Stroke::new(1.0_f32, p.border_subtle))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(egui::Margin::same(12))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(s.category).size(11.0).color(p.accent_glow));
                            ui.label(RichText::new(s.title).strong().size(14.0));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                let cb_label = if s.enabled { "Enabled" } else { "Disabled" };
                                ui.checkbox(&mut s.enabled, cb_label);
                            });
                        });
                        ui.label(format!("What it is: {}", s.what));
                        ui.label(RichText::new(format!("Why it matters: {}", s.why)).color(p.text_secondary));
                        ui.label(RichText::new(format!("Recommended setup: {}", s.setup)).color(p.ok));
                        ui.label(RichText::new(format!("Honest trade-off: {}", s.tradeoff)).color(p.text_muted));
                    });
                ui.add_space(6.0);
            }
        });
    }

    fn draw_vault_containers(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(self.theme_mode);

        ui.horizontal(|ui| {
            ui.heading("Mythril Wallet · Dual-Slot .vault Containers & BIP-39 HD Keys");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Seal All & Wipe RAM").clicked() {
                    for v in &mut self.vault_entries {
                        v.unlocked = None;
                    }
                    self.unlock_pass_map.clear();
                    self.reveal_seed_for = None;
                    self.message = Some("All .vault containers sealed and key memory zeroized.".into());
                }
            });
        });
        ui.label(
            RichText::new(format!(
                "ARCVLT02 dual-slot encrypted containers (Argon2id + XChaCha20-Poly1305) with real BIP-39 seeds, BTC SegWit (bc1q), ETH (0x), and GPG keys stored in {}.",
                self.vaults_dir.display()
            ))
            .color(p.text_secondary),
        );
        ui.add_space(8.0);

        // Create New Dual-Slot .vault Card
        egui::Frame::NONE
            .fill(p.surface_bg)
            .stroke(Stroke::new(1.0_f32, p.border_strong))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(egui::Margin::same(12))
            .show(ui, |ui| {
                ui.label(RichText::new("Create New Dual-Slot .vault Container").strong());
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.new_vault_name)
                            .hint_text("Vault name (e.g. cold-reserve)"),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.new_vault_pass)
                            .password(true)
                            .hint_text("Primary passphrase (8+ chars)"),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.new_vault_decoy_pass)
                            .password(true)
                            .hint_text("Optional decoy passphrase"),
                    );
                    let btn = egui::Button::new(RichText::new("Create & Seal .vault").strong().color(Color32::WHITE))
                        .fill(p.accent_primary);
                    if ui.add(btn).clicked() {
                        let decoy = if self.new_vault_decoy_pass.trim().is_empty() {
                            None
                        } else {
                            Some(self.new_vault_decoy_pass.as_str())
                        };
                        match vault::create_vault_file(
                            &self.vaults_dir,
                            &self.new_vault_name,
                            &self.new_vault_pass,
                            decoy,
                        ) {
                            Ok(path) => {
                                self.new_vault_name.clear();
                                self.new_vault_pass.clear();
                                self.new_vault_decoy_pass.clear();
                                self.vault_entries = vault::list_vault_files(&self.vaults_dir);
                                self.message = Some(format!("Created ARCVLT02 container: {}", path.display()));
                            }
                            Err(err) => self.message = Some(err),
                        }
                    }
                });
            });

        ui.add_space(8.0);

        let mut copy_req: Option<(String, String)> = None;
        let mut status_msg = None;

        egui::ScrollArea::vertical().show(ui, |ui| {
            for entry in &mut self.vault_entries {
                egui::Frame::NONE
                    .fill(p.surface_bg)
                    .stroke(Stroke::new(
                        1.0_f32,
                        if entry.unlocked.is_some() { p.accent_glow } else { p.border_subtle },
                    ))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(egui::Margin::same(12))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&entry.file_name).monospace().strong().size(14.0));
                            if let Some(payload) = &entry.unlocked {
                                let lbl = if payload.is_decoy_session {
                                    "UNLOCKED (DECOY PARTITION)"
                                } else {
                                    "UNLOCKED IN RAM"
                                };
                                ui.label(RichText::new(lbl).strong().color(p.accent_glow));
                            } else {
                                ui.label(RichText::new("SEALED").strong().color(p.ok));
                            }
                        });

                        if let Some(payload) = &mut entry.unlocked {
                            let active_tor_ep = self.tor_status.active_endpoint().map(|s| s.to_string());
                            for asset in &mut payload.assets {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(&asset.symbol).strong());
                                    ui.label(&asset.network);
                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        if ui.small_button("Copy (30s Guard)").clicked() {
                                            copy_req = Some((
                                                format!("{} address", asset.symbol),
                                                asset.receive_address.clone(),
                                            ));
                                        }
                                        if asset.symbol == "BTC" && ui.small_button("Sync Over Tor").clicked() {
                                            if let Err(blocked) = airgap::ensure_network_allowed(self.airgap_mode, "Tor Electrum Balance Sync") {
                                                status_msg = Some(blocked);
                                            } else if let Some(ep) = &active_tor_ep {
                                                match chain_rpc::fetch_btc_balance_over_tor(
                                                    ep,
                                                    &asset.receive_address,
                                                    chain_rpc::DEFAULT_ELECTRUM_HOST,
                                                    chain_rpc::DEFAULT_ELECTRUM_PORT,
                                                ) {
                                                    Ok(res) => {
                                                        let btc = res.confirmed_sats as f64 / 100_000_000.0;
                                                        asset.balance_display = format!("{btc:.8} BTC");
                                                        status_msg = Some(format!(
                                                            "Live Tor Electrum sync ({}) via {}: {} sats confirmed ({} unconfirmed) [sh {}..].",
                                                            res.address,
                                                            res.server,
                                                            res.confirmed_sats,
                                                            res.unconfirmed_sats,
                                                            &res.scripthash[..10]
                                                        ));
                                                    }
                                                    Err(e) => status_msg = Some(format!("Tor Electrum sync: {e}")),
                                                }
                                            } else {
                                                status_msg = Some("Start or probe a live Tor SOCKS5h daemon first so Electrum never sees your real IP.".into());
                                            }
                                        }
                                        ui.label(RichText::new(&asset.balance_display).monospace().strong());
                                    });
                                });
                                ui.label(
                                    RichText::new(format!("Receive: {}", asset.receive_address))
                                        .monospace()
                                        .size(11.0)
                                        .color(p.text_muted),
                                );
                            }

                            ui.add_space(4.0);
                            if !payload.recovery_phrase.is_empty() {
                                let showing = self.reveal_seed_for.as_deref() == Some(entry.file_name.as_str());
                                if showing {
                                    ui.label(
                                        RichText::new(format!("BIP-39 Seed: {}", payload.recovery_phrase))
                                            .monospace()
                                            .color(p.warn),
                                    );
                                }
                                ui.horizontal(|ui| {
                                    if ui
                                        .button(if showing { "Hide BIP-39 Seed" } else { "Reveal BIP-39 Seed" })
                                        .clicked()
                                    {
                                        self.reveal_seed_for = if showing { None } else { Some(entry.file_name.clone()) };
                                    }
                                    if ui.button("Seal & Wipe RAM").clicked() {
                                        entry.unlocked = None;
                                        self.reveal_seed_for = None;
                                        status_msg = Some(format!("Sealed {} and zeroized memory.", entry.file_name));
                                    }
                                });
                            }
                        } else {
                            let pass = self.unlock_pass_map.entry(entry.file_name.clone()).or_default();
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(pass)
                                        .password(true)
                                        .hint_text("Primary or Decoy passphrase"),
                                );
                                if ui.button("Unlock").clicked() {
                                    match vault::unlock_vault_file(&entry.path, pass) {
                                        Ok(payload) => {
                                            entry.unlocked = Some(payload);
                                            pass.clear();
                                            status_msg = Some(format!("Unlocked {} in RAM.", entry.file_name));
                                        }
                                        Err(e) => status_msg = Some(e),
                                    }
                                }
                            });
                        }
                    });
                ui.add_space(6.0);
            }
        });

        if let Some((lbl, val)) = copy_req {
            self.copy_guarded(&lbl, &val);
        }
        if let Some(m) = status_msg {
            self.message = Some(m);
        }
    }

    fn draw_gpg_key_vault(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(self.theme_mode);

        ui.heading("Built-In GPG / OpenPGP Key Vault & Workbench");
        ui.label(
            RichText::new("Pure-Rust Ed25519 signing + X25519 hybrid encryption. Zero files written to %APPDATA%\\gnupg. Sign & verify .onion mirrors, warrant canaries, and encrypted messages.")
                .color(p.text_secondary),
        );
        ui.add_space(8.0);

        // Identity Management
        egui::Frame::NONE
            .fill(p.surface_bg)
            .stroke(Stroke::new(1.0_f32, p.border_strong))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(egui::Margin::same(12))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Active GPG Identities:").strong());
                    ui.add(
                        egui::TextEdit::singleline(&mut self.gpg_new_label)
                            .hint_text("New key label (e.g. Ops Canary Key)"),
                    );
                    if ui.button("Generate Ed25519 + X25519 Key").clicked() {
                        let id = gpg_vault::generate_identity(&self.gpg_new_label);
                        self.gpg_new_label.clear();
                        self.standalone_gpg_ids.push(id);
                        self.message = Some("Generated new Ed25519/X25519 GPG identity in RAM.".into());
                    }
                });
                if let Some(active_id) = self.standalone_gpg_ids.last().cloned() {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&active_id.label).strong().color(p.accent_glow));
                        ui.label(RichText::new(format!("Fingerprint: {}", active_id.fingerprint)).monospace().size(12.0));
                        if ui.small_button("Export Public Key (30s Guard)").clicked() {
                            let armor = gpg_vault::export_public_armor(&active_id);
                            self.gpg_workbench_output = armor.clone();
                            self.copy_guarded("GPG Public Key", &armor);
                        }
                    });
                }
            });

        ui.add_space(8.0);

        // Import Contact Public Key
        egui::Frame::NONE
            .fill(p.surface_bg)
            .stroke(Stroke::new(1.0_f32, p.border_subtle))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(egui::Margin::same(12))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("Trusted Contacts ({})", self.standalone_gpg_contacts.len())).strong());
                    ui.add(
                        egui::TextEdit::singleline(&mut self.gpg_import_armor)
                            .hint_text("Paste -----BEGIN ARCANE PGP PUBLIC KEY BLOCK-----"),
                    );
                    if ui.button("Import Contact Key").clicked() {
                        match gpg_vault::import_public_armor(&self.gpg_import_armor) {
                            Ok(c) => {
                                self.message = Some(format!("Imported trusted contact {} ({}).", c.label, c.fingerprint));
                                self.standalone_gpg_contacts.push(c);
                                self.gpg_import_armor.clear();
                            }
                            Err(e) => self.message = Some(e),
                        }
                    }
                });
            });

        ui.add_space(8.0);

        // Sign / Verify / Encrypt / Decrypt Workbench
        egui::Frame::NONE
            .fill(p.surface_bg)
            .stroke(Stroke::new(1.0_f32, p.border_subtle))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(egui::Margin::same(12))
            .show(ui, |ui| {
                ui.label(RichText::new("Message & .onion Mirror Workbench").strong());
                ui.add(
                    egui::TextEdit::multiline(&mut self.gpg_workbench_input)
                        .desired_rows(3)
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    if let Some(active_id) = self.standalone_gpg_ids.last().cloned() {
                        if ui.button("Sign (Ed25519)").clicked() {
                            match gpg_vault::sign_message(&active_id, &self.gpg_workbench_input) {
                                Ok(armored) => {
                                    self.gpg_workbench_output = armored;
                                    self.message = Some("Signed message with active Ed25519 key.".into());
                                }
                                Err(e) => self.message = Some(e),
                            }
                        }
                        if ui.button("Encrypt to Self / Contact").clicked() {
                            let (fp, xpub) = self
                                .standalone_gpg_contacts
                                .last()
                                .map(|c| (c.fingerprint.clone(), c.x25519_public_b64.clone()))
                                .unwrap_or((active_id.fingerprint.clone(), active_id.x25519_public_b64.clone()));
                            match gpg_vault::encrypt_for_public(&fp, &xpub, &self.gpg_workbench_input) {
                                Ok(armored) => {
                                    self.gpg_workbench_output = armored;
                                    self.message = Some("Encrypted message with X25519 + XChaCha20-Poly1305.".into());
                                }
                                Err(e) => self.message = Some(e),
                            }
                        }
                        if ui.button("Decrypt Block").clicked() {
                            let src = if self.gpg_workbench_output.contains("BEGIN ARCANE PGP MESSAGE") {
                                self.gpg_workbench_output.clone()
                            } else {
                                self.gpg_workbench_input.clone()
                            };
                            match gpg_vault::decrypt_with_identity(&active_id, &src) {
                                Ok(plain) => {
                                    self.gpg_workbench_output = plain;
                                    self.message = Some("Decrypted message cleanly in RAM.".into());
                                }
                                Err(e) => self.message = Some(e),
                            }
                        }
                    }
                    if ui.button("Verify Signed Block").clicked() {
                        let src = if self.gpg_workbench_output.contains("BEGIN ARCANE PGP SIGNED MESSAGE") {
                            self.gpg_workbench_output.clone()
                        } else {
                            self.gpg_workbench_input.clone()
                        };
                        match gpg_vault::verify_signed_message(
                            &src,
                            &self.standalone_gpg_contacts,
                            &self.standalone_gpg_ids,
                        ) {
                            Ok((msg, fp, trusted)) => {
                                let note = format!(
                                    "VALID SIGNATURE by {} ({}) — Message: {}",
                                    fp,
                                    if trusted { "TRUSTED KEY" } else { "UNTRUSTED KEY" },
                                    msg
                                );
                                self.gpg_verify_result = Some((true, note));
                            }
                            Err(e) => self.gpg_verify_result = Some((false, e)),
                        }
                    }
                    if !self.gpg_workbench_output.is_empty() && ui.button("Copy Output (30s Guard)").clicked() {
                        let out = self.gpg_workbench_output.clone();
                        self.copy_guarded("GPG Output", &out);
                    }
                });

                if let Some((ok, text)) = &self.gpg_verify_result {
                    ui.add_space(4.0);
                    ui.label(RichText::new(text).strong().color(if *ok { p.ok } else { p.danger }));
                }
                if !self.gpg_workbench_output.is_empty() {
                    ui.add_space(4.0);
                    ui.add(
                        egui::TextEdit::multiline(&mut self.gpg_workbench_output)
                            .desired_rows(4)
                            .desired_width(f32::INFINITY)
                            .font(egui::TextStyle::Monospace),
                    );
                }
            });
    }

    fn draw_swap_desk(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(self.theme_mode);

        ui.heading("Built-In Non-Custodial Swap Desk & BTC <-> XMR Atomic Swaps");
        ui.label(
            RichText::new(format!(
                "Official Swap Portal: {}  |  Product & Verification Hub: {}",
                integrity::OFFICIAL_EXCHANGE_URL,
                integrity::OFFICIAL_HUB_URL
            ))
            .size(12.0)
            .color(p.accent_glow),
        );
        ui.label(
            RichText::new(if self.swap_desk.swap_cli_detected {
                "UnstoppableSwap / COMIT CLI detected locally. Ready for Tor .onion atomic swaps."
            } else {
                "Zero custody: place UnstoppableSwap swap.exe beside the app for live Tor BTC <-> XMR execution, or test the 4-step local signing flow below."
            })
            .color(p.text_secondary),
        );
        ui.add_space(8.0);

        egui::Frame::NONE
            .fill(p.surface_bg)
            .stroke(Stroke::new(1.0_f32, p.border_strong))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(egui::Margin::same(16))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Send:");
                    ui.add(egui::TextEdit::singleline(&mut self.swap_desk.amount_input).desired_width(110.0));
                    egui::ComboBox::from_id_salt("from_asset")
                        .selected_text(self.swap_desk.from_asset.symbol())
                        .show_ui(ui, |ui| {
                            for a in Asset::ALL {
                                ui.selectable_value(&mut self.swap_desk.from_asset, a, a.symbol());
                            }
                        });
                    ui.label("-> Receive:");
                    egui::ComboBox::from_id_salt("to_asset")
                        .selected_text(self.swap_desk.to_asset.symbol())
                        .show_ui(ui, |ui| {
                            for a in Asset::ALL {
                                ui.selectable_value(&mut self.swap_desk.to_asset, a, a.symbol());
                            }
                        });
                });

                ui.add_space(8.0);
                let out = self.swap_desk.estimated_output();
                ui.label(
                    RichText::new(format!("Estimated Output: {:.4} {}", out, self.swap_desk.to_asset.symbol()))
                        .strong()
                        .size(18.0)
                        .color(p.accent_glow),
                );
                ui.label(format!("Route: {}", self.swap_desk.route_description()));
                ui.label(RichText::new(format!("Atomic State: {}", self.swap_desk.stage.label())).color(p.ok));
                ui.add_space(8.0);

                let btn = egui::Button::new(RichText::new("Advance Atomic Swap Step").strong().color(Color32::WHITE))
                    .fill(p.accent_primary);
                ui.horizontal_wrapped(|ui| {
                    if ui.add(btn).clicked() {
                        self.swap_desk.stage = self.swap_desk.stage.next();
                        let note = format!(
                            "{}: {} {} -> {:.4} {}",
                            self.swap_desk.stage.label(),
                            self.swap_desk.amount_input,
                            self.swap_desk.from_asset.symbol(),
                            out,
                            self.swap_desk.to_asset.symbol()
                        );
                        self.swap_desk.last_preview = Some(note.clone());
                        self.message = Some(note);
                    }
                    if ui.button("Probe UnstoppableSwap CLI").clicked() {
                        let port = self.tor_port_input.trim().parse::<u16>().unwrap_or(9150);
                        match self.swap_desk.probe_unstoppable_swap_cli(port) {
                            Ok(m) => self.message = Some(m),
                            Err(e) => self.message = Some(e),
                        }
                    }
                });

                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.label("Monero .onion / Tor Node:");
                    ui.add(egui::TextEdit::singleline(&mut self.monero_node_input).desired_width(240.0));
                    if ui.button("Probe Monero RPC Over Tor").clicked() {
                        if let Err(blocked) = airgap::ensure_network_allowed(self.airgap_mode, "Probe Monero RPC Over Tor") {
                            self.monero_node_status = Some(blocked.clone());
                            self.message = Some(blocked);
                        } else {
                            let port = self.tor_port_input.trim().parse::<u16>().unwrap_or(9150);
                            if !self.tor_status.is_live() {
                                self.tor_status = tor_engine::detect_local_tor(port);
                            }
                            if let Some(ep) = self.tor_status.active_endpoint().map(|s| s.to_string()) {
                                let (h, p_num) = match self.monero_node_input.rsplit_once(':') {
                                    Some((host, prt)) => (host.trim(), prt.trim().parse::<u16>().unwrap_or(18081)),
                                    None => (self.monero_node_input.trim(), 18081),
                                };
                                match chain_rpc::probe_monero_onion_node(&ep, h, p_num) {
                                    Ok(m) => self.monero_node_status = Some(m),
                                    Err(e) => self.monero_node_status = Some(e),
                                }
                            } else {
                                self.monero_node_status = Some("Start or probe a live Tor SOCKS5h daemon first.".into());
                            }
                        }
                    }
                });
                if let Some(st) = &self.monero_node_status {
                    ui.label(RichText::new(st).size(12.0).color(p.accent_glow));
                }
            });

        ui.add_space(12.0);

        // Buy Cryptocurrency Directly to .vault (Hosted Licensed On-Ramp OR Tor P2P)
        let first_unlocked_addr = self.vault_entries.iter().find_map(|v| {
            v.unlocked.as_ref().and_then(|p| {
                p.assets
                    .iter()
                    .find(|a| a.symbol.eq_ignore_ascii_case(self.swap_desk.buy_asset.symbol()))
                    .map(|a| a.receive_address.clone())
            })
        });

        egui::Frame::NONE
            .fill(p.surface_bg)
            .stroke(Stroke::new(1.0_f32, p.border_subtle))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(egui::Margin::same(16))
            .show(ui, |ui| {
                ui.label(RichText::new("Buy Cryptocurrency Directly to Your .vault").strong().size(15.0));
                ui.label(
                    RichText::new("Arcane Studios never touches card numbers or holds deposits. Choose a licensed hosted fiat on-ramp (Clearnet KYC) or decentralized Tor peer-to-peer.")
                        .size(12.0)
                        .color(p.text_secondary),
                );
                ui.add_space(6.0);

                ui.horizontal(|ui| {
                    ui.radio_value(
                        &mut self.swap_desk.buy_method,
                        BuyMethod::HostedOnRamp,
                        "Hosted Fiat On-Ramp (Card / Bank · Clearnet KYC)",
                    );
                    ui.radio_value(
                        &mut self.swap_desk.buy_method,
                        BuyMethod::TorPeerToPeer,
                        "Tor Peer-to-Peer (Haveno / Bisq · No Central Exchange)",
                    );
                });

                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    if self.swap_desk.buy_method == BuyMethod::HostedOnRamp {
                        ui.label("Provider:");
                        egui::ComboBox::from_id_salt("buy_provider")
                            .selected_text(&self.swap_desk.buy_provider)
                            .show_ui(ui, |ui| {
                                for prov in ["Stripe Crypto Onramp", "MoonPay", "Ramp Network", "Transak"] {
                                    ui.selectable_value(&mut self.swap_desk.buy_provider, prov.to_string(), prov);
                                }
                            });
                    }
                    ui.label("USD:");
                    ui.add(egui::TextEdit::singleline(&mut self.swap_desk.buy_fiat_usd).desired_width(80.0));
                    ui.label("Asset:");
                    egui::ComboBox::from_id_salt("buy_asset")
                        .selected_text(self.swap_desk.buy_asset.symbol())
                        .show_ui(ui, |ui| {
                            for a in Asset::ALL {
                                ui.selectable_value(&mut self.swap_desk.buy_asset, a, a.symbol());
                            }
                        });
                    ui.label(
                        RichText::new(format!(
                            "Est: {:.5} {}",
                            self.swap_desk.estimated_buy_crypto(),
                            self.swap_desk.buy_asset.symbol()
                        ))
                        .strong()
                        .color(p.accent_glow),
                    );
                });

                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label("Destination .vault Address:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.swap_desk.buy_destination)
                            .desired_width(340.0)
                            .hint_text("Unlock a .vault or paste receive address..."),
                    );
                    if let Some(addr) = first_unlocked_addr {
                        if ui.button("Auto-Fill from .vault").clicked() {
                            self.swap_desk.buy_destination = addr;
                            self.message = Some("Pre-filled receive address from your unlocked .vault.".into());
                        }
                    }
                });

                ui.add_space(6.0);
                let action_lbl = match self.swap_desk.buy_method {
                    BuyMethod::HostedOnRamp => format!(
                        "Launch Isolated Clearnet Checkout ({})",
                        self.swap_desk.buy_provider
                    ),
                    BuyMethod::TorPeerToPeer => "Launch Tor P2P Order Book (Haveno / Bisq)".into(),
                };
                if ui.button(action_lbl).clicked() {
                    let note = match self.swap_desk.buy_method {
                        BuyMethod::HostedOnRamp => format!(
                            "Prepared isolated Clearnet KYC checkout via {} for ${} -> {} (zero card data touches Arcane Studios).",
                            self.swap_desk.buy_provider,
                            self.swap_desk.buy_fiat_usd,
                            self.swap_desk.buy_asset.symbol()
                        ),
                        BuyMethod::TorPeerToPeer => format!(
                            "Prepared Tor-native P2P purchase route (Haveno/Bisq) for ${} -> {}.",
                            self.swap_desk.buy_fiat_usd,
                            self.swap_desk.buy_asset.symbol()
                        ),
                    };
                    self.message = Some(note);
                }
            });
    }

    fn draw_hardware_signer(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        let p = theme::palette(self.theme_mode);
        self.airgap_ui.tick_animation(ctx);

        ui.heading("Mythril Wallet · Air-Gapped Cold Signer & Animated QR BIP-174 PSBT Engine");
        ui.label(
            RichText::new("Zero-network offline signing workflow. Build unsigned BIP-174 PSBTs on an online watch-only device, transfer via animated ARCGAP1 QR codes or binary microSD .psbt files, verify every destination and fee offline, sign inside an unlocked .vault in Zeroizing RAM, and return the signed TX via QR or microSD to broadcast strictly over Tor Electrum.")
                .color(p.text_secondary),
        );
        ui.add_space(8.0);

        egui::ScrollArea::vertical().show(ui, |ui| {
            // Card 0: Air-Gapped Signer Kill-Switch Bar
            egui::Frame::NONE
                .fill(if self.airgap_mode { p.danger_soft } else { p.surface_bg })
                .stroke(Stroke::new(
                    1.0_f32,
                    if self.airgap_mode { p.accent_glow } else { p.border_strong },
                ))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::same(12))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        let status_lbl = if self.airgap_mode {
                            "AIR-GAPPED SIGNER MODE: ACTIVE (ALL NETWORKING BLOCKED)"
                        } else {
                            "ONLINE / WATCH-ONLY MODE (TOR BROADCAST AVAILABLE)"
                        };
                        ui.label(
                            RichText::new(status_lbl)
                                .strong()
                                .color(if self.airgap_mode { p.accent_glow } else { p.ok }),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if self.airgap_locked_by_cli {
                                ui.label(
                                    RichText::new("Locked by --airgapped CLI flag")
                                        .size(11.5)
                                        .color(p.text_secondary),
                                );
                            } else {
                                let btn_lbl = if self.airgap_mode {
                                    "Disable Air-Gap Mode"
                                } else {
                                    "Enable Air-Gapped Signer Mode (Kill Network)"
                                };
                                if ui.button(btn_lbl).clicked() {
                                    let next = !self.airgap_mode;
                                    self.set_airgap_mode(next);
                                }
                            }
                        });
                    });
                    ui.label(
                        RichText::new("CLI tip: launch with --airgapped on an offline laptop or Clean OS Live USB to permanently disable Tor, Electrum RPC, Monero RPC, and live browser fetches for the entire session.")
                            .size(11.5)
                            .color(p.text_muted),
                    );
                });

            ui.add_space(10.0);

            // Card 1: Step 1 — Build Unsigned PSBT or Build & Sign Locally
            egui::Frame::NONE
                .fill(p.surface_bg)
                .stroke(Stroke::new(1.0_f32, p.border_strong))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::same(14))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        RichText::new("1. Build BIP-174 PSBT (Watch-Only Unsigned Export or Direct Local Sign)")
                            .strong()
                            .color(p.accent_glow),
                    );
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label("Network:");
                        ui.selectable_value(&mut self.hw_signer.network, crate::btc_tx::BtcNetwork::Testnet, "Testnet (Safe Default)");
                        ui.selectable_value(&mut self.hw_signer.network, crate::btc_tx::BtcNetwork::Signet, "Signet");
                        ui.checkbox(&mut self.hw_signer.mainnet_opt_in, "Enable Mainnet");
                        if self.hw_signer.mainnet_opt_in {
                            ui.selectable_value(&mut self.hw_signer.network, crate::btc_tx::BtcNetwork::Mainnet, "Mainnet");
                        } else if self.hw_signer.network == crate::btc_tx::BtcNetwork::Mainnet {
                            self.hw_signer.network = crate::btc_tx::BtcNetwork::Testnet;
                        }
                    });
                    ui.horizontal_wrapped(|ui| {
                        ui.label("UTXO TXID:");
                        ui.add(egui::TextEdit::singleline(&mut self.hw_signer.utxo_txid).desired_width(340.0));
                        ui.label("Vout:");
                        ui.add(egui::TextEdit::singleline(&mut self.hw_signer.utxo_vout).desired_width(40.0));
                        ui.label("UTXO Sats:");
                        ui.add(egui::TextEdit::singleline(&mut self.hw_signer.utxo_value_sats).desired_width(90.0));
                    });
                    ui.horizontal_wrapped(|ui| {
                        ui.label("Destination (tb1.../bc1...):");
                        ui.add(egui::TextEdit::singleline(&mut self.hw_signer.destination).desired_width(340.0));
                    });
                    ui.horizontal_wrapped(|ui| {
                        ui.label("Amount (sats):");
                        ui.add(egui::TextEdit::singleline(&mut self.hw_signer.amount_sats).desired_width(110.0));
                        ui.label("Fee (sat/vB):");
                        ui.add(egui::TextEdit::singleline(&mut self.hw_signer.fee_rate_sat_vb).desired_width(70.0));

                        if ui.button("Build Unsigned PSBT -> QR").clicked() {
                            let sats = self.hw_signer.amount_sats.trim().parse::<u64>().unwrap_or(0);
                            let fee = self.hw_signer.fee_rate_sat_vb.trim().parse::<u64>().unwrap_or(5);
                            let vout = self.hw_signer.utxo_vout.trim().parse::<u32>().unwrap_or(0);
                            let utxo_val = self.hw_signer.utxo_value_sats.trim().parse::<u64>().unwrap_or(0);
                            let mnemonic_opt: Option<String> = self
                                .vault_entries
                                .iter()
                                .find_map(|v| v.unlocked.as_ref())
                                .map(|pl| pl.recovery_phrase.clone());

                            let built = if let Some(mnemonic) = mnemonic_opt {
                                let utxos = vec![crate::btc_tx::UtxoInput {
                                    txid_hex: self.hw_signer.utxo_txid.clone(),
                                    vout,
                                    value_sats: utxo_val,
                                    address_index: 0,
                                }];
                                crate::btc_tx::build_real_bip174_psbt(
                                    &mnemonic,
                                    self.hw_signer.network,
                                    &utxos,
                                    &self.hw_signer.destination,
                                    sats,
                                    fee,
                                )
                                .map(|(psbt, _, fee_sats, change_sats)| {
                                    (
                                        psbt.to_string(),
                                        format!("Built unsigned BIP-174 PSBT (fee {fee_sats} sats, change {change_sats} sats) and loaded animated QR."),
                                    )
                                })
                            } else {
                                hw_signer::build_unsigned_psbt_b64(&self.hw_signer.destination, sats, fee).map(|b64| {
                                    (
                                        b64,
                                        "Built watch-only unsigned PSBT envelope and loaded animated QR (unlock .vault for full UTXO script binding).".into(),
                                    )
                                })
                            };

                            match built {
                                Ok((b64, msg)) => {
                                    self.hw_signer.exported_psbt_b64 = b64.clone();
                                    self.hw_signer.signed_tx_hex.clear();
                                    self.hw_signer.signed_txid.clear();
                                    match self.airgap_ui.load_export_payload("Unsigned BIP-174 PSBT", &b64) {
                                        Ok(n) => self.message = Some(format!("{msg} [{n} QR frame(s)]")),
                                        Err(e) => self.message = Some(e),
                                    }
                                }
                                Err(e) => self.message = Some(e),
                            }
                        }

                        if ui.button("Build & Sign Locally -> QR").clicked() {
                            let sats = self.hw_signer.amount_sats.trim().parse::<u64>().unwrap_or(0);
                            let fee = self.hw_signer.fee_rate_sat_vb.trim().parse::<u64>().unwrap_or(5);
                            let vout = self.hw_signer.utxo_vout.trim().parse::<u32>().unwrap_or(0);
                            let utxo_val = self.hw_signer.utxo_value_sats.trim().parse::<u64>().unwrap_or(0);
                            let mnemonic_opt: Option<String> = self
                                .vault_entries
                                .iter()
                                .find_map(|v| v.unlocked.as_ref())
                                .map(|pl| pl.recovery_phrase.clone());
                            if let Some(mnemonic) = mnemonic_opt {
                                let utxos = vec![crate::btc_tx::UtxoInput {
                                    txid_hex: self.hw_signer.utxo_txid.clone(),
                                    vout,
                                    value_sats: utxo_val,
                                    address_index: 0,
                                }];
                                match crate::btc_tx::sign_p2wpkh_psbt_and_finalize(
                                    &mnemonic,
                                    self.hw_signer.network,
                                    &utxos,
                                    &self.hw_signer.destination,
                                    sats,
                                    fee,
                                ) {
                                    Ok(pkg) => {
                                        self.hw_signer.exported_psbt_b64 = pkg.psbt_base64;
                                        self.hw_signer.signed_tx_hex = pkg.raw_tx_hex.clone();
                                        self.hw_signer.signed_txid = pkg.txid.clone();
                                        let _ = self.airgap_ui.load_export_payload(
                                            "Finalized Signed Raw TX (Hex)",
                                            &pkg.raw_tx_hex,
                                        );
                                        self.message = Some(format!(
                                            "Signed P2WPKH tx {} ({} vB, fee {} sats, change {} sats). Loaded into QR Exporter.",
                                            pkg.txid, pkg.vbytes, pkg.fee_sats, pkg.change_sats
                                        ));
                                    }
                                    Err(e) => self.message = Some(e),
                                }
                            } else {
                                self.message = Some("Unlock a .vault container first to sign offline in Zeroizing RAM.".into());
                            }
                        }
                    });
                });

            ui.add_space(10.0);

            // Card 2: Step 2 — Animated QR Code & microSD .psbt Exporter
            egui::Frame::NONE
                .fill(p.surface_bg)
                .stroke(Stroke::new(1.0_f32, p.border_strong))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::same(14))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        RichText::new("2. Animated QR Code & microSD .psbt Exporter (ARCGAP1 Protocol)")
                            .strong()
                            .color(p.accent_glow),
                    );
                    ui.add_space(6.0);

                    ui.horizontal(|ui| {
                        // Left: Scannable QR Code Frame
                        let qr_box_size = egui::vec2(236.0, 236.0);
                        match self.airgap_ui.ensure_current_qr_texture(ctx) {
                            Ok(Some(tex_id)) => {
                                egui::Frame::NONE
                                    .fill(Color32::WHITE)
                                    .stroke(Stroke::new(2.0_f32, p.accent_glow))
                                    .corner_radius(CornerRadius::same(8))
                                    .inner_margin(egui::Margin::same(6))
                                    .show(ui, |ui| {
                                        ui.add(
                                            egui::Image::new((tex_id, qr_box_size))
                                                .fit_to_exact_size(qr_box_size),
                                        );
                                    });
                            }
                            Ok(None) => {
                                egui::Frame::NONE
                                    .fill(p.elevated_bg)
                                    .stroke(Stroke::new(1.0_f32, p.border_subtle))
                                    .corner_radius(CornerRadius::same(8))
                                    .inner_margin(egui::Margin::same(12))
                                    .show(ui, |ui| {
                                        ui.set_min_size(qr_box_size);
                                        ui.vertical_centered(|ui| {
                                            ui.add_space(80.0);
                                            ui.label(
                                                RichText::new("No QR Payload Loaded")
                                                    .strong()
                                                    .color(p.text_secondary),
                                            );
                                            ui.label(
                                                RichText::new("Build an Unsigned PSBT or sign an imported PSBT to render scannable QR frames.")
                                                    .size(11.5)
                                                    .color(p.text_muted),
                                            );
                                        });
                                    });
                            }
                            Err(e) => {
                                ui.label(RichText::new(format!("QR render error: {e}")).color(p.danger));
                            }
                        }

                        ui.add_space(14.0);

                        // Right: QR Playback, Payload Switcher, File Export & Broadcast
                        ui.vertical(|ui| {
                            let total_frames = self.airgap_ui.qr_frames.len();
                            if total_frames > 0 {
                                ui.label(
                                    RichText::new(format!(
                                        "Active QR: {}  |  Frame {} of {}",
                                        self.airgap_ui.qr_payload_label,
                                        self.airgap_ui.qr_frame_idx + 1,
                                        total_frames
                                    ))
                                    .strong()
                                    .color(p.text_primary),
                                );
                            } else {
                                ui.label(
                                    RichText::new("Active QR: Waiting for PSBT or Signed TX")
                                        .color(p.text_secondary),
                                );
                            }

                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                if !self.hw_signer.exported_psbt_b64.is_empty()
                                    && ui.small_button("Show PSBT QR").clicked()
                                {
                                    let val = self.hw_signer.exported_psbt_b64.clone();
                                    if let Err(e) = self.airgap_ui.load_export_payload("BIP-174 PSBT (Base64)", &val) {
                                        self.message = Some(e);
                                    }
                                }
                                if !self.hw_signer.signed_tx_hex.is_empty()
                                    && ui.small_button("Show Signed Raw TX QR").clicked()
                                {
                                    let val = self.hw_signer.signed_tx_hex.clone();
                                    if let Err(e) = self.airgap_ui.load_export_payload("Finalized Signed Raw TX (Hex)", &val) {
                                        self.message = Some(e);
                                    }
                                }
                                if total_frames > 1 {
                                    if ui.small_button("Prev").clicked() {
                                        self.airgap_ui.qr_playing = false;
                                        self.airgap_ui.qr_frame_idx = if self.airgap_ui.qr_frame_idx == 0 {
                                            total_frames - 1
                                        } else {
                                            self.airgap_ui.qr_frame_idx - 1
                                        };
                                    }
                                    let play_lbl = if self.airgap_ui.qr_playing { "Pause" } else { "Play" };
                                    if ui.small_button(play_lbl).clicked() {
                                        self.airgap_ui.qr_playing = !self.airgap_ui.qr_playing;
                                    }
                                    if ui.small_button("Next").clicked() {
                                        self.airgap_ui.qr_playing = false;
                                        self.airgap_ui.qr_frame_idx = (self.airgap_ui.qr_frame_idx + 1) % total_frames;
                                    }
                                    ui.add(
                                        egui::Slider::new(&mut self.airgap_ui.qr_fps, 1.0..=6.0)
                                            .text("FPS")
                                            .max_decimals(1),
                                    );
                                }
                            });

                            ui.add_space(8.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.label("QR PNG:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.airgap_ui.qr_export_png_path)
                                        .desired_width(210.0),
                                );
                                if ui.small_button("Save Current QR PNG").clicked() {
                                    if let Some(frame) = self.airgap_ui.current_frame() {
                                        let out = PathBuf::from(self.airgap_ui.qr_export_png_path.trim());
                                        match airgap::save_qr_png(frame, &out) {
                                            Ok(()) => {
                                                self.airgap_ui.status_msg = Some(format!(
                                                    "Saved scannable QR PNG to {}",
                                                    out.display()
                                                ));
                                            }
                                            Err(e) => self.airgap_ui.status_msg = Some(e),
                                        }
                                    } else {
                                        self.airgap_ui.status_msg = Some("No QR frame loaded to export.".into());
                                    }
                                }
                            });

                            ui.horizontal_wrapped(|ui| {
                                ui.label("microSD .psbt:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.airgap_ui.psbt_export_file_path)
                                        .desired_width(210.0),
                                );
                                if ui.small_button("Export Binary .psbt").clicked() {
                                    if self.hw_signer.exported_psbt_b64.is_empty() {
                                        self.airgap_ui.status_msg = Some("Build or sign a PSBT first before exporting.".into());
                                    } else {
                                        let out = PathBuf::from(self.airgap_ui.psbt_export_file_path.trim());
                                        match airgap::export_psbt_file(&self.hw_signer.exported_psbt_b64, &out) {
                                            Ok(bytes) => {
                                                self.airgap_ui.status_msg = Some(format!(
                                                    "Exported {bytes}-byte binary BIP-174 .psbt to {} (Coldcard/Sparrow compatible).",
                                                    out.display()
                                                ));
                                            }
                                            Err(e) => self.airgap_ui.status_msg = Some(e),
                                        }
                                    }
                                }
                            });

                            ui.add_space(8.0);
                            ui.horizontal_wrapped(|ui| {
                                if !self.hw_signer.exported_psbt_b64.is_empty()
                                    && ui.small_button("Copy PSBT (30s Guard)").clicked()
                                {
                                    let val = self.hw_signer.exported_psbt_b64.clone();
                                    self.copy_guarded("BIP-174 PSBT", &val);
                                }
                                if !self.airgap_ui.qr_frames.is_empty()
                                    && ui.small_button("Copy All QR Frames").clicked()
                                {
                                    let all = self.airgap_ui.qr_frames.join("\n");
                                    self.copy_guarded("ARCGAP1 QR Frames", &all);
                                }
                                if !self.hw_signer.signed_tx_hex.is_empty()
                                    && ui.small_button("Copy Raw TX Hex (30s Guard)").clicked()
                                {
                                    let val = self.hw_signer.signed_tx_hex.clone();
                                    self.copy_guarded("Signed Raw TX Hex", &val);
                                }
                            });

                            if !self.hw_signer.signed_tx_hex.is_empty() {
                                ui.add_space(6.0);
                                ui.label(
                                    RichText::new(format!("Finalized TXID: {}", self.hw_signer.signed_txid))
                                        .monospace()
                                        .size(11.5)
                                        .color(p.ok),
                                );
                                let bcast_btn = egui::Button::new(if self.airgap_mode {
                                    "Broadcast Blocked (Air-Gapped Mode Active)"
                                } else {
                                    "Broadcast Raw TX via Tor Electrum"
                                });
                                if ui.add(bcast_btn).clicked() {
                                    match airgap::ensure_network_allowed(
                                        self.airgap_mode,
                                        "Broadcast Raw TX Over Tor Electrum",
                                    ) {
                                        Err(blocked) => {
                                            self.hw_signer.broadcast_status = Some(blocked.clone());
                                            self.message = Some(blocked);
                                        }
                                        Ok(()) => {
                                            let host = if self.hw_signer.network == crate::btc_tx::BtcNetwork::Mainnet {
                                                "electrum.blockstream.info"
                                            } else {
                                                "testnet.aranguren.org"
                                            };
                                            let port = if self.hw_signer.network == crate::btc_tx::BtcNetwork::Mainnet {
                                                50002
                                            } else {
                                                51002
                                            };
                                            match crate::chain_rpc::broadcast_raw_tx_over_tor(
                                                &self.tor_port_input,
                                                host,
                                                port,
                                                &self.hw_signer.signed_tx_hex,
                                            ) {
                                                Ok(txid) => {
                                                    self.hw_signer.broadcast_status = Some(format!(
                                                        "Broadcast succeeded via Tor Electrum! TXID: {txid}"
                                                    ));
                                                }
                                                Err(e) => {
                                                    self.hw_signer.broadcast_status =
                                                        Some(format!("Broadcast error: {e}"));
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            if let Some(st) = &self.airgap_ui.status_msg {
                                ui.add_space(4.0);
                                ui.label(RichText::new(st).size(12.0).color(p.accent_glow));
                            }
                            if let Some(bstatus) = &self.hw_signer.broadcast_status {
                                ui.label(RichText::new(bstatus).size(12.0).color(p.accent_glow));
                            }
                        });
                    });
                });

            ui.add_space(10.0);

            // Card 3: Step 3 — Air-Gapped Importer (QR Frames / QR PNG / microSD .psbt) & Offline .vault Signer
            egui::Frame::NONE
                .fill(p.surface_bg)
                .stroke(Stroke::new(1.0_f32, p.border_strong))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::same(14))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        RichText::new("3. Air-Gapped Importer (QR Frames / QR PNG / microSD .psbt) & Offline .vault Signer")
                            .strong()
                            .color(p.accent_glow),
                    );
                    ui.add_space(6.0);

                    ui.horizontal_wrapped(|ui| {
                        ui.label("Import microSD .psbt:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.airgap_ui.psbt_import_file_path)
                                .desired_width(220.0),
                        );
                        if ui.button("Load .psbt File").clicked() {
                            let path = PathBuf::from(self.airgap_ui.psbt_import_file_path.trim());
                            match airgap::import_psbt_file(&path) {
                                Ok(b64) => {
                                    self.airgap_ui.inspected_psbt_b64 = b64.clone();
                                    self.hw_signer.imported_signed_b64 = b64.clone();
                                    match crate::btc_tx::inspect_bip174_psbt(&b64, self.hw_signer.network) {
                                        Ok(sum) => {
                                            self.airgap_ui.inspected_summary = Some(sum);
                                            self.hw_signer.verify_result = Some(format!(
                                                "Imported and verified BIP-174 PSBT from {}",
                                                path.display()
                                            ));
                                        }
                                        Err(e) => {
                                            self.airgap_ui.inspected_summary = None;
                                            self.hw_signer.verify_result = hw_signer::validate_psbt_b64(&b64)
                                                .or(Err(e))
                                                .ok();
                                        }
                                    }
                                }
                                Err(e) => self.hw_signer.verify_result = Some(e),
                            }
                        }

                        ui.separator();

                        ui.label("Decode QR PNG:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.airgap_ui.qr_import_png_path)
                                .desired_width(210.0),
                        );
                        if ui.button("Decode QR PNG").clicked() {
                            let path = PathBuf::from(self.airgap_ui.qr_import_png_path.trim());
                            match airgap::decode_qr_from_png(&path) {
                                Ok(decoded_frames) => {
                                    let batch = decoded_frames.join("\n");
                                    match self.airgap_ui.reassembler.push_batch(&batch) {
                                        Ok(ReassemblyStatus::Complete(payload)) => {
                                            self.airgap_ui.inspected_psbt_b64 = payload.clone();
                                            self.hw_signer.imported_signed_b64 = payload.clone();
                                            match crate::btc_tx::inspect_bip174_psbt(&payload, self.hw_signer.network) {
                                                Ok(sum) => {
                                                    self.airgap_ui.inspected_summary = Some(sum);
                                                    self.hw_signer.verify_result = Some(
                                                        "QR PNG decoded and SHA-256 verified! Review transaction details below before signing offline.".into(),
                                                    );
                                                }
                                                Err(_) => {
                                                    self.airgap_ui.inspected_summary = None;
                                                    self.hw_signer.verify_result = Some(
                                                        hw_signer::validate_psbt_b64(&payload)
                                                            .unwrap_or_else(|_| format!("Decoded QR payload ({} chars).", payload.len())),
                                                    );
                                                }
                                            }
                                        }
                                        Ok(ReassemblyStatus::InProgress { received, total }) => {
                                            self.hw_signer.verify_result = Some(format!(
                                                "QR PNG decoded: collected {received} of {total} frames. Load the next QR PNG or paste remaining frames."
                                            ));
                                        }
                                        Err(e) => self.hw_signer.verify_result = Some(e),
                                    }
                                }
                                Err(e) => self.hw_signer.verify_result = Some(e),
                            }
                        }
                    });

                    ui.add_space(8.0);
                    ui.label("Paste Scanned ARCGAP1 QR Frames (any order, one per line) or Raw Base64 BIP-174 PSBT:");
                    ui.add(
                        egui::TextEdit::multiline(&mut self.airgap_ui.qr_import_paste)
                            .desired_rows(3)
                            .desired_width(f32::INFINITY)
                            .hint_text("ARCGAP1/1/2/a1b2c3d4/...  or  cHNidP8..."),
                    );

                    ui.horizontal_wrapped(|ui| {
                        if ui.button("Ingest QR Frames & Inspect PSBT").clicked() {
                            let input = self.airgap_ui.qr_import_paste.clone();
                            match self.airgap_ui.reassembler.push_batch(&input) {
                                Ok(ReassemblyStatus::Complete(payload)) => {
                                    self.airgap_ui.inspected_psbt_b64 = payload.clone();
                                    self.hw_signer.imported_signed_b64 = payload.clone();
                                    match crate::btc_tx::inspect_bip174_psbt(&payload, self.hw_signer.network) {
                                        Ok(sum) => {
                                            self.airgap_ui.inspected_summary = Some(sum);
                                            self.hw_signer.verify_result = Some(
                                                "VERIFIED BIP-174 PSBT (SHA-256 QR integrity passed). Verify destination & fee below before signing.".into(),
                                            );
                                        }
                                        Err(_) => {
                                            self.airgap_ui.inspected_summary = None;
                                            match hw_signer::validate_psbt_b64(&payload) {
                                                Ok(s) => self.hw_signer.verify_result = Some(s),
                                                Err(e) => self.hw_signer.verify_result = Some(e),
                                            }
                                        }
                                    }
                                }
                                Ok(ReassemblyStatus::InProgress { received, total }) => {
                                    self.hw_signer.verify_result = Some(format!(
                                        "Collected {received} of {total} QR frames. Scan or paste the remaining frame(s)."
                                    ));
                                }
                                Err(e) => self.hw_signer.verify_result = Some(e),
                            }
                        }
                        if ui.small_button("Reset Reassembler").clicked() {
                            self.airgap_ui.reassembler.reset();
                            self.airgap_ui.qr_import_paste.clear();
                            self.airgap_ui.inspected_psbt_b64.clear();
                            self.airgap_ui.inspected_summary = None;
                            self.hw_signer.verify_result = Some("QR reassembler cleared.".into());
                        }
                        let (got, tot) = self.airgap_ui.reassembler.progress();
                        if tot > 0 {
                            ui.label(
                                RichText::new(format!("Reassembly progress: {got} / {tot} frames"))
                                    .color(p.warn),
                            );
                        }
                    });

                    if let Some(res) = &self.hw_signer.verify_result {
                        ui.add_space(4.0);
                        ui.label(RichText::new(res).color(p.accent_glow));
                    }

                    // Human-Readable PSBT Review & Offline Sign Action
                    if let Some(summary) = self.airgap_ui.inspected_summary.clone() {
                        ui.add_space(8.0);
                        egui::Frame::NONE
                            .fill(p.elevated_bg)
                            .stroke(Stroke::new(1.0_f32, p.accent_primary))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(egui::Margin::same(12))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new("HUMAN-READABLE TRANSACTION REVIEW (VERIFY BEFORE SIGNING)")
                                        .strong()
                                        .color(p.accent_glow),
                                );
                                ui.label(format!(
                                    "Inputs: {}  |  Total In: {}  |  Total Out: {} sats  |  Miner Fee: {}  |  RBF: {}",
                                    summary.inputs_count,
                                    summary
                                        .total_input_sats
                                        .map(|s| format!("{s} sats"))
                                        .unwrap_or_else(|| "Unknown".into()),
                                    summary.total_output_sats,
                                    summary
                                        .fee_sats
                                        .map(|s| format!("{s} sats"))
                                        .unwrap_or_else(|| "Unknown".into()),
                                    if summary.rbf_enabled { "Enabled" } else { "No" }
                                ));
                                ui.label(format!(
                                    "Signatures present: {}/{} inputs signed ({} finalized)",
                                    summary.signed_inputs, summary.inputs_count, summary.finalized_inputs
                                ));
                                for (i, out) in summary.outputs.iter().enumerate() {
                                    ui.label(
                                        RichText::new(format!(
                                            "Output #{}: {}  ->  {} sats",
                                            i + 1,
                                            out.address,
                                            out.value_sats
                                        ))
                                        .monospace()
                                        .size(11.5),
                                    );
                                }
                                ui.add_space(6.0);
                                let sign_btn = egui::Button::new(
                                    RichText::new("Sign Imported PSBT Offline Inside .vault -> Export Signed QR")
                                        .strong()
                                        .color(Color32::WHITE),
                                )
                                .fill(p.accent_primary);
                                if ui.add(sign_btn).clicked() {
                                    let mnemonic_opt: Option<String> = self
                                        .vault_entries
                                        .iter()
                                        .find_map(|v| v.unlocked.as_ref())
                                        .map(|pl| pl.recovery_phrase.clone());
                                    if let Some(mnemonic) = mnemonic_opt {
                                        match crate::btc_tx::sign_imported_bip174_psbt(
                                            &self.airgap_ui.inspected_psbt_b64,
                                            &mnemonic,
                                            self.hw_signer.network,
                                        ) {
                                            Ok(pkg) => {
                                                self.hw_signer.exported_psbt_b64 = pkg.psbt_base64.clone();
                                                self.hw_signer.signed_tx_hex = pkg.raw_tx_hex.clone();
                                                self.hw_signer.signed_txid = pkg.txid.clone();
                                                self.airgap_ui.inspected_summary =
                                                    crate::btc_tx::inspect_bip174_psbt(
                                                        &pkg.psbt_base64,
                                                        self.hw_signer.network,
                                                    )
                                                    .ok();
                                                let _ = self.airgap_ui.load_export_payload(
                                                    "Signed BIP-174 PSBT (Ready to Scan)",
                                                    &pkg.psbt_base64,
                                                );
                                                self.message = Some(format!(
                                                    "OFFLINE SIGN COMPLETE! TXID {} ({} vB, fee {} sats). Scan the QR code above or export binary .psbt to broadcast.",
                                                    pkg.txid, pkg.vbytes, pkg.fee_sats
                                                ));
                                            }
                                            Err(e) => self.message = Some(e),
                                        }
                                    } else {
                                        self.message = Some(
                                            "Unlock your .vault container first (in '.vault & BIP-39') to sign this PSBT offline.".into(),
                                        );
                                    }
                                }
                            });
                    }
                });
        });
    }

    fn draw_privacy_shields(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(self.theme_mode);

        ui.heading("Anti-Screen-Capture, Download Quarantine & Burnable Personas");
        ui.add_space(6.0);

        egui::ScrollArea::vertical().show(ui, |ui| {
            // 1. Anti-Screen-Capture, Crash-Dump Block & Idle Auto-Lock
            egui::Frame::NONE
                .fill(p.surface_bg)
                .stroke(Stroke::new(
                    1.0_f32,
                    if self.mem_shield.anti_capture_enabled { p.ok } else { p.border_strong },
                ))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::same(12))
                .show(ui, |ui| {
                    ui.label(RichText::new("1. Memory Shield, Anti-Screen-Capture & Fail-Closed Tor Isolation").strong());
                    ui.horizontal_wrapped(|ui| {
                        let lbl = if self.mem_shield.anti_capture_enabled {
                            "Disable Anti-Screen-Capture"
                        } else {
                            "Enable Anti-Screen-Capture (WDA_EXCLUDEFROMCAPTURE)"
                        };
                        if ui.button(lbl).clicked() {
                            let next = !self.mem_shield.anti_capture_enabled;
                            self.message = Some(self.mem_shield.set_anti_capture(next));
                        }
                        ui.label(format!(
                            "Idle Vault Auto-Lock: {}s remaining | Crash Dumps: {} | Tor: IsolateSOCKSAuth + Loopback Kill-Switch",
                            self.mem_shield.seconds_until_auto_lock(),
                            if self.mem_shield.crash_dumps_disabled { "Suppressed" } else { "Default" }
                        ));
                    });
                    ui.label(RichText::new(&self.mem_shield.status_line).size(12.0).color(p.text_secondary));
                });

            ui.add_space(8.0);

            // 2. Download Quarantine & Real EXIF/PNG Metadata Stripper
            egui::Frame::NONE
                .fill(p.surface_bg)
                .stroke(Stroke::new(1.0_f32, p.border_subtle))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::same(12))
                .show(ui, |ui| {
                    let q_dir = quarantine::quarantine_dir(self.drive_state.active_storage_root());
                    ui.label(RichText::new("2. Download Quarantine & Native EXIF / PNG Metadata Stripper").strong());
                    ui.label(RichText::new(format!("Isolated quarantine folder: {}", q_dir.display())).size(12.0).color(p.text_secondary));
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.quarantine_path_input)
                                .desired_width(380.0)
                                .hint_text("Path to .jpg / .png / file to quarantine & strip metadata..."),
                        );
                        if ui.button("Quarantine & Strip Metadata").clicked() {
                            let src = PathBuf::from(self.quarantine_path_input.trim().trim_matches('"'));
                            match quarantine::quarantine_and_strip_file(&src, &q_dir) {
                                Ok(item) => {
                                    self.message = Some(format!(
                                        "Quarantined {} (removed {} metadata chunks, {} -> {} bytes).",
                                        item.file_name, item.removed_chunks, item.original_bytes, item.stripped_bytes
                                    ));
                                    self.quarantine_items.push(item);
                                    self.quarantine_path_input.clear();
                                }
                                Err(e) => self.message = Some(e),
                            }
                        }
                    });
                    for item in &self.quarantine_items {
                        ui.label(
                            RichText::new(format!(
                                "{} · removed {} chunks · {} bytes · SHA256 {}..",
                                item.file_name,
                                item.removed_chunks,
                                item.stripped_bytes,
                                &item.sha256[..14]
                            ))
                            .monospace()
                            .size(11.5)
                            .color(p.ok),
                        );
                    }
                });

            ui.add_space(8.0);

            // 3. Burnable Per-Site Personas & KYC / Personal-Data Leak Guard
            let mut copy_req: Option<(String, String)> = None;
            egui::Frame::NONE
                .fill(p.surface_bg)
                .stroke(Stroke::new(1.0_f32, p.border_subtle))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::same(12))
                .show(ui, |ui| {
                    ui.label(RichText::new("3. Burnable Per-Site Personas & Personal-Data / KYC Leak Guard").strong());
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.persona_site_input)
                                .desired_width(260.0)
                                .hint_text("Site label (e.g. forum-mirror.onion)"),
                        );
                        if ui.button("Generate Burnable Persona").clicked() {
                            let persona = personas::generate_burnable_persona(&self.persona_site_input);
                            self.standalone_gpg_ids.push(persona.pgp_identity.clone());
                            self.message = Some(format!(
                                "Generated isolated persona '{}' with 20-char password + fresh Ed25519/X25519 PGP key.",
                                persona.username
                            ));
                            self.personas_list.push(persona);
                            self.persona_site_input.clear();
                        }
                    });
                    for per in &self.personas_list {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(&per.site_label).strong().color(p.accent_glow));
                            ui.label(RichText::new(format!("user: {}", per.username)).monospace());
                            ui.label(RichText::new(format!("PGP: {}", per.pgp_fingerprint)).monospace().size(11.5));
                            if ui.small_button("Copy Pass (30s Guard)").clicked() {
                                copy_req = Some((format!("{} password", per.username), per.password.clone()));
                            }
                        });
                    }

                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.leak_guard_test_input)
                                .desired_width(240.0)
                                .hint_text("Check email or destination address..."),
                        );
                        ui.checkbox(&mut self.leak_guard_kyc_src, "KYC-Intake Source");
                        ui.checkbox(&mut self.leak_guard_priv_dst, "Private Tor-Only Dest");
                        if ui.button("Run Leak Guard Check").clicked() {
                            self.leak_guard_alert = personas::check_leak_guard(
                                &self.leak_guard_test_input,
                                self.leak_guard_kyc_src,
                                self.leak_guard_priv_dst,
                            );
                            if self.leak_guard_alert.is_none() {
                                self.message = Some("Leak Guard PASSED: no personal email or direct KYC-to-Private link detected.".into());
                            }
                        }
                    });
                    if let Some(alert) = &self.leak_guard_alert {
                        ui.label(RichText::new(alert).strong().color(p.danger));
                    }
                });
            if let Some((lbl, val)) = copy_req {
                self.copy_guarded(&lbl, &val);
            }
        });
    }

    fn draw_encrypted_drive(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(self.theme_mode);

        ui.heading("Encrypted Drive Installer & Sanctuary Volume");
        ui.label(
            RichText::new("Optional zero-footprint installation mode: creates a password-protected encrypted virtual drive that contains the browser, Tor runtime, settings, and .vault containers.")
                .color(p.text_secondary),
        );
        ui.add_space(8.0);

        egui::Frame::NONE
            .fill(p.surface_bg)
            .stroke(Stroke::new(1.0_f32, p.border_strong))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(egui::Margin::same(16))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.radio_value(
                        &mut self.drive_state.mode,
                        InstallMode::EncryptedDrive,
                        "Encrypted Drive Install (Recommended)",
                    );
                    ui.radio_value(
                        &mut self.drive_state.mode,
                        InstallMode::Standard,
                        "Standard Application Install",
                    );
                });

                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label("Drive Letter:");
                    for letter in ["Z:", "X:", "V:"] {
                        ui.selectable_value(&mut self.drive_state.drive_letter, letter.to_string(), letter);
                    }
                    ui.separator();
                    ui.label("Dynamic Size:");
                    for gb in [2u32, 5, 10] {
                        ui.selectable_value(&mut self.drive_state.capacity_gb, gb, format!("{gb} GB"));
                    }
                });

                ui.add_space(6.0);
                let (strength_txt, score) = self.drive_state.password_strength();
                let strength_col = match score {
                    3 => p.ok,
                    2 => p.warn,
                    1 => p.danger,
                    _ => p.text_muted,
                };
                ui.horizontal(|ui| {
                    ui.label("Master Password:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.drive_state.passphrase)
                            .password(true)
                            .hint_text("14+ character passphrase"),
                    );
                    ui.label(RichText::new(strength_txt).strong().color(strength_col));
                });

                ui.add_space(6.0);
                ui.label(RichText::new(self.drive_state.backend_label()).size(12.0).color(p.accent_glow));
                ui.label(RichText::new(&self.drive_state.status_note).color(p.text_secondary));
                ui.add_space(6.0);

                ui.horizontal(|ui| {
                    let btn = egui::Button::new(
                        RichText::new("Provision Encrypted Sanctuary Container")
                            .strong()
                            .color(Color32::WHITE),
                    )
                    .fill(p.accent_primary);
                    if ui.add(btn).clicked() {
                        match self.drive_state.provision_container() {
                            Ok(path) => {
                                self.vaults_dir = vault::vaults_dir(self.drive_state.active_storage_root());
                                self.vault_entries = vault::list_vault_files(&self.vaults_dir);
                                self.message = Some(format!("Encrypted drive container created: {}", path.display()));
                            }
                            Err(e) => self.message = Some(e),
                        }
                    }
                    if self.drive_state.mounted && ui.button("Unmount & Wipe RAM").clicked() {
                        self.drive_state.unmount();
                        self.vaults_dir = vault::vaults_dir(self.drive_state.active_storage_root());
                        self.vault_entries = vault::list_vault_files(&self.vaults_dir);
                        self.message = Some("Encrypted drive unmounted and passphrase wiped.".into());
                    }
                });
            });
    }

    fn draw_integrity_audit(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(self.theme_mode);
        let checks = crate::sheet::cross_check(&self.sheet);
        let agreed = checks.iter().filter(|c| c.3).count();

        ui.heading("Reproducible Build Signature Verifier & Mechanics Audit");
        ui.add_space(6.0);

        egui::Frame::NONE
            .fill(p.surface_bg)
            .stroke(Stroke::new(1.0_f32, p.border_strong))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(egui::Margin::same(12))
            .show(ui, |ui| {
                ui.label(
                    RichText::new(format!(
                        "The Dark Arts v{} ({}) — {} bytes · {}",
                        self.integrity_report.version,
                        self.integrity_report.build_target,
                        self.integrity_report.exe_size_bytes,
                        self.integrity_report.exe_path
                    ))
                    .strong(),
                );
                ui.horizontal(|ui| {
                    ui.label("Live Binary SHA-256:");
                    ui.label(RichText::new(&self.integrity_report.binary_sha256).monospace().size(11.5).color(p.accent_glow));
                    if ui.small_button("Copy").clicked() {
                        let h = self.integrity_report.binary_sha256.clone();
                        self.copy_guarded("Binary SHA-256", &h);
                    }
                });
                ui.label(
                    RichText::new(format!("Mechanics Sheet SHA-256: {}", self.integrity_report.mechanics_sha256))
                        .monospace()
                        .size(11.0)
                        .color(p.text_muted),
                );
                ui.add_space(6.0);
                ui.label(
                    RichText::new(format!(
                        "Official Release Checksums: {}  |  Swap Portal: {}",
                        integrity::OFFICIAL_HUB_URL,
                        integrity::OFFICIAL_EXCHANGE_URL
                    ))
                    .size(12.0)
                    .color(p.accent_glow),
                );
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.expected_sha256_input)
                            .desired_width(420.0)
                            .hint_text("Paste official Arcane Studios 64-char SHA-256 release hash to verify..."),
                    );
                    if ui.button("Verify Binary Hash").clicked() {
                        match integrity::verify_expected_hash(
                            &self.integrity_report.binary_sha256,
                            &self.expected_sha256_input,
                        ) {
                            Ok(m) => self.integrity_verify_msg = Some((true, m)),
                            Err(e) => self.integrity_verify_msg = Some((false, e)),
                        }
                    }
                });
                if let Some((ok, msg)) = &self.integrity_verify_msg {
                    ui.label(RichText::new(msg).strong().color(if *ok { p.ok } else { p.danger }));
                }
            });

        ui.add_space(10.0);
        ui.label(
            RichText::new(format!(
                "Reference Mechanics Sheet: {} values ({}/{} cross-checks pass)",
                self.sheet.entries.len(),
                agreed,
                checks.len()
            ))
            .strong(),
        );
        egui::ScrollArea::vertical().show(ui, |ui| {
            for (label, in_sheet, in_program, agrees) in &checks {
                let col = if *agrees { p.ok } else { p.danger };
                ui.horizontal(|ui| {
                    ui.label(RichText::new(if *agrees { "PASS" } else { "DIFF" }).strong().color(col));
                    ui.label(RichText::new(*label).strong());
                    ui.label(RichText::new(format!("sheet={in_sheet} · app={in_program}")).color(p.text_secondary));
                });
            }
            ui.add_space(8.0);
            ui.label(RichText::new("Windows Launcher Exploit Mitigations").strong());
            for (name, detail) in launcher::MITIGATIONS {
                ui.label(RichText::new(format!("{name}: {detail}")).size(12.0).color(p.text_secondary));
            }
        });
    }

    fn draw_advanced_settings(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(self.theme_mode);
        ui.heading("Advanced Settings Customizer");
        ui.label(
            RichText::new("Customize Tor bridges, loopback SOCKS5h ports, Argon2id vault strength, clipboard/idle timers, and Bitcoin/Monero endpoints with built-in safety bounds.")
                .color(p.text_secondary),
        );
        ui.add_space(8.0);

        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Frame::NONE
                .fill(p.surface_bg)
                .stroke(Stroke::new(1.0_f32, p.border_strong))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::same(14))
                .show(ui, |ui| {
                    ui.label(RichText::new("1. Tor & Network Routing").strong().color(p.accent_glow));
                    ui.horizontal(|ui| {
                        ui.label("Loopback SOCKS5h Host:");
                        ui.add(egui::TextEdit::singleline(&mut self.adv_config.socks_host).desired_width(120.0));
                        ui.label("Port:");
                        ui.add(egui::DragValue::new(&mut self.adv_config.socks_port).range(1024..=65535));
                    });
                    ui.horizontal(|ui| {
                        ui.label("Bridge Transport:");
                        for mode in [
                            crate::advanced_config::TorBridgeMode::None,
                            crate::advanced_config::TorBridgeMode::Obfs4,
                            crate::advanced_config::TorBridgeMode::Snowflake,
                            crate::advanced_config::TorBridgeMode::WebTunnel,
                        ] {
                            ui.selectable_value(&mut self.adv_config.bridge_mode, mode, mode.label());
                        }
                    });
                    if self.adv_config.bridge_mode != crate::advanced_config::TorBridgeMode::None {
                        ui.label("Custom Bridge Lines (one per line):");
                        ui.add(
                            egui::TextEdit::multiline(&mut self.adv_config.custom_bridge_lines)
                                .desired_rows(2)
                                .desired_width(520.0),
                        );
                    }
                    ui.checkbox(&mut self.adv_config.isolate_per_tab, "Enforce per-tab & per-wallet Tor IsolateSOCKSAuth");
                    ui.checkbox(&mut self.adv_config.block_clearnet_fallback, "Strict fail-closed kill-switch (never fall back to clearnet)");

                    ui.add_space(10.0);
                    ui.label(RichText::new("2. Vault Cryptography & Memory Timers").strong().color(p.accent_glow));
                    ui.horizontal(|ui| {
                        ui.label("Argon2id Memory (MiB):");
                        ui.add(egui::Slider::new(&mut self.adv_config.argon2_mem_mib, 32..=512));
                        ui.label("Iterations:");
                        ui.add(egui::Slider::new(&mut self.adv_config.argon2_iterations, 2..=8));
                    });
                    ui.horizontal(|ui| {
                        ui.label("Idle Auto-Lock (min):");
                        ui.add(egui::Slider::new(&mut self.adv_config.idle_auto_lock_mins, 1..=60));
                        ui.label("Clipboard Guard Clear (sec):");
                        ui.add(egui::Slider::new(&mut self.adv_config.clipboard_clear_secs, 10..=120));
                    });

                    ui.add_space(10.0);
                    ui.label(RichText::new("3. Bitcoin & Monero Endpoints").strong().color(p.accent_glow));
                    ui.horizontal(|ui| {
                        ui.label("Electrum Mainnet:");
                        ui.add(egui::TextEdit::singleline(&mut self.adv_config.electrum_mainnet_host).desired_width(220.0));
                        ui.add(egui::DragValue::new(&mut self.adv_config.electrum_mainnet_port).range(1..=65535));
                    });
                    ui.horizontal(|ui| {
                        ui.label("Electrum Testnet:");
                        ui.add(egui::TextEdit::singleline(&mut self.adv_config.electrum_testnet_host).desired_width(220.0));
                        ui.add(egui::DragValue::new(&mut self.adv_config.electrum_testnet_port).range(1..=65535));
                    });
                    ui.horizontal(|ui| {
                        ui.label("Monero .onion RPC:");
                        ui.add(egui::TextEdit::singleline(&mut self.adv_config.monero_onion_host).desired_width(240.0));
                        ui.add(egui::DragValue::new(&mut self.adv_config.monero_onion_port).range(1..=65535));
                    });
                    ui.horizontal(|ui| {
                        ui.label("Default Fee (sat/vB):");
                        ui.add(egui::Slider::new(&mut self.adv_config.default_fee_sat_vb, 1..=250));
                        ui.checkbox(&mut self.adv_config.enable_rbf_default, "Enable RBF by default");
                    });

                    ui.add_space(10.0);
                    ui.label(RichText::new("4. Privacy Shields & Personas").strong().color(p.accent_glow));
                    ui.checkbox(&mut self.adv_config.exclude_from_capture, "Anti-Screen-Capture Window Shield (Windows WDA_EXCLUDEFROMCAPTURE)");
                    ui.checkbox(&mut self.adv_config.auto_strip_download_metadata, "Auto-strip JPEG EXIF & PNG text chunks on quarantine");
                    ui.horizontal(|ui| {
                        ui.label("Burnable Persona Password Length:");
                        ui.add(egui::Slider::new(&mut self.adv_config.persona_password_len, 16..=40));
                    });

                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        if ui.button("Save & Apply Settings").clicked() {
                            match self.adv_config.save_to(&self.adv_config_path) {
                                Ok(()) => {
                                    self.tor_port_input = self.adv_config.socks_port.to_string();
                                    self.message = Some("Advanced Settings validated and saved locally.".into());
                                }
                                Err(e) => self.message = Some(e),
                            }
                        }
                        if ui.button("Reset to Safe Defaults").clicked() {
                            self.adv_config = crate::advanced_config::AdvancedConfig::default();
                            let _ = self.adv_config.save_to(&self.adv_config_path);
                            self.tor_port_input = self.adv_config.socks_port.to_string();
                            self.message = Some("Advanced Settings reset to verified safe defaults.".into());
                        }
                    });
                });
        });
    }

    fn draw_walkthrough(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(self.theme_mode);
        let modules = crate::walkthrough::MODULES;
        let total_steps: usize = modules.iter().map(|m| m.steps.len()).sum();
        let done_steps = self.walkthrough_completed.len();

        ui.heading("Interactive Security, PGP & Cryptocurrency Academy");
        ui.label(
            RichText::new(format!(
                "Step-by-step hands-on walkthroughs ({done_steps}/{total_steps} completed). Check off each protocol as you master it."
            ))
            .color(p.text_secondary),
        );
        ui.add_space(8.0);

        ui.horizontal_wrapped(|ui| {
            for (idx, m) in modules.iter().enumerate() {
                if ui
                    .selectable_label(self.walkthrough_module_idx == idx, m.title)
                    .clicked()
                {
                    self.walkthrough_module_idx = idx;
                }
            }
        });
        ui.add_space(8.0);

        let active = &modules[self.walkthrough_module_idx.min(modules.len() - 1)];
        ui.label(RichText::new(active.subtitle).italics().color(p.text_secondary));
        ui.add_space(8.0);

        egui::ScrollArea::vertical().show(ui, |ui| {
            for step in active.steps {
                let mut checked = self.walkthrough_completed.contains(step.id);
                egui::Frame::NONE
                    .fill(p.surface_bg)
                    .stroke(Stroke::new(1.0_f32, p.border_strong))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(egui::Margin::same(12))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            if ui.checkbox(&mut checked, "").changed() {
                                if checked {
                                    self.walkthrough_completed.insert(step.id.to_string());
                                } else {
                                    self.walkthrough_completed.remove(step.id);
                                }
                            }
                            ui.label(RichText::new(step.title).strong().size(14.0));
                        });
                        ui.label(RichText::new(step.summary).color(p.text_secondary));
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(format!("Rule of Thumb: {}", step.rule_of_thumb))
                                .color(p.accent_glow)
                                .size(12.5),
                        );
                        ui.add_space(6.0);
                        if ui.small_button(step.action.button_label()).clicked() {
                            self.nav = match step.action {
                                crate::walkthrough::WalkthroughAction::OpenBrowser => NavSection::OnionBrowser,
                                crate::walkthrough::WalkthroughAction::OpenSafetyScan => NavSection::SafetyScanner,
                                crate::walkthrough::WalkthroughAction::OpenGpgVault => NavSection::GpgKeyVault,
                                crate::walkthrough::WalkthroughAction::OpenVaultWallet => NavSection::VaultContainers,
                                crate::walkthrough::WalkthroughAction::OpenHardwareSigner => NavSection::HardwareSigner,
                                crate::walkthrough::WalkthroughAction::OpenSwapDesk => NavSection::SwapDesk,
                                crate::walkthrough::WalkthroughAction::OpenEncryptedDrive => NavSection::EncryptedDrive,
                            };
                        }
                    });
                ui.add_space(8.0);
            }
        });
    }

    fn draw_encrypted_messenger(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(self.theme_mode);
        ui.heading("Zero-Server P2P Encrypted Messenger (Rotating Tor Aliases & Trust Score)");
        ui.label(
            RichText::new("Zero server database. Zero phone numbers. Every message rotates to a never-reused throwaway alias and mailbox via one-way ratchet, verified by a 6-Word Safety Number and stored strictly inside your Encrypted Drive.")
                .color(p.text_secondary),
        );
        ui.add_space(6.0);

        ui.horizontal(|ui| {
            if ui.button("Scan for Active Screen Recorders / Remote Desktop").clicked() {
                self.p2p_messenger.monitor_warnings =
                    crate::p2p_messenger::scan_active_monitoring_processes();
                if self.p2p_messenger.monitor_warnings.is_empty() {
                    self.message = Some("Monitor Scan Clear: no known RDP or screen-recording processes detected.".into());
                }
            }
            if !self.p2p_messenger.monitor_warnings.is_empty() {
                ui.label(
                    RichText::new(format!("{} ACTIVE MONITOR WARNING(S)", self.p2p_messenger.monitor_warnings.len()))
                        .strong()
                        .color(p.danger),
                );
            }
        });
        for w in &self.p2p_messenger.monitor_warnings {
            ui.label(RichText::new(w).color(p.danger));
        }
        ui.add_space(8.0);

        egui::ScrollArea::vertical().show(ui, |ui| {
            if self.p2p_messenger.store.is_none() {
                egui::Frame::NONE
                    .fill(p.surface_bg)
                    .stroke(Stroke::new(1.0_f32, p.border_strong))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(egui::Margin::same(14))
                    .show(ui, |ui| {
                        ui.label(RichText::new("Unlock or Create Encrypted-Drive Message Vault").strong());
                        ui.horizontal(|ui| {
                            ui.label("Encrypted Drive File:");
                            ui.add(egui::TextEdit::singleline(&mut self.p2p_messenger.drive_path_input).desired_width(360.0));
                        });
                        ui.horizontal(|ui| {
                            ui.label("Passphrase (min 8 chars):");
                            ui.add(egui::TextEdit::singleline(&mut self.p2p_messenger.passphrase_input).password(true).desired_width(200.0));
                            ui.label("Local Name:");
                            ui.add(egui::TextEdit::singleline(&mut self.p2p_messenger.display_name_input).desired_width(120.0));
                        });
                        ui.horizontal(|ui| {
                            ui.label("Identity Mode:");
                            ui.selectable_value(
                                &mut self.p2p_messenger.identity_mode_select,
                                crate::p2p_messenger::IdentityMode::RotatingGhost,
                                crate::p2p_messenger::IdentityMode::RotatingGhost.label(),
                            );
                            ui.selectable_value(
                                &mut self.p2p_messenger.identity_mode_select,
                                crate::p2p_messenger::IdentityMode::PersistentCompany,
                                crate::p2p_messenger::IdentityMode::PersistentCompany.label(),
                            );
                        });
                        if ui.button("Unlock / Create Encrypted Messenger Vault").clicked() {
                            let path = PathBuf::from(self.p2p_messenger.drive_path_input.trim());
                            let res = if path.exists() {
                                crate::p2p_messenger::load_drive_vault(&path, &self.p2p_messenger.passphrase_input)
                            } else {
                                let id = crate::p2p_messenger::generate_identity_with_mode(
                                    &self.p2p_messenger.display_name_input,
                                    self.p2p_messenger.identity_mode_select,
                                );
                                let fresh = crate::p2p_messenger::EncryptedDriveMessengerStore {
                                    identity: id,
                                    contacts: Vec::new(),
                                    messages: Vec::new(),
                                };
                                crate::p2p_messenger::save_drive_vault(&path, &self.p2p_messenger.passphrase_input, &fresh)
                                    .map(|()| fresh)
                            };
                            match res {
                                Ok(store) => {
                                    self.p2p_messenger.store = Some(store);
                                    self.message = Some("Encrypted Messenger unlocked strictly from your Encrypted Drive.".into());
                                }
                                Err(e) => self.message = Some(e),
                            }
                        }
                    });
                return;
            }

            let mut copy_payload: Option<(String, String)> = None;
            let mut status_msg: Option<String> = None;
            let drive_path = PathBuf::from(self.p2p_messenger.drive_path_input.trim());
            let pass = self.p2p_messenger.passphrase_input.clone();

            if let Some(store) = self.p2p_messenger.store.as_mut() {
                egui::Frame::NONE
                    .fill(p.surface_bg)
                    .stroke(Stroke::new(1.0_f32, p.border_strong))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(egui::Margin::same(14))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(format!("Identity: {} ({}) [{}]", store.identity.display_name, store.identity.fingerprint, store.identity.identity_mode.label())).strong().color(p.accent_glow));
                            if ui.small_button("Switch Identity Mode").clicked() {
                                store.identity.identity_mode = match store.identity.identity_mode {
                                    crate::p2p_messenger::IdentityMode::RotatingGhost => crate::p2p_messenger::IdentityMode::PersistentCompany,
                                    crate::p2p_messenger::IdentityMode::PersistentCompany => crate::p2p_messenger::IdentityMode::RotatingGhost,
                                };
                                let _ = crate::p2p_messenger::save_drive_vault(&drive_path, &pass, store);
                                status_msg = Some(format!("Switched to {}.", store.identity.identity_mode.label()));
                            }
                            if ui.small_button("Copy My Contact Card (JSON)").clicked() {
                                let card = crate::p2p_messenger::export_contact_card(&store.identity, &self.p2p_messenger.endpoint_input);
                                if let Ok(j) = serde_json::to_string(&card) {
                                    copy_payload = Some(("Contact Card".into(), j));
                                }
                            }
                        });
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            ui.label("Import Peer Contact Card JSON:");
                            ui.add(egui::TextEdit::singleline(&mut self.p2p_messenger.import_card_json).desired_width(340.0));
                            if ui.button("Add Contact").clicked() {
                                match serde_json::from_str::<crate::p2p_messenger::ContactCard>(self.p2p_messenger.import_card_json.trim()) {
                                    Ok(card) => match crate::p2p_messenger::init_contact_record(&store.identity, card) {
                                        Ok(rec) => {
                                            store.contacts.push(rec);
                                            let _ = crate::p2p_messenger::save_drive_vault(&drive_path, &pass, store);
                                            self.p2p_messenger.import_card_json.clear();
                                            status_msg = Some("Contact added! Compare the 6-Word Safety Number once out of band.".into());
                                        }
                                        Err(e) => status_msg = Some(e),
                                    },
                                    Err(e) => status_msg = Some(format!("Invalid Contact Card JSON: {e}")),
                                }
                            }
                        });
                    });

                ui.add_space(8.0);
                if !store.contacts.is_empty() {
                    let idx = self.p2p_messenger.selected_contact_idx.min(store.contacts.len() - 1);
                    ui.horizontal_wrapped(|ui| {
                        for (i, c) in store.contacts.iter().enumerate() {
                            if ui.selectable_label(idx == i, &c.card.display_name).clicked() {
                                self.p2p_messenger.selected_contact_idx = i;
                            }
                        }
                    });
                    let idx = self.p2p_messenger.selected_contact_idx.min(store.contacts.len() - 1);
                    let trust = crate::p2p_messenger::compute_trust_score(&store.contacts[idx]);
                    let safety_words = store.contacts[idx].safety_words.clone();
                    let trust_col = if trust.score >= 90 { p.ok } else if trust.score == 0 { p.danger } else { p.accent_glow };

                    egui::Frame::NONE
                        .fill(p.surface_bg)
                        .stroke(Stroke::new(1.0_f32, p.border_strong))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(egui::Margin::same(14))
                        .show(ui, |ui| {
                            ui.label(RichText::new(format!("Trust Score: {}/100 — {}", trust.score, trust.label)).strong().color(trust_col));
                            ui.label(RichText::new(&trust.detail).size(12.0).color(p.text_secondary));
                            ui.label(RichText::new(format!("6-Word Safety Number: {safety_words}")).monospace().color(p.accent_glow));
                            if ui.checkbox(&mut store.contacts[idx].out_of_band_verified, "Out-of-band 6-Word Safety Number verified with this contact").changed() {
                                let _ = crate::p2p_messenger::save_drive_vault(&drive_path, &pass, store);
                            }

                            ui.add_space(8.0);
                            ui.horizontal(|ui| {
                                ui.add(egui::TextEdit::singleline(&mut self.p2p_messenger.compose_body).hint_text("Type encrypted message...").desired_width(360.0));
                                if ui.button("Seal with Rotating Alias").clicked() && !self.p2p_messenger.compose_body.trim().is_empty() {
                                    let text = self.p2p_messenger.compose_body.trim().to_string();
                                    match crate::p2p_messenger::seal_ratcheted_packet(&store.identity, &mut store.contacts[idx], &text) {
                                        Ok(pkt) => {
                                            if let Ok(j) = serde_json::to_string(&pkt) {
                                                self.p2p_messenger.sealed_packet_preview = j;
                                            }
                                            store.messages.push(crate::p2p_messenger::ChatMessageRecord {
                                                peer_fingerprint: store.contacts[idx].card.fingerprint.clone(),
                                                direction: "sent".into(),
                                                ephemeral_alias: pkt.ephemeral_alias.clone(),
                                                ratchet_step: pkt.ratchet_step,
                                                body: text,
                                                verified_signature: true,
                                            });
                                            let _ = crate::p2p_messenger::save_drive_vault(&drive_path, &pass, store);
                                            self.p2p_messenger.compose_body.clear();
                                            status_msg = Some(format!("Sealed with fresh throwaway alias {} (step #{}).", pkt.ephemeral_alias, pkt.ratchet_step));
                                        }
                                        Err(e) => status_msg = Some(e),
                                    }
                                }
                            });

                            if !self.p2p_messenger.sealed_packet_preview.is_empty()
                                && ui.small_button("Copy Sealed Wire Packet (30s Guard)").clicked()
                            {
                                copy_payload = Some(("Sealed P2P Packet".into(), self.p2p_messenger.sealed_packet_preview.clone()));
                            }

                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                ui.add(egui::TextEdit::singleline(&mut self.p2p_messenger.incoming_packet_json).hint_text("Paste incoming ARCP2P02 sealed packet JSON...").desired_width(360.0));
                                if ui.button("Verify & Decrypt").clicked() {
                                    match serde_json::from_str::<crate::p2p_messenger::SealedWirePacket>(self.p2p_messenger.incoming_packet_json.trim()) {
                                        Ok(pkt) => match crate::p2p_messenger::open_ratcheted_packet(&store.identity, &mut store.contacts[idx], &pkt) {
                                            Ok(msg) => {
                                                store.messages.push(msg);
                                                let _ = crate::p2p_messenger::save_drive_vault(&drive_path, &pass, store);
                                                self.p2p_messenger.incoming_packet_json.clear();
                                                status_msg = Some("Signature & ratchet verified! Decrypted message saved to Encrypted Drive.".into());
                                            }
                                            Err(e) => status_msg = Some(e),
                                        },
                                        Err(e) => status_msg = Some(format!("Invalid packet JSON: {e}")),
                                    }
                                }
                            });

                            ui.add_space(8.0);
                            for m in store.messages.iter().rev().take(10) {
                                ui.label(
                                    RichText::new(format!("[{} | {} #{}] {}", m.direction, m.ephemeral_alias, m.ratchet_step, m.body))
                                        .size(12.5),
                                );
                            }
                        });
                }
            }

            if let Some((label, val)) = copy_payload {
                self.copy_guarded(&label, &val);
            }
            if let Some(m) = status_msg {
                self.message = Some(m);
            }
        });
    }

    fn maybe_screenshot(&mut self, ctx: &egui::Context) {
        let Some(path) = self.screenshot_path.clone() else {
            return;
        };
        self.frames_drawn += 1;
        if self.frames_drawn < screenshot_frames(&self.sheet) {
            ctx.request_repaint();
            return;
        }

        ctx.send_viewport_cmd_to(
            egui::ViewportId::ROOT,
            egui::ViewportCommand::Screenshot(Default::default()),
        );

        let image = ctx.input(|i| {
            i.events.iter().find_map(|e| match e {
                egui::Event::Screenshot { image, .. } => Some(image.clone()),
                _ => None,
            })
        });

        match image {
            Some(image) => match save_png(&path, &image) {
                Ok(()) => {
                    println!("wrote {}", path.display());
                    self.screenshot_path = None;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                Err(why) => {
                    eprintln!("could not write {}: {why}", path.display());
                    std::process::exit(1);
                }
            },
            None => {
                if self.frames_drawn < screenshot_frames(&self.sheet) + 600 {
                    ctx.request_repaint();
                } else {
                    eprintln!("the window never produced a picture");
                    std::process::exit(1);
                }
            }
        }
    }
}

impl eframe::App for DarkArts {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.advance_bootstrap(ctx);
        self.clipboard.tick();
        if self.clipboard.remaining_seconds().is_some() {
            ctx.request_repaint_after(std::time::Duration::from_millis(500));
        }

        // Track user activity & enforce idle auto-lock for unlocked .vault containers
        if ctx.input(|i| i.pointer.any_pressed() || !i.keys_down.is_empty()) {
            self.mem_shield.record_activity();
        }
        if self.mem_shield.is_idle_expired() {
            let had_unlocked = self.vault_entries.iter().any(|v| v.unlocked.is_some());
            if had_unlocked {
                for v in &mut self.vault_entries {
                    v.unlocked = None;
                }
                self.reveal_seed_for = None;
                self.gpg_workbench_output.clear();
                self.message = Some("Idle Auto-Lock: all .vault containers sealed and RAM zeroized after inactivity.".into());
            }
            self.mem_shield.record_activity();
        }

        // Global Panic Hotkey: Ctrl + Shift + Backspace
        if ctx.input(|i| i.modifiers.ctrl && i.modifiers.shift && i.key_pressed(egui::Key::Backspace)) {
            self.trigger_panic_wipe();
        }

        self.maybe_screenshot(ctx);

        let p = theme::palette(self.theme_mode);

        // Mandatory First-Launch Legal Agreement Gate before any browser/wallet feature runs
        if !self.eula_accepted {
            egui::CentralPanel::default()
                .frame(egui::Frame::NONE.fill(p.shell_bg).inner_margin(egui::Margin::same(24)))
                .show(ctx, |ui| {
                    ui.vertical_centered(|ui| {
                        ui.heading(
                            RichText::new("THE DARK ARTS — REQUIRED LEGAL AGREEMENT BEFORE USE")
                                .color(p.accent_glow)
                                .size(20.0),
                        );
                        ui.label(
                            RichText::new("Review and accept the Terms of Service, Non-Custodial Disclaimer, SLA, and Privacy Policy before running The Dark Arts.")
                                .color(p.text_secondary),
                        );
                    });
                    ui.add_space(12.0);
                    egui::Frame::NONE
                        .fill(p.surface_bg)
                        .stroke(Stroke::new(1.0_f32, p.border_strong))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(egui::Margin::same(16))
                        .show(ui, |ui| {
                            egui::ScrollArea::vertical().max_height(360.0).show(ui, |ui| {
                                ui.label(RichText::new("1. Non-Custodial Software Only").strong());
                                ui.label("The Dark Arts is a local, client-side desktop application. Arcane Studios never holds, controls, pools, or accesses your private keys, BIP-39 recovery phrases, .vault passphrases, PGP keys, or digital assets, and is not a bank, custodian, exchange, or money transmitter.");
                                ui.add_space(6.0);
                                ui.label(RichText::new("2. Lawful Use & Sanctions Warranty").strong());
                                ui.label("You agree to use The Dark Arts strictly for lawful privacy protection, research, cybersecurity, and self-custody in compliance with all applicable laws, tax obligations, and U.S. OFAC sanctions. Illegal activity, fraud, extortion, or malware distribution is strictly prohibited.");
                                ui.add_space(6.0);
                                ui.label(RichText::new("3. Zero-Telemetry Privacy Policy").strong());
                                ui.label("This desktop client collects zero telemetry, zero browsing history, zero .onion URLs, and zero wallet or PGP data. All vaults stay strictly on your local disk. Third-party fiat on-ramps and P2P protocols operate independently under their own terms and KYC/AML policies.");
                                ui.add_space(6.0);
                                ui.label(RichText::new("4. Service Level Agreement (SLA) & Alpha Risk").strong());
                                ui.label("Apprentice Core (AGPLv3) is provided AS IS without warranty. Provider does not control Tor network latency, blockchain fees, or third-party RPC/swap availability, and has zero technical ability to recover lost .vault passphrases or seeds. Always verify SHA-256 digests and PGP signatures (Fingerprint: 14B4 9E7F 2B5B D916 08A1 D179 93CC 6A3C 5F74 CEF9) and test on Testnet first.");
                                ui.add_space(6.0);
                                ui.label(RichText::new("5. Limitation of Liability").strong());
                                ui.label("Full Terms of Service, SLA, Privacy Policy, and Export Notice are published at https://darkartscrypto.com and https://darkarts.exchange. By clicking I Agree below, you accept all published terms.");
                            });
                            ui.add_space(12.0);
                            ui.checkbox(
                                &mut self.eula_checkbox,
                                "I have read and agree to the Terms of Service, Non-Custodial Disclaimer, SLA, and Privacy Policy, and confirm lawful use.",
                            );
                            ui.add_space(10.0);
                            ui.horizontal(|ui| {
                                if ui.button("Decline & Exit").clicked() {
                                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                }
                                ui.add_space(12.0);
                                if ui
                                    .add_enabled(
                                        self.eula_checkbox,
                                        egui::Button::new("I Agree — Enter The Dark Arts"),
                                    )
                                    .clicked()
                                {
                                    let _ = std::fs::write(&self.eula_flag_path, "accepted_v1\n");
                                    self.eula_accepted = true;
                                }
                            });
                        });
                });
            return;
        }

        egui::TopBottomPanel::top("arcane_top_bar")
            .frame(
                egui::Frame::NONE
                    .fill(p.shell_bg)
                    .stroke(Stroke::new(1.0_f32, p.border_subtle))
                    .inner_margin(egui::Margin::symmetric(14, 10)),
            )
            .show(ctx, |ui| {
                self.draw_top_chrome(ctx, ui);
            });

        egui::SidePanel::left("arcane_left_rail")
            .exact_width(236.0)
            .frame(
                egui::Frame::NONE
                    .fill(p.shell_bg)
                    .stroke(Stroke::new(1.0_f32, p.border_subtle))
                    .inner_margin(egui::Margin::same(12)),
            )
            .show(ctx, |ui| {
                self.draw_sidebar(ui);
            });

        egui::CentralPanel::default()
            .frame(
                egui::Frame::NONE
                    .fill(p.void_bg)
                    .inner_margin(egui::Margin::same(18)),
            )
            .show(ctx, |ui| match self.nav {
                NavSection::OnionBrowser => self.draw_onion_browser(ui),
                NavSection::SafetyScanner => self.draw_safety_scanner(ui),
                NavSection::ExplainedSettings => self.draw_explained_settings(ui),
                NavSection::VaultContainers => self.draw_vault_containers(ui),
                NavSection::GpgKeyVault => self.draw_gpg_key_vault(ui),
                NavSection::SwapDesk => self.draw_swap_desk(ui),
                NavSection::HardwareSigner => self.draw_hardware_signer(ctx, ui),
                NavSection::PrivacyShields => self.draw_privacy_shields(ui),
                NavSection::EncryptedDrive => self.draw_encrypted_drive(ui),
                NavSection::IntegrityAudit => self.draw_integrity_audit(ui),
                NavSection::AdvancedSettings => self.draw_advanced_settings(ui),
                NavSection::Walkthrough => self.draw_walkthrough(ui),
                NavSection::EncryptedMessenger => self.draw_encrypted_messenger(ui),
            });
    }
}

fn default_explained_settings() -> Vec<ExplainedSetting> {
    vec![
        ExplainedSetting {
            id: "js_jit",
            title: "Disable JavaScript JIT Compiler",
            category: "Security",
            enabled: true,
            recommended: true,
            what: "Runs web scripts without high-speed Just-In-Time native compilation.",
            why: "Blocks the most common browser zero-day sandbox escapes and reduces timing fingerprinting.",
            setup: "Keep ON for everyday privacy; enable JIT only for trusted heavy web apps.",
            tradeoff: "Complex web apps and animations run slightly slower.",
        },
        ExplainedSetting {
            id: "webrtc_kill",
            title: "Block WebRTC IP Leaks",
            category: "Anti-Tracking",
            enabled: true,
            recommended: true,
            what: "Stops the browser from opening direct peer-to-peer UDP sockets outside Tor.",
            why: "Without it, hidden WebRTC probes can reveal your real home and local network IP.",
            setup: "Keep ON permanently unless you explicitly need in-browser voice or video calls.",
            tradeoff: "Browser-based calling widgets will not connect.",
        },
        ExplainedSetting {
            id: "dns_tor",
            title: "DNS over Tor (SOCKS5h Remote Resolution)",
            category: "Network",
            enabled: true,
            recommended: true,
            what: "Sends website domain lookups through the Tor circuit instead of your local ISP.",
            why: "Closes the most common leak where your internet provider logs every site you visit.",
            setup: "Always keep ON so no plaintext DNS leaves your device.",
            tradeoff: "Initial lookup adds a brief delay before a page loads.",
        },
        ExplainedSetting {
            id: "letterbox",
            title: "Viewport Letterboxing & UTC Timezone",
            category: "Anti-Tracking",
            enabled: true,
            recommended: true,
            what: "Rounds your browser window to standard sizes and reports your clock as UTC.",
            why: "Removes two easy signals trackers use to single out your computer.",
            setup: "Keep ON so your browser blends in with other Dark Arts users.",
            tradeoff: "Subtle margin borders appear around resized windows and sites show UTC time.",
        },
        ExplainedSetting {
            id: "block_js_all",
            title: "Block All JavaScript (Safest Level 1)",
            category: "Lockdown",
            enabled: false,
            recommended: true,
            what: "Turns off JavaScript, WebAssembly, and remote SVG fonts across all sites.",
            why: "Eliminates the majority of tracking scripts and browser-based deanonymization attacks.",
            setup: "Activate with 1-Click Complete Security when visiting unknown or high-risk .onion sites.",
            tradeoff: "Interactive menus, maps, media players, and some login forms stop working.",
        },
        ExplainedSetting {
            id: "bridges",
            title: "Obfuscated Tor Bridges (obfs4)",
            category: "Network",
            enabled: false,
            recommended: false,
            what: "Disguises your Tor entry traffic so it looks like ordinary encrypted internet traffic.",
            why: "Helps you connect on restrictive networks that throttle or block standard Tor relays.",
            setup: "Turn ON if your ISP, hotel, or office network blocks Tor.",
            tradeoff: "Bridges carry slightly lower peak speed than direct Guard relays.",
        },
    ]
}

fn save_png(path: &std::path::Path, image: &egui::ColorImage) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    let [w, h] = [image.width(), image.height()];
    let mut rgba = Vec::with_capacity(w * h * 4);
    for pixel in &image.pixels {
        let [r, g, b, a] = pixel.to_array();
        rgba.extend_from_slice(&[r, g, b, a]);
    }
    image::save_buffer(path, &rgba, w as u32, h as u32, image::ColorType::Rgba8)
        .map_err(|e| e.to_string())
}

fn is_key_protected(host: &str) -> bool {
    host.starts_with("secured") || host.starts_with("locked") || host.starts_with("auth")
}

fn short_host(host: &str) -> String {
    let base = host.strip_suffix(".onion").unwrap_or(host);
    if base.len() > 16 {
        format!("{}…", &base[..16])
    } else {
        base.to_string()
    }
}
