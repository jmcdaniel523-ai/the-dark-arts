//! Locked Dark Gray Carved Slate & Crimson Red Rune visual system for VeilGate (The Dark Arts).
//!
//! Exclusively dark slate stone surfaces with Arcane Crimson accents.
//! Light Ivory theme is reserved solely for The Divine Arts.

use eframe::egui::{self, Color32, CornerRadius, Stroke, Visuals};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ThemeMode {
    #[default]
    SlateCrimson,
}

impl ThemeMode {
    #[allow(dead_code)]
    pub fn label(self) -> &'static str {
        match self {
            ThemeMode::SlateCrimson => "Carved Slate & Red Rune",
        }
    }
}

#[derive(Clone, Copy)]
pub struct Palette {
    pub void_bg: Color32,
    pub shell_bg: Color32,
    pub surface_bg: Color32,
    pub elevated_bg: Color32,
    pub border_subtle: Color32,
    pub border_strong: Color32,
    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub text_muted: Color32,
    pub accent_primary: Color32,
    pub accent_glow: Color32,
    pub accent_soft: Color32,
    pub ok: Color32,
    pub ok_soft: Color32,
    pub warn: Color32,
    pub warn_soft: Color32,
    pub danger: Color32,
    pub danger_soft: Color32,
}

pub fn palette(_mode: ThemeMode) -> Palette {
    Palette {
        void_bg: Color32::from_rgb(13, 15, 18),
        shell_bg: Color32::from_rgb(19, 22, 26),
        surface_bg: Color32::from_rgb(26, 30, 36),
        elevated_bg: Color32::from_rgb(35, 39, 45),
        border_subtle: Color32::from_rgb(46, 52, 61),
        border_strong: Color32::from_rgba_unmultiplied(200, 16, 46, 150),
        text_primary: Color32::from_rgb(236, 232, 225),
        text_secondary: Color32::from_rgb(181, 186, 195),
        text_muted: Color32::from_rgb(132, 138, 149),
        accent_primary: Color32::from_rgb(200, 16, 46),
        accent_glow: Color32::from_rgb(248, 113, 113),
        accent_soft: Color32::from_rgba_unmultiplied(200, 16, 46, 52),
        ok: Color32::from_rgb(16, 185, 129),
        ok_soft: Color32::from_rgba_unmultiplied(16, 185, 129, 36),
        warn: Color32::from_rgb(234, 179, 8),
        warn_soft: Color32::from_rgba_unmultiplied(234, 179, 8, 36),
        danger: Color32::from_rgb(220, 38, 38),
        danger_soft: Color32::from_rgba_unmultiplied(220, 38, 38, 42),
    }
}

pub fn apply_theme(ctx: &egui::Context, mode: ThemeMode) {
    let p = palette(mode);
    let mut visuals = Visuals::dark();

    visuals.panel_fill = p.void_bg;
    visuals.window_fill = p.shell_bg;
    visuals.extreme_bg_color = p.surface_bg;
    visuals.faint_bg_color = p.elevated_bg;
    visuals.code_bg_color = p.elevated_bg;
    visuals.override_text_color = Some(p.text_primary);
    visuals.hyperlink_color = p.accent_glow;
    visuals.selection.bg_fill = p.accent_primary;
    visuals.selection.stroke = Stroke::new(1.0_f32, Color32::WHITE);

    visuals.widgets.noninteractive.bg_fill = p.surface_bg;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border_subtle);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(8);

    visuals.widgets.inactive.bg_fill = p.elevated_bg;
    visuals.widgets.inactive.weak_bg_fill = p.elevated_bg;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.border_subtle);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(8);

    visuals.widgets.hovered.bg_fill = p.accent_soft;
    visuals.widgets.hovered.weak_bg_fill = p.accent_soft;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.border_strong);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(8);

    visuals.widgets.active.bg_fill = p.accent_primary;
    visuals.widgets.active.weak_bg_fill = p.accent_primary;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, p.accent_glow);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    visuals.widgets.active.corner_radius = CornerRadius::same(8);

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(10.0, 8.0);
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    style.spacing.window_margin = egui::Margin::same(14);
    ctx.set_style(style);
}
