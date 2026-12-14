//! Arcane Studios dual-theme visual system for The Dark Arts.
//!
//! Primary: Arcane Obsidian (Arcane Blue & Deep Void Black).
//! Alternate: Arcane Ivory (Crisp White & Royal Arcane Blue).

use eframe::egui::{self, Color32, CornerRadius, Stroke, Visuals};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ThemeMode {
    ArcaneObsidian,
    ArcaneIvory,
    Arcanium,
}

impl ThemeMode {
    pub fn label(self) -> &'static str {
        match self {
            ThemeMode::ArcaneObsidian => "Arcane Obsidian",
            ThemeMode::ArcaneIvory => "Arcane Ivory",
            ThemeMode::Arcanium => "Arcanium (Slate & Copper)",
        }
    }

    pub fn toggle(self) -> Self {
        match self {
            ThemeMode::ArcaneObsidian => ThemeMode::ArcaneIvory,
            ThemeMode::ArcaneIvory => ThemeMode::Arcanium,
            ThemeMode::Arcanium => ThemeMode::ArcaneObsidian,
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

pub fn palette(mode: ThemeMode) -> Palette {
    match mode {
        ThemeMode::ArcaneObsidian => Palette {
            void_bg: Color32::from_rgb(5, 7, 13),
            shell_bg: Color32::from_rgb(9, 13, 24),
            surface_bg: Color32::from_rgb(13, 19, 35),
            elevated_bg: Color32::from_rgb(18, 27, 48),
            border_subtle: Color32::from_rgba_unmultiplied(56, 189, 248, 38),
            border_strong: Color32::from_rgba_unmultiplied(56, 189, 248, 95),
            text_primary: Color32::from_rgb(241, 245, 249),
            text_secondary: Color32::from_rgb(148, 163, 184),
            text_muted: Color32::from_rgb(100, 116, 139),
            accent_primary: Color32::from_rgb(37, 99, 235),
            accent_glow: Color32::from_rgb(56, 189, 248),
            accent_soft: Color32::from_rgba_unmultiplied(37, 99, 235, 48),
            ok: Color32::from_rgb(16, 185, 129),
            ok_soft: Color32::from_rgba_unmultiplied(16, 185, 129, 36),
            warn: Color32::from_rgb(245, 158, 11),
            warn_soft: Color32::from_rgba_unmultiplied(245, 158, 11, 38),
            danger: Color32::from_rgb(239, 68, 68),
            danger_soft: Color32::from_rgba_unmultiplied(239, 68, 68, 38),
        },
        ThemeMode::ArcaneIvory => Palette {
            void_bg: Color32::from_rgb(238, 243, 250),
            shell_bg: Color32::from_rgb(246, 249, 254),
            surface_bg: Color32::from_rgb(255, 255, 255),
            elevated_bg: Color32::from_rgb(236, 242, 252),
            border_subtle: Color32::from_rgba_unmultiplied(29, 78, 216, 36),
            border_strong: Color32::from_rgba_unmultiplied(29, 78, 216, 95),
            text_primary: Color32::from_rgb(15, 23, 42),
            text_secondary: Color32::from_rgb(71, 85, 105),
            text_muted: Color32::from_rgb(100, 116, 139),
            accent_primary: Color32::from_rgb(29, 78, 216),
            accent_glow: Color32::from_rgb(2, 132, 199),
            accent_soft: Color32::from_rgba_unmultiplied(29, 78, 216, 28),
            ok: Color32::from_rgb(5, 150, 105),
            ok_soft: Color32::from_rgba_unmultiplied(5, 150, 105, 30),
            warn: Color32::from_rgb(217, 119, 6),
            warn_soft: Color32::from_rgba_unmultiplied(217, 119, 6, 30),
            danger: Color32::from_rgb(220, 38, 38),
            danger_soft: Color32::from_rgba_unmultiplied(220, 38, 38, 30),
        },
        ThemeMode::Arcanium => Palette {
            void_bg: Color32::from_rgb(13, 15, 18),
            shell_bg: Color32::from_rgb(19, 22, 26),
            surface_bg: Color32::from_rgb(26, 30, 36),
            elevated_bg: Color32::from_rgb(34, 39, 47),
            border_subtle: Color32::from_rgba_unmultiplied(212, 155, 106, 48),
            border_strong: Color32::from_rgba_unmultiplied(212, 155, 106, 128),
            text_primary: Color32::from_rgb(236, 231, 222),
            text_secondary: Color32::from_rgb(176, 179, 185),
            text_muted: Color32::from_rgb(132, 138, 146),
            accent_primary: Color32::from_rgb(184, 122, 75),
            accent_glow: Color32::from_rgb(231, 184, 140),
            accent_soft: Color32::from_rgba_unmultiplied(212, 155, 106, 45),
            ok: Color32::from_rgb(34, 197, 94),
            ok_soft: Color32::from_rgba_unmultiplied(34, 197, 94, 34),
            warn: Color32::from_rgb(234, 179, 8),
            warn_soft: Color32::from_rgba_unmultiplied(234, 179, 8, 36),
            danger: Color32::from_rgb(220, 38, 38),
            danger_soft: Color32::from_rgba_unmultiplied(220, 38, 38, 38),
        },
    }
}

pub fn apply_theme(ctx: &egui::Context, mode: ThemeMode) {
    let p = palette(mode);
    let mut visuals = match mode {
        ThemeMode::ArcaneObsidian | ThemeMode::Arcanium => Visuals::dark(),
        ThemeMode::ArcaneIvory => Visuals::light(),
    };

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
