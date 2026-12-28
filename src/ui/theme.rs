#[cfg(target_os = "windows")]
use std::sync::Arc;

#[cfg(target_os = "windows")]
use egui::FontData;
use egui::{Color32, Context, CornerRadius, FontDefinitions, Stroke, Visuals};
#[cfg(target_os = "windows")]
use egui::FontFamily;

use crate::model::settings::ThemeMode;

#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub bg: Color32,
    pub surface: Color32,
    pub surface_alt: Color32,
    pub hover: Color32,
    pub border: Color32,
    pub text: Color32,
    pub text_muted: Color32,
    pub text_subtle: Color32,
    pub accent: Color32,
    pub accent_soft: Color32,
    pub emerald: Color32,
    pub emerald_soft: Color32,
    pub teal: Color32,
    pub teal_soft: Color32,
    pub indigo: Color32,
    pub indigo_soft: Color32,
    pub amber: Color32,
    pub amber_soft: Color32,
    pub rose: Color32,
    pub rose_soft: Color32,
    pub neutral_soft: Color32,
}

impl Palette {
    pub fn for_mode(mode: ThemeMode) -> Self {
        match mode {
            ThemeMode::Dark => Self {
                bg: Color32::from_rgb(11, 13, 16),          // #0B0D10
                surface: Color32::from_rgb(19, 22, 27),     // #13161B
                surface_alt: Color32::from_rgb(24, 28, 35), // #181C23
                hover: Color32::from_rgb(29, 34, 43),       // #1D222B
                border: Color32::from_rgb(36, 41, 54),      // #242936
                text: Color32::from_rgb(241, 245, 249),     // #F1F5F9
                text_muted: Color32::from_rgb(148, 163, 184),
                text_subtle: Color32::from_rgb(100, 116, 139),
                accent: Color32::from_rgb(14, 165, 233),    // #0EA5E9
                accent_soft: Color32::from_rgba_unmultiplied(14, 165, 233, 36),
                emerald: Color32::from_rgb(34, 197, 94),
                emerald_soft: Color32::from_rgba_unmultiplied(34, 197, 94, 34),
                teal: Color32::from_rgb(20, 184, 166),
                teal_soft: Color32::from_rgba_unmultiplied(20, 184, 166, 34),
                indigo: Color32::from_rgb(129, 140, 248),
                indigo_soft: Color32::from_rgba_unmultiplied(99, 102, 241, 38),
                amber: Color32::from_rgb(245, 158, 11),
                amber_soft: Color32::from_rgba_unmultiplied(245, 158, 11, 34),
                rose: Color32::from_rgb(244, 63, 94),
                rose_soft: Color32::from_rgba_unmultiplied(244, 63, 94, 34),
                neutral_soft: Color32::from_rgba_unmultiplied(148, 163, 184, 28),
            },
            ThemeMode::Light => Self {
                bg: Color32::from_rgb(248, 250, 252),       // #F8FAFC
                surface: Color32::from_rgb(255, 255, 255),  // #FFFFFF
                surface_alt: Color32::from_rgb(241, 245, 249),
                hover: Color32::from_rgb(235, 240, 246),
                border: Color32::from_rgb(226, 232, 240),   // #E2E8F0
                text: Color32::from_rgb(15, 23, 42),        // #0F172A
                text_muted: Color32::from_rgb(71, 85, 105),
                text_subtle: Color32::from_rgb(148, 163, 184),
                accent: Color32::from_rgb(2, 132, 199),
                accent_soft: Color32::from_rgba_unmultiplied(2, 132, 199, 26),
                emerald: Color32::from_rgb(22, 163, 74),
                emerald_soft: Color32::from_rgba_unmultiplied(22, 163, 74, 24),
                teal: Color32::from_rgb(13, 148, 136),
                teal_soft: Color32::from_rgba_unmultiplied(13, 148, 136, 24),
                indigo: Color32::from_rgb(79, 70, 229),
                indigo_soft: Color32::from_rgba_unmultiplied(79, 70, 229, 24),
                amber: Color32::from_rgb(217, 119, 6),
                amber_soft: Color32::from_rgba_unmultiplied(217, 119, 6, 26),
                rose: Color32::from_rgb(225, 29, 72),
                rose_soft: Color32::from_rgba_unmultiplied(225, 29, 72, 24),
                neutral_soft: Color32::from_rgba_unmultiplied(100, 116, 139, 24),
            },
        }
    }
}

pub fn configure_fonts(ctx: &Context) {
    let mut fonts = FontDefinitions::default();

    #[cfg(target_os = "windows")]
    {
        if let Ok(bytes) = std::fs::read(r"C:\Windows\Fonts\segoeui.ttf") {
            fonts
                .font_data
                .insert("segoe_ui".into(), Arc::new(FontData::from_owned(bytes)));
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, "segoe_ui".into());
        }
        let mono_candidates = [
            r"C:\Windows\Fonts\CascadiaMono.ttf",
            r"C:\Windows\Fonts\consola.ttf",
        ];
        for path in mono_candidates {
            if let Ok(bytes) = std::fs::read(path) {
                fonts
                    .font_data
                    .insert("win_mono".into(), Arc::new(FontData::from_owned(bytes)));
                fonts
                    .families
                    .entry(FontFamily::Monospace)
                    .or_default()
                    .insert(0, "win_mono".into());
                break;
            }
        }
    }

    let _ = &mut fonts;
    ctx.set_fonts(fonts);
}

pub fn apply_theme(ctx: &Context, mode: ThemeMode) {
    let p = Palette::for_mode(mode);
    let mut visuals = match mode {
        ThemeMode::Dark => Visuals::dark(),
        ThemeMode::Light => Visuals::light(),
    };

    visuals.panel_fill = p.bg;
    visuals.window_fill = p.surface;
    visuals.extreme_bg_color = p.surface_alt;
    visuals.faint_bg_color = p.surface_alt;
    visuals.override_text_color = Some(p.text);
    visuals.window_stroke = Stroke::new(1.0_f32, p.border);
    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.selection.bg_fill = p.accent_soft;
    visuals.selection.stroke = Stroke::new(1.0_f32, p.accent);

    visuals.widgets.noninteractive.bg_fill = p.surface;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(6);

    visuals.widgets.inactive.bg_fill = p.surface_alt;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.border);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, p.text);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(6);

    visuals.widgets.hovered.bg_fill = p.hover;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.accent);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, p.text);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(6);

    visuals.widgets.active.bg_fill = p.accent_soft;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, p.accent);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, p.text);
    visuals.widgets.active.corner_radius = CornerRadius::same(6);

    let mut style = (*ctx.style()).clone();
    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 6.0);
    style.spacing.window_margin = egui::Margin::same(14);
    ctx.set_style(style);
}
