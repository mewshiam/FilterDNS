#[cfg(target_os = "windows")]
use std::sync::Arc;

#[cfg(target_os = "windows")]
use egui::FontData;
#[cfg(target_os = "windows")]
use egui::FontFamily;
use egui::{Color32, Context, CornerRadius, FontDefinitions, Stroke, Visuals};

use crate::model::settings::ThemeMode;

#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub chrome: Color32,
    pub bg: Color32,
    pub surface: Color32,
    pub surface_alt: Color32,
    pub raised: Color32,
    pub hover: Color32,
    pub border: Color32,
    pub input_border: Color32,
    pub text: Color32,
    pub text_muted: Color32,
    pub text_subtle: Color32,
    pub primary_btn_bg: Color32,
    pub primary_btn_fg: Color32,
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
            // Graphite neutral ramp (unslop + Linear craft)
            ThemeMode::Dark => Self {
                chrome: Color32::from_rgb(15, 15, 16),          // #0F0F10
                bg: Color32::from_rgb(20, 20, 21),              // #141415
                surface: Color32::from_rgb(25, 25, 27),         // #19191B
                surface_alt: Color32::from_rgb(29, 30, 33),     // #1D1E21
                raised: Color32::from_rgb(34, 35, 38),          // #222326
                hover: Color32::from_rgb(42, 43, 48),           // #2A2B30
                border: Color32::from_rgb(40, 41, 45),          // #28292D
                input_border: Color32::from_rgb(59, 61, 69),    // #3B3D45
                text: Color32::from_rgb(237, 237, 237),         // #EDEDED
                text_muted: Color32::from_rgb(161, 161, 166),   // #A1A1A6
                text_subtle: Color32::from_rgb(118, 118, 124),  // #76767C
                primary_btn_bg: Color32::from_rgb(237, 237, 237),
                primary_btn_fg: Color32::from_rgb(15, 15, 16),
                accent: Color32::from_rgb(56, 189, 248),        // #38BDF8
                accent_soft: Color32::from_rgba_unmultiplied(56, 189, 248, 28),
                emerald: Color32::from_rgb(76, 195, 138),       // #4CC38A
                emerald_soft: Color32::from_rgba_unmultiplied(76, 195, 138, 26),
                teal: Color32::from_rgb(45, 212, 191),          // #2DD4BF
                teal_soft: Color32::from_rgba_unmultiplied(45, 212, 191, 24),
                indigo: Color32::from_rgb(129, 140, 248),       // #818CF8
                indigo_soft: Color32::from_rgba_unmultiplied(129, 140, 248, 28),
                amber: Color32::from_rgb(229, 169, 59),         // #E5A93B
                amber_soft: Color32::from_rgba_unmultiplied(229, 169, 59, 26),
                rose: Color32::from_rgb(229, 72, 77),           // #E5484D
                rose_soft: Color32::from_rgba_unmultiplied(229, 72, 77, 28),
                neutral_soft: Color32::from_rgba_unmultiplied(161, 161, 166, 22),
            },
            ThemeMode::Light => Self {
                chrome: Color32::from_rgb(255, 255, 255),       // #FFFFFF
                bg: Color32::from_rgb(250, 250, 250),           // #FAFAFA
                surface: Color32::from_rgb(255, 255, 255),      // #FFFFFF
                surface_alt: Color32::from_rgb(248, 248, 250),  // #F8F8FA
                raised: Color32::from_rgb(244, 244, 245),       // #F4F4F5
                hover: Color32::from_rgb(234, 234, 239),        // #EAEAEF
                border: Color32::from_rgb(228, 228, 231),       // #E4E4E7
                input_border: Color32::from_rgb(203, 213, 225), // #CBD5E1
                text: Color32::from_rgb(23, 23, 23),            // #171717
                text_muted: Color32::from_rgb(82, 82, 82),      // #525252
                text_subtle: Color32::from_rgb(115, 115, 115),  // #737373
                primary_btn_bg: Color32::from_rgb(23, 23, 23),
                primary_btn_fg: Color32::from_rgb(255, 255, 255),
                accent: Color32::from_rgb(2, 132, 199),         // #0284C7
                accent_soft: Color32::from_rgba_unmultiplied(2, 132, 199, 20),
                emerald: Color32::from_rgb(22, 163, 74),
                emerald_soft: Color32::from_rgba_unmultiplied(22, 163, 74, 20),
                teal: Color32::from_rgb(13, 148, 136),
                teal_soft: Color32::from_rgba_unmultiplied(13, 148, 136, 20),
                indigo: Color32::from_rgb(79, 70, 229),
                indigo_soft: Color32::from_rgba_unmultiplied(79, 70, 229, 20),
                amber: Color32::from_rgb(217, 119, 6),
                amber_soft: Color32::from_rgba_unmultiplied(217, 119, 6, 22),
                rose: Color32::from_rgb(220, 38, 38),
                rose_soft: Color32::from_rgba_unmultiplied(220, 38, 38, 20),
                neutral_soft: Color32::from_rgba_unmultiplied(82, 82, 82, 18),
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
    visuals.extreme_bg_color = p.chrome;
    visuals.faint_bg_color = p.surface_alt;
    visuals.override_text_color = Some(p.text);
    visuals.window_stroke = Stroke::new(1.0_f32, p.border);
    visuals.window_corner_radius = CornerRadius::same(12);
    visuals.selection.bg_fill = p.accent_soft;
    visuals.selection.stroke = Stroke::new(1.0_f32, p.accent);
    visuals.striped = true;

    visuals.widgets.noninteractive.bg_fill = p.surface;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(8);

    visuals.widgets.inactive.bg_fill = p.raised;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.input_border);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, p.text);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(8);

    visuals.widgets.hovered.bg_fill = p.hover;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.input_border);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, p.text);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(8);

    visuals.widgets.active.bg_fill = p.raised;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, p.accent);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, p.text);
    visuals.widgets.active.corner_radius = CornerRadius::same(8);

    let mut style = (*ctx.style()).clone();
    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    style.spacing.interact_size = egui::vec2(40.0, 28.0);
    style.spacing.window_margin = egui::Margin::same(16);
    ctx.set_style(style);
}
