use egui::{CornerRadius, RichText, ScrollArea, Stroke, Ui};

use crate::model::region::RegionId;
use crate::model::settings::{AppConfig, ThemeMode};
use crate::ui::theme::Palette;

pub struct SettingsOutcome {
    pub theme_changed: bool,
    pub config_dirty: bool,
}

pub fn show_settings_view(
    ui: &mut Ui,
    config: &mut AppConfig,
    censored_text: &mut String,
    sanction_text: &mut String,
    sinkhole_text: &mut String,
    block_sigs_text: &mut String,
    palette: &Palette,
) -> SettingsOutcome {
    let mut outcome = SettingsOutcome {
        theme_changed: false,
        config_dirty: false,
    };

    ui.label(
        RichText::new("Settings & Region Profiles")
            .size(20.0)
            .strong()
            .color(palette.text),
    );
    ui.label(
        RichText::new("Tune probe timeouts, concurrency, theme, and custom censorship rules")
            .size(12.0)
            .color(palette.text_muted),
    );
    ui.add_space(12.0);

    ScrollArea::vertical().show(ui, |ui| {
        // Appearance & Scanner Preferences
        egui::Frame::new()
            .fill(palette.surface)
            .stroke(Stroke::new(1.0_f32, palette.border))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(egui::Margin::same(16))
            .show(ui, |ui| {
                ui.label(RichText::new("General & Scanner").size(14.0).strong().color(palette.text));
                ui.add_space(10.0);

                egui::Grid::new("settings_general_grid")
                    .num_columns(2)
                    .spacing([18.0, 10.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new("Appearance").color(palette.text_muted));
                        ui.horizontal(|ui| {
                            if ui
                                .selectable_label(config.theme == ThemeMode::Dark, "Dark (Zinc)")
                                .clicked()
                                && config.theme != ThemeMode::Dark
                            {
                                config.theme = ThemeMode::Dark;
                                outcome.theme_changed = true;
                                outcome.config_dirty = true;
                            }
                            if ui
                                .selectable_label(config.theme == ThemeMode::Light, "Light (Clean)")
                                .clicked()
                                && config.theme != ThemeMode::Light
                            {
                                config.theme = ThemeMode::Light;
                                outcome.theme_changed = true;
                                outcome.config_dirty = true;
                            }
                        });
                        ui.end_row();

                        ui.label(RichText::new("Probe Timeout (ms)").color(palette.text_muted));
                        let mut timeout = config.scan_timeout_ms;
                        if ui.add(egui::Slider::new(&mut timeout, 1000..=6000).suffix(" ms")).changed() {
                            config.scan_timeout_ms = timeout;
                            outcome.config_dirty = true;
                        }
                        ui.end_row();

                        ui.label(RichText::new("Scan Concurrency").color(palette.text_muted));
                        let mut conc = config.scan_concurrency;
                        if ui.add(egui::Slider::new(&mut conc, 1..=16)).changed() {
                            config.scan_concurrency = conc;
                            outcome.config_dirty = true;
                        }
                        ui.end_row();

                        ui.label(RichText::new("E2E TLS/HTTP Verify").color(palette.text_muted));
                        if ui
                            .checkbox(
                                &mut config.enable_e2e_verify,
                                "Connect directly to resolved IPs to detect DPI/SNI resets & blockpages",
                            )
                            .changed()
                        {
                            outcome.config_dirty = true;
                        }
                        ui.end_row();
                    });
            });

        ui.add_space(12.0);

        // Region Preset Editor
        let active = config.active_region();
        egui::Frame::new()
            .fill(palette.surface)
            .stroke(Stroke::new(1.0_f32, palette.border))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(egui::Margin::same(16))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("Region Profile: {}", active.label))
                            .size(14.0)
                            .strong()
                            .color(palette.text),
                    );
                    if config.selected_region_id != RegionId::Custom {
                        ui.label(
                            RichText::new("(switch to Custom to edit)")
                                .size(11.0)
                                .color(palette.text_subtle),
                        );
                    }
                });
                ui.add_space(8.0);

                let editable = config.selected_region_id == RegionId::Custom;
                ui.add_enabled_ui(editable, |ui| {
                    ui.label(RichText::new("Censored Test Domains (comma-separated)").size(11.5).color(palette.text_muted));
                    ui.add(egui::TextEdit::singleline(censored_text).desired_width(f32::INFINITY));
                    ui.add_space(6.0);

                    ui.label(RichText::new("Anti-Sanction Test Domains").size(11.5).color(palette.text_muted));
                    ui.add(egui::TextEdit::singleline(sanction_text).desired_width(f32::INFINITY));
                    ui.add_space(6.0);

                    ui.label(RichText::new("Sinkhole IP Prefixes").size(11.5).color(palette.text_muted));
                    ui.add(egui::TextEdit::singleline(sinkhole_text).desired_width(f32::INFINITY));
                    ui.add_space(6.0);

                    ui.label(RichText::new("HTTP Blockpage Signatures").size(11.5).color(palette.text_muted));
                    ui.add(egui::TextEdit::singleline(block_sigs_text).desired_width(f32::INFINITY));
                    ui.add_space(10.0);

                    if editable && ui.button("Save Custom Region").clicked() {
                        config.custom_region.censored_domains = split_csv(censored_text);
                        config.custom_region.sanction_domains = split_csv(sanction_text);
                        config.custom_region.sinkhole_prefixes = split_csv(sinkhole_text);
                        config.custom_region.http_block_signatures = split_csv(block_sigs_text);
                        outcome.config_dirty = true;
                    }
                });
            });
    });

    outcome
}

pub fn split_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}
