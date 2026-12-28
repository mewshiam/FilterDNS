use egui::{CornerRadius, RichText, ScrollArea, Stroke, Ui};

use crate::model::region::RegionId;
use crate::model::settings::{AppConfig, ThemeMode};
use crate::ui::theme::Palette;

pub struct SettingsOutcome {
    pub theme_changed: bool,
    pub config_dirty: bool,
    pub region_changed: Option<RegionId>,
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
        region_changed: None,
    };

    ui.label(
        RichText::new("Settings")
            .size(22.0)
            .strong()
            .color(palette.text),
    );
    ui.label(
        RichText::new("Tune probe timeouts, concurrency, appearance, and censorship rules")
            .size(12.5)
            .color(palette.text_muted),
    );
    ui.add_space(16.0);

    ScrollArea::vertical().show(ui, |ui| {
        // Appearance & Scanner Preferences
        egui::Frame::new()
            .fill(palette.surface)
            .stroke(Stroke::new(1.0_f32, palette.border))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(egui::Margin::same(20))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new("General and scanner")
                        .size(14.5)
                        .strong()
                        .color(palette.text),
                );
                ui.add_space(12.0);

                egui::Grid::new("settings_general_grid")
                    .num_columns(2)
                    .min_col_width(156.0)
                    .spacing([20.0, 12.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new("Appearance").color(palette.text_muted));
                        ui.horizontal(|ui| {
                            if ui
                                .selectable_label(config.theme == ThemeMode::Dark, "Dark (Graphite)")
                                .clicked()
                                && config.theme != ThemeMode::Dark
                            {
                                config.theme = ThemeMode::Dark;
                                outcome.theme_changed = true;
                                outcome.config_dirty = true;
                            }
                            if ui
                                .selectable_label(config.theme == ThemeMode::Light, "Light")
                                .clicked()
                                && config.theme != ThemeMode::Light
                            {
                                config.theme = ThemeMode::Light;
                                outcome.theme_changed = true;
                                outcome.config_dirty = true;
                            }
                        });
                        ui.end_row();

                        ui.label(RichText::new("Probe timeout").color(palette.text_muted));
                        let mut timeout = config.scan_timeout_ms;
                        if ui
                            .add(egui::Slider::new(&mut timeout, 1000..=6000).suffix(" ms"))
                            .changed()
                        {
                            config.scan_timeout_ms = timeout;
                            outcome.config_dirty = true;
                        }
                        ui.end_row();

                        ui.label(RichText::new("Scan concurrency").color(palette.text_muted));
                        let mut conc = config.scan_concurrency;
                        if ui.add(egui::Slider::new(&mut conc, 1..=16)).changed() {
                            config.scan_concurrency = conc;
                            outcome.config_dirty = true;
                        }
                        ui.end_row();

                        ui.label(RichText::new("E2E TLS verification").color(palette.text_muted));
                        if ui
                            .checkbox(
                                &mut config.enable_e2e_verify,
                                "Connect directly to resolved IPs to detect DPI resets and blockpages",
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
            .corner_radius(CornerRadius::same(12))
            .inner_margin(egui::Margin::same(20))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), 30.0),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                    ui.label(
                        RichText::new("Region profile")
                            .size(14.5)
                            .strong()
                            .color(palette.text),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        egui::ComboBox::from_id_salt("settings_region_combo")
                            .selected_text(active.label.clone())
                            .width(136.0)
                            .show_ui(ui, |ui| {
                                for rid in RegionId::ALL {
                                    if ui
                                        .selectable_label(
                                            config.selected_region_id == *rid,
                                            rid.label(),
                                        )
                                        .clicked()
                                        && config.selected_region_id != *rid
                                    {
                                        outcome.region_changed = Some(*rid);
                                        outcome.config_dirty = true;
                                    }
                                }
                            });
                    });
                });
                if config.selected_region_id != RegionId::Custom {
                    ui.add_space(2.0);
                    ui.label(
                        RichText::new("Switch region to Custom to edit these rules.")
                            .size(11.5)
                            .color(palette.text_subtle),
                    );
                }
                ui.add_space(12.0);

                let editable = config.selected_region_id == RegionId::Custom;
                ui.add_enabled_ui(editable, |ui| {
                    ui.label(
                        RichText::new("Censored test domains (comma-separated)")
                            .size(12.0)
                            .color(palette.text_muted),
                    );
                    ui.add_space(4.0);
                    ui.add_sized(
                        [ui.available_width(), 30.0],
                        egui::TextEdit::singleline(censored_text)
                            .font(egui::TextStyle::Monospace),
                    );
                    ui.add_space(10.0);

                    ui.label(
                        RichText::new("Anti-sanction test domains")
                            .size(12.0)
                            .color(palette.text_muted),
                    );
                    ui.add_space(4.0);
                    ui.add_sized(
                        [ui.available_width(), 30.0],
                        egui::TextEdit::singleline(sanction_text)
                            .font(egui::TextStyle::Monospace),
                    );
                    ui.add_space(10.0);

                    ui.label(
                        RichText::new("Sinkhole IP prefixes")
                            .size(12.0)
                            .color(palette.text_muted),
                    );
                    ui.add_space(4.0);
                    ui.add_sized(
                        [ui.available_width(), 30.0],
                        egui::TextEdit::singleline(sinkhole_text)
                            .font(egui::TextStyle::Monospace),
                    );
                    ui.add_space(10.0);

                    ui.label(
                        RichText::new("HTTP blockpage signatures")
                            .size(12.0)
                            .color(palette.text_muted),
                    );
                    ui.add_space(4.0);
                    ui.add_sized(
                        [ui.available_width(), 30.0],
                        egui::TextEdit::singleline(block_sigs_text)
                            .font(egui::TextStyle::Monospace),
                    );
                    ui.add_space(12.0);

                    if editable {
                        let btn = egui::Button::new(
                            RichText::new("Save custom region")
                                .size(12.5)
                                .strong()
                                .color(palette.primary_btn_fg),
                        )
                        .fill(palette.primary_btn_bg)
                        .stroke(Stroke::NONE)
                        .corner_radius(CornerRadius::same(8))
                        .min_size(egui::vec2(140.0, 32.0));
                        if ui.add(btn).clicked() {
                            config.custom_region.censored_domains = split_csv(censored_text);
                            config.custom_region.sanction_domains = split_csv(sanction_text);
                            config.custom_region.sinkhole_prefixes = split_csv(sinkhole_text);
                            config.custom_region.http_block_signatures = split_csv(block_sigs_text);
                            outcome.config_dirty = true;
                        }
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
