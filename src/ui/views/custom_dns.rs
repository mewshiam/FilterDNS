use egui::{vec2, CornerRadius, RichText, ScrollArea, Stroke, Ui};

use crate::model::dns_server::{DnsCategory, DnsServer, DohConfig, DotConfig};
use crate::ui::theme::Palette;

#[derive(Default)]
pub struct CustomDnsDraft {
    pub name: String,
    pub primary_ip: String,
    pub secondary_ip: String,
    pub category_anti_sanction: bool,
    pub doh_ip: String,
    pub doh_sni: String,
    pub doh_path: String,
    pub dot_sni: String,
    pub notes: String,
    pub error: Option<String>,
}

impl CustomDnsDraft {
    pub fn build_server(&mut self) -> Option<DnsServer> {
        let name = self.name.trim();
        let primary = self.primary_ip.trim();
        if name.is_empty() || primary.is_empty() {
            self.error = Some("Name and primary IP are required".into());
            return None;
        }
        if primary.parse::<std::net::IpAddr>().is_err() {
            self.error = Some(format!("Invalid primary IP: {primary}"));
            return None;
        }
        let sec = self.secondary_ip.trim();
        let secondary_ip = if sec.is_empty() {
            None
        } else if sec.parse::<std::net::IpAddr>().is_err() {
            self.error = Some(format!("Invalid secondary IP: {sec}"));
            return None;
        } else {
            Some(sec.to_string())
        };

        let doh = if !self.doh_sni.trim().is_empty() {
            let ip = if self.doh_ip.trim().is_empty() {
                primary.to_string()
            } else {
                self.doh_ip.trim().to_string()
            };
            let sni = self.doh_sni.trim().to_string();
            let path = if self.doh_path.trim().is_empty() {
                "/dns-query".into()
            } else {
                self.doh_path.trim().to_string()
            };
            let template_url = format!("https://{sni}{path}");
            Some(DohConfig {
                ip,
                sni,
                path,
                template_url,
                prefer_h2: true,
            })
        } else {
            None
        };

        let dot = if !self.dot_sni.trim().is_empty() {
            Some(DotConfig {
                ip: primary.to_string(),
                sni: self.dot_sni.trim().to_string(),
                port: 853,
            })
        } else {
            None
        };

        self.error = None;
        let id = format!(
            "custom-{}-{}",
            name.to_ascii_lowercase().replace(' ', "-"),
            primary.replace(['.', ':'], "-")
        );
        let server = DnsServer {
            id,
            name: name.to_string(),
            provider: "Custom entry".into(),
            category: if self.category_anti_sanction {
                DnsCategory::AntiSanction
            } else {
                DnsCategory::Custom
            },
            primary_ip: primary.to_string(),
            secondary_ip,
            alt_port: None,
            doh,
            dot,
            notes: self.notes.trim().to_string(),
            is_custom: true,
        };
        *self = Self::default();
        Some(server)
    }
}

pub enum CustomDnsAction {
    None,
    Added(Box<DnsServer>),
    Deleted(String),
    ImportJson,
    ExportJson,
}

fn form_field(ui: &mut Ui, label: &str, value: &mut String, hint: &str, mono: bool, p: &Palette) {
    ui.label(RichText::new(label).size(12.0).color(p.text_muted));
    ui.add_space(4.0);
    let mut te = egui::TextEdit::singleline(value).hint_text(hint);
    if mono {
        te = te.font(egui::TextStyle::Monospace);
    }
    ui.add_sized([ui.available_width(), 30.0], te);
    ui.add_space(10.0);
}

pub fn show_custom_dns_view(
    ui: &mut Ui,
    custom_servers: &[DnsServer],
    draft: &mut CustomDnsDraft,
    palette: &Palette,
) -> CustomDnsAction {
    let mut action = CustomDnsAction::None;

    ui.allocate_ui_with_layout(
        vec2(ui.available_width(), 44.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
        ui.vertical(|ui| {
            ui.label(
                RichText::new("Custom DNS")
                    .size(22.0)
                    .strong()
                    .color(palette.text),
            );
            ui.label(
                RichText::new(
                    "Add private resolvers or encrypted endpoints, or import and export JSON lists",
                )
                .size(12.5)
                .color(palette.text_muted),
            );
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .add(
                    egui::Button::new(RichText::new("Export JSON").size(12.0))
                        .min_size(vec2(96.0, 30.0)),
                )
                .clicked()
            {
                action = CustomDnsAction::ExportJson;
            }
            if ui
                .add(
                    egui::Button::new(RichText::new("Import JSON").size(12.0))
                        .min_size(vec2(96.0, 30.0)),
                )
                .clicked()
            {
                action = CustomDnsAction::ImportJson;
            }
        });
    });

    ui.add_space(16.0);

    // Full-width 2-column stacked form card (zero crushed inputs!)
    egui::Frame::new()
        .fill(palette.surface)
        .stroke(Stroke::new(1.0_f32, palette.border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(egui::Margin::same(20))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new("Add DNS server")
                    .size(14.5)
                    .strong()
                    .color(palette.text),
            );
            ui.add_space(12.0);

            ui.columns(2, |cols| {
                cols[0].set_width(cols[0].available_width());
                form_field(&mut cols[0], "Name *", &mut draft.name, "My resolver", false, palette);
                form_field(&mut cols[0], "Secondary IP", &mut draft.secondary_ip, "Optional", true, palette);
                form_field(&mut cols[0], "DoH host / SNI", &mut draft.doh_sni, "1.1.1.1 or dns.example.com", true, palette);
                form_field(&mut cols[0], "DoH pinned IP", &mut draft.doh_ip, "Defaults to primary IP", true, palette);

                cols[1].set_width(cols[1].available_width());
                form_field(&mut cols[1], "Primary IP *", &mut draft.primary_ip, "1.1.1.1", true, palette);
                form_field(&mut cols[1], "DoT hostname (SNI)", &mut draft.dot_sni, "dns.example.com", true, palette);
                form_field(&mut cols[1], "DoH path", &mut draft.doh_path, "/dns-query", true, palette);
                cols[1].label(RichText::new("Category").size(12.0).color(palette.text_muted));
                cols[1].add_space(8.0);
                cols[1].checkbox(&mut draft.category_anti_sanction, "Anti-sanction Smart DNS");
            });

            if let Some(err) = &draft.error {
                ui.add_space(6.0);
                ui.label(RichText::new(err).size(12.0).color(palette.rose));
            }

            ui.add_space(8.0);
            let btn = egui::Button::new(
                RichText::new("Add server")
                    .size(12.5)
                    .strong()
                    .color(palette.primary_btn_fg),
            )
            .fill(palette.primary_btn_bg)
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(8))
            .min_size(vec2(110.0, 32.0));
            if ui.add(btn).clicked() {
                if let Some(srv) = draft.build_server() {
                    action = CustomDnsAction::Added(Box::new(srv));
                }
            }
        });

    ui.add_space(12.0);

    // Saved resolvers card (exact same full width)
    egui::Frame::new()
        .fill(palette.surface)
        .stroke(Stroke::new(1.0_f32, palette.border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(egui::Margin::same(20))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new(format!("Saved resolvers ({})", custom_servers.len()))
                    .size(14.0)
                    .strong()
                    .color(palette.text),
            );
            ui.add_space(10.0);
            if custom_servers.is_empty() {
                ui.label(
                    RichText::new("No custom DNS servers added yet.")
                        .size(12.0)
                        .color(palette.text_subtle),
                );
            } else {
                ScrollArea::vertical().show(ui, |ui| {
                    for s in custom_servers {
                        egui::Frame::new()
                            .fill(palette.surface_alt)
                            .stroke(Stroke::new(1.0_f32, palette.border))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(egui::Margin::symmetric(12, 10))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.vertical(|ui| {
                                        ui.spacing_mut().item_spacing.y = 2.0;
                                        ui.label(
                                            RichText::new(&s.name)
                                                .size(13.0)
                                                .strong()
                                                .color(palette.text),
                                        );
                                        ui.label(
                                            RichText::new(s.display_ips())
                                                .monospace()
                                                .size(11.0)
                                                .color(palette.text_subtle),
                                        );
                                    });
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui
                                                .add(
                                                    egui::Button::new(
                                                        RichText::new("Delete")
                                                            .size(11.5)
                                                            .color(palette.rose),
                                                    )
                                                    .min_size(vec2(58.0, 26.0))
                                                    .corner_radius(CornerRadius::same(6)),
                                                )
                                                .clicked()
                                            {
                                                action = CustomDnsAction::Deleted(s.id.clone());
                                            }
                                            if let Some(doh) = &s.doh {
                                                ui.add_space(6.0);
                                                ui.label(
                                                    RichText::new(&doh.template_url)
                                                        .monospace()
                                                        .size(11.0)
                                                        .color(palette.teal),
                                                );
                                            }
                                        },
                                    );
                                });
                            });
                        ui.add_space(6.0);
                    }
                });
            }
        });

    action
}
